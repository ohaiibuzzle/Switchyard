//go:build linux

package core

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Over loopback TTL 1 still arrives, so every method must deliver the stream intact
// (the OOB byte stripped) and leave the socket usable. Fake's decoy arrives too, but
// the server reads only after the swap, and its queue shares our page, so it must
// see the real bytes: that checks the swap itself.
func TestSendFirst(t *testing.T) {
	for _, m := range []string{"", "split", "disorder", "oob", "disoob", "fake"} {
		p := planFor(config{TLSMethod: m, FakeTTL: 8})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan []byte)
		sent := make(chan struct{})
		go func() {
			c, err := ln.Accept()
			if err != nil {
				got <- nil
				return
			}
			<-sent
			b, _ := io.ReadAll(c)
			got <- b
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFirstFlight(c, []byte("hello "), []byte("world"), p); err != nil {
			t.Fatalf("%q: %v", m, err)
		}
		close(sent)
		c.(*net.TCPConn).CloseWrite()
		if b := <-got; string(b) != "hello world" {
			t.Errorf("%q: server got %q", m, b)
		}
		c.Close()
		ln.Close()
	}
}

// The decoy goes first and alone carries the low TTL.
func TestFakeUDP(t *testing.T) {
	for network, ip := range map[string]string{"udp4": "127.0.0.1", "udp6": "::1"} {
		srv, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		rc, _ := srv.SyscallConn()
		rc.Control(func(fd uintptr) {
			unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
			unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
		})
		c, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		to := srv.LocalAddr().(*net.UDPAddr).AddrPort()
		fakeUDP(c, to, 8)
		c.WriteToUDPAddrPort([]byte("real"), to)
		read := func() (string, int) {
			b, oob := make([]byte, 100), make([]byte, 100)
			srv.SetReadDeadline(time.Now().Add(time.Second))
			n, on, _, _, err := srv.ReadMsgUDP(b, oob)
			if err != nil {
				t.Fatal(network, err)
			}
			m, err := unix.ParseSocketControlMessage(oob[:on])
			if err != nil || len(m) != 1 {
				t.Fatal(network, m, err)
			}
			return string(b[:n]), int(binary.NativeEndian.Uint32(m[0].Data))
		}
		if b, ttl := read(); b != string(make([]byte, 64)) || ttl != 8 {
			t.Errorf("%s decoy = %x, ttl %d", network, b, ttl)
		}
		if b, ttl := read(); b != "real" || ttl == 8 {
			t.Errorf("%s real = %q, ttl %d", network, b, ttl)
		}
	}
}

// TestFakeHandshake needs the internet: SNF_NET_TEST=1. The decoy dies at the
// first hop (TTL 1), so the handshake only completes if the kernel's resend
// carries the real bytes we swapped in. It can't pass behind a user-mode NAT (the
// emulator's slirp) that ignores TTL: the decoy is delivered and the server chokes.
func TestFakeHandshake(t *testing.T) {
	if os.Getenv("SNF_NET_TEST") == "" {
		t.Skip("set SNF_NET_TEST=1")
	}
	raw, err := net.Dial("tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(&fakeFirst{Conn: raw, plan: sendPlan{ttl: 1, decoy: fakeHello()}}, &tls.Config{ServerName: "example.com"})
	if err := c.Handshake(); err != nil {
		t.Fatalf("handshake through fake: %v", err)
	}
}

// fakeFirst cuts its first write the way forwardTCP does.
type fakeFirst struct {
	net.Conn
	plan sendPlan
	done bool
}

func (f *fakeFirst) Write(b []byte) (int, error) {
	if f.done {
		return f.Conn.Write(b)
	}
	f.done = true
	head, tail := desyncTLS(b, true, false)
	return len(b), writeFirstFlight(f.Conn, head, tail, f.plan)
}
