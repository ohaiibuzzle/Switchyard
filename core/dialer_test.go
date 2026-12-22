package core

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSOCKS5Timeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, c)
	}()
	old := netDialer.Timeout
	defer func() { netDialer.Timeout = old }()
	netDialer.Timeout = 150 * time.Millisecond
	d, err := newDialer("socks5://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = d("192.0.2.1:443")
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected handshake timeout, got %v", err)
	}
}

func TestProxyHalfClose(t *testing.T) {
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if scheme == "http" {
					br := bufio.NewReader(c)
					if _, err := http.ReadRequest(br); err != nil {
						return
					}
					io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n!")
				} else {
					io.CopyN(io.Discard, c, 3)
					c.Write([]byte{5, 0})
					io.CopyN(io.Discard, c, 10)
					c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80, '!'})
				}
				if _, err := io.Copy(io.Discard, c); err == nil {
					io.WriteString(c, "ok")
				}
			}()
			d, err := newDialer(scheme + "://" + l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c, err := d("192.0.2.1:443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c)
			if err != nil || string(got) != "!ok" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestBufferedProxyWithoutCloseWrite(t *testing.T) {
	c, peer := net.Pipe()
	defer peer.Close()
	defer c.Close()
	br := bufio.NewReader(c)
	go peer.Write([]byte("!"))
	if _, err := br.Peek(1); err != nil {
		t.Fatal(err)
	}
	if _, err := proxyStream(c, br); err == nil {
		t.Fatal("accepted a buffered connection without CloseWrite")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected closed socket, got %v", err)
	}
}

func TestProxyErrorHidesPassword(t *testing.T) {
	if _, err := newDialer("socks5://bob:hunter2@host:99x"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}
