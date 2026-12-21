package core

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	loop "gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestFailedStartClosesFD(t *testing.T) {
	fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Store(cb.Load())
	if Start(fd, 1500, "{}", nil) == nil {
		t.Fatal("accepted missing upstream")
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("fd still open: %v", err)
	}
}

func TestUDPReceive(t *testing.T) {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer st.Close()
	if e := st.CreateNIC(1, loop.New()); e != nil {
		t.Fatal(e)
	}
	ip := tcpip.AddrFrom4([4]byte{127, 0, 0, 1})
	if e := st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: ip.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	addr := tcpip.FullAddress{Addr: ip, Port: 5300}
	var wq waiter.Queue
	ep, e := st.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if e != nil {
		t.Fatal(e)
	}
	c := &udpFlow{gonet.NewUDPConn(&wq, ep), ep, &wq}
	defer c.Close()
	if e := ep.Bind(addr); e != nil {
		t.Fatal(e)
	}
	sender, err := gonet.DialUDP(st, nil, &addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	got := make(chan []byte, 3)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.receive(func(b []byte) { got <- bytes.Clone(b) })
	}()
	for _, size := range []int{40, 60000, 0} {
		want := bytes.Repeat([]byte{0xab}, size)
		if _, err := sender.Write(want); err != nil {
			t.Fatal(err)
		}
		select {
		case b := <-got:
			if !bytes.Equal(b, want) {
				t.Fatalf("got %d bytes, want %d", len(b), size)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing %d-byte datagram", size)
		}
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("receive stuck after close")
	}
}

type replySink chan []byte

func (s replySink) Write(p []byte) (int, error) {
	s <- bytes.Clone(p)
	return len(p), nil
}

func TestDirectReplies(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sink := make(replySink, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		directReplies(client, sink)
	}()
	for _, size := range []int{0, 60000, 17} {
		want := bytes.Repeat([]byte{0xcd}, size)
		if _, err := server.WriteTo(want, client.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-sink:
			if !bytes.Equal(got, want) {
				t.Fatalf("got %d bytes, want %d", len(got), size)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing %d-byte reply", size)
		}
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reader stuck after close")
	}
}

type trackedLink struct {
	stack.LinkEndpoint
	closes int
}

func (l *trackedLink) Close() {
	l.closes++
	l.LinkEndpoint.Close()
}

func TestFailedNICDestroysStack(t *testing.T) {
	st := stack.New(stack.Options{})
	first := &trackedLink{LinkEndpoint: loop.New()}
	second := &trackedLink{LinkEndpoint: loop.New()}
	if err := attachTun(st, first); err != nil {
		t.Fatal(err)
	}
	if err := attachTun(st, second); err == nil {
		t.Fatal("accepted duplicate NIC")
	}
	if st.HasNIC(1) || first.closes != 1 || second.closes != 1 {
		t.Fatalf("NIC still registered=%v, closes=%d/%d", st.HasNIC(1), first.closes, second.closes)
	}
}
