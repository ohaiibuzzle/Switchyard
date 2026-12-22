package core

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	loop "gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestFailedStartClosesFD(t *testing.T) {
	fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Store(cb.Load())
	if Start(fd, 1500, "{", nil) == nil {
		t.Fatal("accepted malformed config")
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
	c := &udpFlow{UDPConn: gonet.NewUDPConn(&wq, ep), ep: ep, wq: &wq}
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
		c.receive(time.Minute, func(b []byte) { got <- bytes.Clone(b) })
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
		directReplies(client, func(b []byte, from netip.AddrPort) {
			if from != server.LocalAddr().(*net.UDPAddr).AddrPort() {
				t.Errorf("reply from %v", from)
			}
			sink.Write(b)
		})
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

// newLoopStack is a netstack that talks to itself on 127.0.0.1.
func newLoopStack(t *testing.T) *stack.Stack {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if e := st.CreateNIC(1, loop.New()); e != nil {
		t.Fatal(e)
	}
	if e := st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: loopIP.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return st
}

var loopIP = tcpip.AddrFrom4([4]byte{127, 0, 0, 1})

func app2engine(st *stack.Stack, c net.Conn) *tcpConn {
	l, r := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
	ep := st.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, stack.TransportEndpointID{
		LocalAddress: loopIP, LocalPort: uint16(l.Port), RemoteAddress: loopIP, RemotePort: uint16(r.Port)}, 1)
	return &tcpConn{c.(*gonet.TCPConn), ep.(tcpip.Endpoint)}
}

// startFlow runs forwardTCP between an app on st and a real server socket; done closes when it returns.
func startFlow(t *testing.T, st *stack.Stack) (app *gonet.TCPConn, server net.Conn, done chan struct{}) {
	addr := tcpip.FullAddress{Addr: loopIP, Port: 8000}
	l, err := gonet.ListenTCP(st, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	if app, err = gonet.DialTCP(st, addr, ipv4.ProtocolNumber); err != nil {
		t.Fatal(err)
	}
	in, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	out, err := net.Dial("tcp", sl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if server, err = sl.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	done = make(chan struct{})
	go func() {
		defer close(done)
		forwardTCP(&state{}, app2engine(st, in), out, netip.MustParseAddrPort("192.0.2.1:22"))
	}()
	return app, server, done
}

// A half-closed flow lives while the server keeps sending, and ends once it goes quiet.
func TestHalfClosedFlow(t *testing.T) {
	defer func(d time.Duration) { halfCloseIdle = d }(halfCloseIdle)
	halfCloseIdle = 300 * time.Millisecond
	st := newLoopStack(t)
	defer st.Destroy()
	app, server, done := startFlow(t, st)
	app.CloseWrite()
	b := make([]byte, 1)
	for range 9 {
		time.Sleep(100 * time.Millisecond)
		server.Write([]byte("x"))
		app.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := app.Read(b); err != nil {
			t.Fatalf("active half-closed flow was cut: %v", err)
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("silent half-closed flow never ended")
	}
}

// Destroying the stack must end a flow even though its server stays silent and connected.
func TestForwardTCPEndsWithStack(t *testing.T) {
	st := newLoopStack(t)
	_, _, done := startFlow(t, st)
	time.Sleep(50 * time.Millisecond)
	st.Destroy()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("flow outlived the stack")
	}
}

// Replies alone must keep a UDP flow open, and silence must end it.
func TestUDPIdleCountsReplies(t *testing.T) {
	st := newLoopStack(t)
	defer st.Destroy()
	server, app := tcpip.FullAddress{Addr: loopIP, Port: 5300}, tcpip.FullAddress{Addr: loopIP, Port: 5301}
	if _, err := gonet.DialUDP(st, &app, nil, ipv4.ProtocolNumber); err != nil {
		t.Fatal(err)
	}
	var wq waiter.Queue
	ep, e := st.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if e != nil {
		t.Fatal(e)
	}
	if e := ep.Bind(server); e != nil {
		t.Fatal(e)
	}
	if e := ep.Connect(app); e != nil {
		t.Fatal(e)
	}
	c := &udpFlow{UDPConn: gonet.NewUDPConn(&wq, ep), ep: ep, wq: &wq}
	defer c.Close()
	done := make(chan struct{})
	go func() { defer close(done); c.receive(300*time.Millisecond, nil) }()
	for range 9 {
		time.Sleep(100 * time.Millisecond)
		c.Write([]byte("reply"))
	}
	select {
	case <-done:
		t.Fatal("flow closed while replies were arriving")
	default:
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle flow never closed")
	}
}

// bigUpstream answers every question with 40 addresses.
type bigUpstream struct{ asked int }

func (u *bigUpstream) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.asked++
	r := new(dns.Msg).SetReply(q)
	for i := range 40 {
		r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i))})
	}
	return r, nil
}
func (*bigUpstream) Address() string { return "big" }
func (*bigUpstream) Close() error    { return nil }

func TestResolveReplySize(t *testing.T) {
	up := &bigUpstream{}
	defer cur.Store(cur.Swap(&state{up: up}))
	ask := func(edns uint16, udp bool) (int, *dns.Msg) {
		q := new(dns.Msg).SetQuestion("many.example.", dns.TypeA)
		if edns > 0 {
			q.SetEdns0(edns, false)
		}
		b, _ := q.Pack()
		a := resolve(b, 1, udp)
		m := new(dns.Msg)
		if err := m.Unpack(a); err != nil {
			t.Fatal(err)
		}
		return len(a), m
	}
	if n, m := ask(0, true); n > 512 || !m.Truncated {
		t.Errorf("plain UDP: %d bytes, truncated %v", n, m.Truncated)
	}
	if n, m := ask(1232, true); n > 1232 || m.Truncated || len(m.Answer) != 40 {
		t.Errorf("EDNS UDP: %d bytes, truncated %v, %d answers", n, m.Truncated, len(m.Answer))
	}
	if _, m := ask(0, false); m.Truncated || len(m.Answer) != 40 {
		t.Errorf("TCP: truncated %v, %d answers", m.Truncated, len(m.Answer))
	}
	asked := up.asked
	two := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
	two.Question = append(two.Question, dns.Question{Name: "blocked.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	for _, q := range []*dns.Msg{two, new(dns.Msg)} {
		b, _ := q.Pack()
		m := new(dns.Msg)
		if m.Unpack(resolve(b, 1, true)) != nil || m.Rcode != dns.RcodeFormatError || up.asked != asked {
			t.Errorf("%d questions: rcode %d, forwarded %v", len(q.Question), m.Rcode, up.asked != asked)
		}
	}
}

// A flow that new settings block while it starts must not go on to dial by the old ones.
func TestFlowBlockedWhileStarting(t *testing.T) {
	oldCb, oldCur := cb.Load(), cur.Load()
	cb.Store(nil)
	defer func() { cb.Store(oldCb); cur.Store(oldCur) }()
	st := newLoopStack(t)
	var wq waiter.Queue
	ep, e := st.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if e != nil {
		t.Fatal(e)
	}
	if e := ep.Bind(tcpip.FullAddress{}); e != nil {
		t.Fatal(e)
	}
	_, ips := splitRules([]string{"192.0.2.0/24"})
	before := &state{ts: &tsNode{err: errors.New("dialled")}, cfg: config{RouteMode: modeExit, RouteAll: true}}
	cur.Store(&state{blockIPs: ips, cfg: config{Log: true}})
	evMu.Lock()
	seq := evSeq
	evMu.Unlock()
	handleUDP(before, &udpFlow{UDPConn: gonet.NewUDPConn(&wq, ep), ep: ep, wq: &wq},
		netip.MustParseAddrPort("10.111.0.1:5000"), netip.MustParseAddrPort("192.0.2.1:9999"))
	if log := Events(seq); !strings.Contains(log, `"block"`) || strings.Contains(log, "dialled") {
		t.Errorf("want a block and no dial, got %s", log)
	}
}
