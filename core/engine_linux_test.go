package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// fakeOwner says uid 7 owns every flow, except those from source port other: they're uid 8's.
type fakeOwner struct{ lookups, other atomic.Int64 }

func (o *fakeOwner) UidFor(_ int, _ string, srcPort int, _ string, _ int) int {
	o.lookups.Add(1)
	if int64(srcPort) == o.other.Load() {
		return 8
	}
	return 7
}
func (*fakeOwner) Log(string) {}

func engineConfig(extra string) string {
	return fmt.Sprintf(`{"dnsUpstream":"https://192.0.2.1/dns-query","dnsBootstrap":["192.0.2.1"]%s}`, extra)
}

// phone starts the whole engine on one end of a socketpair and returns a netstack on the other, as
// the phone whose apps it filters, with an address of this machine that they can reach.
func phone(t *testing.T, extra string) (*stack.Stack, string, *fakeOwner) {
	c, err := net.Dial("udp", "192.0.2.1:9") // sends nothing, only picks the source address
	if err != nil {
		t.Skip("needs a network: ", err)
	}
	host := c.LocalAddr().(*net.UDPAddr).IP.String()
	c.Close()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.SetNonblock(fds[1], true)
	o, old := &fakeOwner{}, cb.Load()
	if err := Start(fds[0], 1500, engineConfig(extra), o); err != nil {
		t.Fatal(err)
	}
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fds[1]}, MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if e := st.CreateNIC(1, ep); e != nil {
		t.Fatal(e)
	}
	st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 111, 0, 1}).WithPrefix()}, stack.AddressProperties{})
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	t.Cleanup(func() {
		Stop()
		st.Destroy()
		unix.Close(fds[1])
		cb.Store(old)
	})
	return st, host, o
}

func appTCP(t *testing.T, st *stack.Stack, l net.Listener) (*gonet.TCPConn, *net.TCPConn) {
	to, proto := fullAddr(netip.MustParseAddrPort(l.Addr().String()))
	app, err := gonet.DialTCP(st, to, proto)
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	return app, server.(*net.TCPConn)
}

func appUDP(t *testing.T, st *stack.Stack) *gonet.UDPConn {
	c, err := gonet.DialUDP(st, &tcpip.FullAddress{}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func listen(t *testing.T, host string) (net.Listener, func() net.PacketConn) {
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, func() net.PacketConn {
		c, err := net.ListenPacket("udp4", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
}

// recv returns the sender of the next datagram, or nil if none comes.
func recv(c net.PacketConn) net.Addr {
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, from, err := c.ReadFrom(make([]byte, 100))
	if err != nil {
		return nil
	}
	return from
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Cut-off data must not look complete: a reset on one side has to be an error on the other.
func TestResetsPassThrough(t *testing.T) {
	st, host, _ := phone(t, "")
	l, _ := listen(t, host)
	app, server := appTCP(t, st, l)
	server.Write([]byte("part"))
	b := make([]byte, 4)
	if _, err := io.ReadFull(app, b); err != nil {
		t.Fatal(err)
	}
	server.SetLinger(0)
	server.Close()
	if _, err := app.Read(b); err == nil || err == io.EOF || isTimeout(err) {
		t.Errorf("server reset reached the app as %v", err)
	}

	app, server = appTCP(t, st, l)
	app.Write([]byte("part"))
	if _, err := io.ReadFull(server, b); err != nil {
		t.Fatal(err)
	}
	reset(&wgConn{app, st})
	if _, err := server.Read(b); !errors.Is(err, unix.ECONNRESET) {
		t.Errorf("app reset reached the server as %v", err)
	}

	app, server = appTCP(t, st, l)
	server.Write([]byte("full"))
	server.Close()
	if got, err := io.ReadAll(app); string(got) != "full" || err != nil {
		t.Errorf("clean end reached the app as %q, %v", got, err)
	}
}

// Blocking an app has to cut what it has open, and unblocking has to free its sockets.
func TestReconfigureRejudgesFlows(t *testing.T) {
	st, host, _ := phone(t, "") // nothing blocked, so the owner isn't looked up at first
	l, udpServer := listen(t, host)
	server, blocked := udpServer(), engineConfig(`,"blockedUids":[7]`)
	appT, serverT := appTCP(t, st, l)
	appU := appUDP(t, st)
	pass := func() bool {
		appU.WriteTo([]byte("x"), server.LocalAddr())
		return recv(server) != nil
	}
	if !pass() {
		t.Fatal("open app can't send")
	}
	// Settings that don't concern the flows leave them alone.
	if err := Reconfigure(engineConfig(`,"blockedUids":[8]`)); err != nil {
		t.Fatal(err)
	}
	appT.Write([]byte("x"))
	if _, err := serverT.Read(make([]byte, 1)); err != nil || !pass() {
		t.Fatalf("another app's block cut the flow: %v", err)
	}
	if err := Reconfigure(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := appT.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("TCP survived the block: %v", err)
	}
	if pass() || pass() {
		t.Error("UDP survived the block")
	}
	if err := Reconfigure(engineConfig("")); err != nil {
		t.Fatal(err)
	}
	if !pass() {
		t.Error("UDP socket still blocked after unblocking")
	}
}

// A half-closed flow (the app has sent its FIN and is still reading) must outlive settings that
// don't block it, but not a block, nor Stop.
func TestHalfClosedFlowEnds(t *testing.T) {
	st, host, _ := phone(t, "")
	l, _ := listen(t, host)
	b := make([]byte, 1)
	half := func() (*gonet.TCPConn, *net.TCPConn) {
		app, server := appTCP(t, st, l)
		app.CloseWrite()
		if _, err := server.Read(b); err != io.EOF {
			t.Fatalf("half-close reached the server as %v", err)
		}
		return app, server
	}
	alive := func(app *gonet.TCPConn, server *net.TCPConn) bool {
		server.Write([]byte("x"))
		_, err := app.Read(b)
		return err == nil
	}
	// cut says the server's side was reset: a write fails soon.
	cut := func(server *net.TCPConn) bool {
		for range 50 {
			if _, err := server.Write(b); err != nil {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	app, server := half()
	if err := Reconfigure(engineConfig(`,"blockedUids":[8]`)); err != nil {
		t.Fatal(err)
	}
	if !alive(app, server) {
		t.Error("another app's block cut a half-closed flow")
	}
	if err := Reconfigure(engineConfig(`,"blockedUids":[7]`)); err != nil {
		t.Fatal(err)
	}
	if !cut(server) {
		t.Error("a half-closed flow survived its app's block")
	}
	if err := Reconfigure(engineConfig("")); err != nil {
		t.Fatal(err)
	}
	half()
	Stop() // with the server silent, so nothing but Stop can end the flow
	open := -1
	for range 50 {
		flowsMu.Lock()
		open = len(flows)
		flowsMu.Unlock()
		if open == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if open != 0 {
		t.Errorf("%d half-closed flows survived Stop", open)
	}
	// Late writers may still hold the tun's number, so nothing else may get it yet.
	var got, null unix.Stat_t
	if err := errors.Join(unix.Fstat(tun, &got), unix.Stat("/dev/null", &null)); err != nil || got.Rdev != null.Rdev {
		t.Errorf("the tun's number isn't parked on /dev/null: %v", err)
	}
}

// Every server must see one port per app socket, and only addresses the app contacted may answer.
func TestUDPMapping(t *testing.T) {
	st, host, o := phone(t, `,"log":true`)
	_, udpServer := listen(t, host)
	a, b, stranger := udpServer(), udpServer(), udpServer()
	app := appUDP(t, st)
	app.WriteTo([]byte("x"), a.LocalAddr())
	app.WriteTo([]byte("x"), b.LocalAddr())
	seenA, seenB := recv(a), recv(b)
	if seenA == nil || seenB == nil || seenA.String() != seenB.String() {
		t.Fatalf("one socket seen as %v and %v", seenA, seenB)
	}
	stranger.WriteTo([]byte("x"), seenA)
	if from := recv(app); from != nil {
		t.Errorf("got a datagram from %v, which the app never contacted", from)
	}
	for _, s := range []net.PacketConn{a, b} {
		s.WriteTo([]byte("x"), seenA)
		if from := recv(app); from == nil || from.String() != s.LocalAddr().String() {
			t.Errorf("reply from %v arrived as %v", s.LocalAddr(), from)
		}
	}
	other := appUDP(t, st)
	other.WriteTo([]byte("x"), a.LocalAddr())
	if seen := recv(a); seen == nil || seen.String() == seenA.String() {
		t.Errorf("another socket shares the mapping: %v", seen)
	}
	// A closed port must not restart the flow for every datagram.
	gone := stranger.LocalAddr()
	stranger.Close()
	before := o.lookups.Load()
	for range 10 {
		app.WriteTo([]byte("x"), gone)
		time.Sleep(10 * time.Millisecond)
	}
	if n := o.lookups.Load() - before; n != 1 {
		t.Errorf("%d owner lookups for one flow", n)
	}
	natMu.Lock()
	open := len(nats)
	natMu.Unlock()
	if open != 2 {
		t.Errorf("%d outgoing sockets for 2 app sockets", open)
	}
	Stop()
	for range 100 {
		natMu.Lock()
		open = len(nats)
		natMu.Unlock()
		if open == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d outgoing sockets left after Stop", open)
}

// At the cap a new flow replaces the app's idlest one, so an app with many peers can still reach new
// ones, but never at another app's expense.
func TestUDPFlowCap(t *testing.T) {
	defer func(n int) { maxUDPFlows = n }(maxUDPFlows)
	maxUDPFlows = 3
	st, host, o := phone(t, `,"log":true`) // logging looks up every owner
	_, udpServer := listen(t, host)
	app := appUDP(t, st)
	other, otherServer := appUDP(t, st), udpServer()
	o.other.Store(int64(other.LocalAddr().(*net.UDPAddr).Port))
	other.WriteTo([]byte("x"), otherServer.LocalAddr()) // the idlest of all, but not app's
	otherSeen := recv(otherServer)
	if otherSeen == nil {
		t.Fatal("datagram lost")
	}
	var servers []net.PacketConn
	var seen net.Addr
	send := func(s net.PacketConn) {
		app.WriteTo([]byte("x"), s.LocalAddr())
		if seen = recv(s); seen == nil {
			t.Fatal("datagram lost")
		}
	}
	for range 3 {
		servers = append(servers, udpServer())
		send(servers[len(servers)-1])
	}
	send(servers[0]) // now servers[1] is the idlest
	servers = append(servers, udpServer())
	send(servers[3])
	for i, s := range servers {
		s.WriteTo([]byte("x"), seen)
		if got := recv(app) != nil; got != (i != 1) {
			t.Errorf("flow %d open = %v", i, got)
		}
	}
	otherServer.WriteTo([]byte("x"), otherSeen)
	if recv(other) == nil {
		t.Error("one app's flows evicted another's")
	}
	flowsMu.Lock()
	defer flowsMu.Unlock()
	if len(flows) != 4 || udpCount[7] != 3 || udpCount[8] != 1 {
		t.Errorf("%d flows, counts %v", len(flows), udpCount)
	}
}

// stuckUpstream never answers until released.
type stuckUpstream struct {
	waiting atomic.Int64
	release chan struct{}
}

func (u *stuckUpstream) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	u.waiting.Add(1)
	<-u.release
	return nil, errors.New("released")
}
func (*stuckUpstream) Address() string { return "stuck" }
func (*stuckUpstream) Close() error    { return nil }

// One app flooding a dead DNS server must neither pile up lookups nor block other apps.
func TestLookupsCappedPerApp(t *testing.T) {
	u := &stuckUpstream{release: make(chan struct{})}
	defer cur.Store(cur.Swap(&state{up: u}))
	q, _ := new(dns.Msg).SetQuestion("a.example.", dns.TypeA).Pack()
	answers := make(chan []byte, 1000)
	for range 1000 {
		go func() { answers <- resolve(q, 1, true) }()
	}
	for range 1000 - maxLookups {
		if <-answers != nil {
			t.Fatal("answered a query over the cap")
		}
	}
	go func() { answers <- resolve(q, 2, true) }()
	for i := 0; u.waiting.Load() != maxLookups+1; i++ {
		if i == 200 {
			t.Fatalf("%d lookups waiting", u.waiting.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(u.release)
	for range maxLookups + 1 {
		<-answers
	}
	if len(lookups.n) != 0 {
		t.Errorf("counts left behind: %v", lookups.n)
	}
}
