//go:build linux

// Package core is the gomobile-bound packet engine: a gVisor netstack on the
// VpnService tun fd that filters per app, answers all DNS and forwards the rest.
package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	mu  sync.Mutex // serialises Start, Reconfigure and Stop
	stk *stack.Stack
	tun int
)

func swap(s *state) {
	if old := cur.Swap(s); old != nil {
		// Queries already in flight still hold old; let them finish (upstream timeout is 5s).
		time.AfterFunc(10*time.Second, func() { old.up.Close() })
	}
}

// Start runs the engine on a tun fd; the engine takes ownership of fd.
func Start(fd, mtu int, cfg string, c Callback) error {
	mu.Lock()
	defer mu.Unlock()
	if stk != nil {
		unix.Close(fd)
		return errors.New("already running")
	}
	cb.Store(&c)
	var s *state
	started := false
	defer func() {
		if !started { // Stop() skips cleanup while stk is nil, so undo what newState brought up, even if it failed
			unix.Close(fd)
			if s != nil {
				s.up.Close()
			}
			closeTunnels()
		}
	}()
	s, err := newState(cfg)
	if err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: uint32(mtu)})
	if err != nil {
		return err
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	sack := tcpip.TCPSACKEnabled(true)
	st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	if err := attachTun(st, ep); err != nil {
		return err
	}
	// Accept packets for any destination and reply from it: we impersonate the whole internet.
	st.SetPromiscuousMode(1, true)
	st.SetSpoofing(1, true)
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st, 0, 4096, onTCP).HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st, onUDP).HandlePacket)
	swap(s)
	stk, tun = st, fd
	started = true
	logf("started, upstream %s", s.cfg.DNSUpstream)
	return nil
}

func attachTun(st *stack.Stack, ep stack.LinkEndpoint) error {
	if e := st.CreateNIC(1, ep); e != nil {
		// CreateNIC can fail before registration or while enabling the registered NIC.
		if _, duplicate := e.(*tcpip.ErrDuplicateNICID); duplicate || !st.HasNIC(1) {
			ep.Close()
		}
		st.Destroy()
		return fmt.Errorf("nic: %v", e)
	}
	return nil
}

// Reconfigure swaps settings without dropping the tunnel. Existing flows keep their verdicts.
func Reconfigure(cfg string) error {
	mu.Lock()
	defer mu.Unlock()
	if stk == nil {
		return nil // stopped or not started yet: Start reads the latest settings itself
	}
	s, err := newState(cfg)
	if err != nil {
		return err
	}
	swap(s)
	logf("reconfigured, upstream %s", s.cfg.DNSUpstream)
	return nil
}

func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if stk == nil {
		return
	}
	stk.Destroy()
	unix.Close(tun) // fdbased doesn't own the fd
	stk = nil
	swap(nil)
	ClearEvents()
	closeTunnels()
	logf("stopped")
}

// closeTunnels stops the WireGuard and Tailscale nodes, which outlive any one state snapshot.
func closeTunnels() {
	wgFor("")
	tsFor("", "", "", "")
}

func addrPort(a tcpip.Address, p uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), p)
}

// verdict returns the owning uid and, if the flow must be dropped, why (else "").
func verdict(s *state, proto int, src, dst netip.AddrPort) (int, string) {
	uid := -1
	if c := cb.Load(); c != nil && s.needsUID(dst.Port()) {
		uid = (*c).UidFor(proto, src.Addr().String(), int(src.Port()), dst.Addr().String(), int(dst.Port()))
	}
	why := s.blockReason(uid, proto == unix.IPPROTO_UDP, dst)
	if why != "" {
		name := "tcp"
		if proto == unix.IPPROTO_UDP {
			name = "udp"
		}
		logFlow(uid, name, dst, "block", why, nil)
	}
	return uid, why
}

func onTCP(r *tcp.ForwarderRequest) {
	s := cur.Load()
	id := r.ID()
	src, dst := addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort)
	if s == nil {
		r.Complete(true)
		return
	}
	uid, why := verdict(s, unix.IPPROTO_TCP, src, dst)
	if why != "" {
		r.Complete(true)
		return
	}
	if dst.Port() == 53 {
		if c := accept(r); c != nil {
			go serveDNSTCP(c, uid)
		}
		return
	}
	// Dial before accepting so an unreachable target becomes a clean RST to the app.
	out, rt, err := upstreamDial(s, uid, dst)
	logFlow(uid, "tcp", dst, "allow", rt, err)
	if err != nil {
		logf("dial %s: %v", dst, err)
		r.Complete(true)
		return
	}
	c := accept(r)
	if c == nil {
		out.Close()
		return
	}
	forwardTCP(s, c, out, dst)
}

func accept(r *tcp.ForwarderRequest) *gonet.TCPConn {
	var wq waiter.Queue
	ep, e := r.CreateEndpoint(&wq)
	if e != nil {
		r.Complete(true)
		return nil
	}
	r.Complete(false)
	return gonet.NewTCPConn(&wq, ep)
}

func onUDP(r *udp.ForwarderRequest) bool {
	s := cur.Load()
	id := r.ID()
	src, dst := addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort)
	if s == nil {
		return false // gVisor frees the cloned packet only on false or CreateEndpoint
	}
	// This runs on the packet processor, so the binder UID lookup waits for the goroutine.
	var wq waiter.Queue
	ep, e := r.CreateEndpoint(&wq)
	if e != nil {
		return true
	}
	go handleUDP(s, &udpFlow{UDPConn: gonet.NewUDPConn(&wq, ep), ep: ep, wq: &wq}, src, dst)
	return true
}

func handleUDP(s *state, c *udpFlow, src, dst netip.AddrPort) {
	defer c.Close()
	uid, why := verdict(s, unix.IPPROTO_UDP, src, dst)
	switch {
	case why != "":
		// Swallow the flow until it goes quiet, so retransmits hit this endpoint
		// instead of the forwarder (one lookup and one log event per flow).
		c.receive(nil)
	case dst.Port() == 53:
		serveDNSUDP(c, uid)
	default:
		forwardUDP(s, c, uid, dst)
	}
}

// resolve answers one DNS query: sinkhole if blocked, else ask the secure upstream.
func resolve(q []byte, uid int, udp bool) []byte {
	s := cur.Load()
	m := new(dns.Msg)
	if s == nil || m.Unpack(q) != nil {
		return nil
	}
	resp := new(dns.Msg)
	if len(m.Question) != 1 {
		out, _ := resp.SetRcode(m, dns.RcodeFormatError).Pack()
		return out
	}
	name := normName(m.Question[0].Name)
	why := dnsDecision(s, name)
	ev := event{UID: uid, Proto: "dns", Host: name, Action: "allow"}
	if why != "" {
		resp.SetRcode(m, dns.RcodeNameError)
		ev.Action, ev.Reason = "block", why
	} else if r, err := s.up.Exchange(context.Background(), m); err != nil {
		logf("dns %v: %v", m.Question, err)
		resp.SetRcode(m, dns.RcodeServerFailure)
		ev.Action, ev.Err = "fail", err.Error()
	} else {
		r.Id = m.Id
		resp = r
		noteAnswer(r)
	}
	record(ev)
	size := dns.MaxMsgSize
	if udp {
		size = dns.MinMsgSize
		if o := m.IsEdns0(); o != nil {
			size = int(o.UDPSize())
		}
	}
	resp.Truncate(size) // compresses first, and tells the client to retry over TCP if that's not enough
	out, _ := resp.Pack()
	return out
}

func serveDNSTCP(c net.Conn, uid int) {
	defer c.Close()
	dc := &dns.Conn{Conn: c}
	for {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		q, err := dc.ReadMsgHeader(nil)
		if err != nil {
			return
		}
		a := resolve(q, uid, false)
		if a == nil {
			return
		}
		if _, err := dc.Write(a); err != nil {
			return
		}
	}
}

var udpIdle = 60 * time.Second

type udpFlow struct {
	*gonet.UDPConn
	ep   tcpip.Endpoint
	wq   *waiter.Queue
	last atomic.Int64 // unix ns of the latest datagram either way
}

func (c *udpFlow) touch() { c.last.Store(time.Now().UnixNano()) }

func (c *udpFlow) Write(b []byte) (int, error) {
	c.touch()
	return c.UDPConn.Write(b)
}

// receive returns once neither side has sent anything for udpIdle, or the flow is closed.
// Read directly into a growing buffer so small datagrams stay small without truncating large ones.
func (c *udpFlow) receive(f func([]byte)) {
	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventErr)
	c.wq.EventRegister(&entry)
	defer c.wq.EventUnregister(&entry)
	c.touch()
	timer := time.NewTimer(udpIdle)
	defer timer.Stop()
	var buf bytes.Buffer
	dst := io.Discard
	if f != nil {
		dst = &buf
	}
	for {
		buf.Reset()
		_, err := c.ep.Read(dst, tcpip.ReadOptions{})
		if _, blocked := err.(*tcpip.ErrWouldBlock); blocked {
			left := udpIdle - time.Since(time.Unix(0, c.last.Load()))
			if left <= 0 {
				return
			}
			timer.Reset(left)
			select {
			case <-ready:
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			return
		}
		c.touch()
		if f != nil {
			f(buf.Bytes())
		}
	}
}

func serveDNSUDP(c *udpFlow, uid int) {
	c.receive(func(q []byte) {
		q = append([]byte(nil), q...)
		go func() {
			if a := resolve(q, uid, true); a != nil {
				c.Write(a)
			}
		}()
	})
}

func forwardUDP(s *state, c *udpFlow, uid int, dst netip.AddrPort) {
	// shortcut: with a proxy UDP still goes direct (no SOCKS5 UDP ASSOCIATE); WireGuard does carry UDP.
	var out net.Conn
	var err error
	rt := "direct"
	if ts, via := viaTS(s, uid, dst); ts != nil {
		rt = via
		out, err = ts.dial("udp", dst)
	} else if wg := viaWG(s, uid, dst); wg != nil {
		rt = "wireguard"
		out, err = wg.tnet.DialUDPAddrPort(netip.AddrPort{}, dst)
	} else {
		out, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	}
	logFlow(uid, "udp", dst, "allow", rt, err)
	if err != nil {
		return
	}
	defer out.Close()
	if s.cfg.FakeQUIC && dst.Port() == 443 {
		fakeUDP(out, s.cfg.FakeTTL) // the app's first datagram is already waiting, so this goes ahead of it
	}
	go func() {
		defer c.Close()
		if sock, ok := out.(*net.UDPConn); ok {
			directReplies(sock, c)
			return
		}
		// Tunnel sockets expose only blocking reads, so reserve space for a whole datagram.
		buf := make([]byte, 65535)
		for {
			n, err := out.Read(buf)
			if err != nil {
				return
			}
			c.Write(buf[:n])
		}
	}()
	c.receive(func(b []byte) { out.Write(b) })
}

var replyBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

func directReplies(sock *net.UDPConn, dst io.Writer) {
	raw, err := sock.SyscallConn()
	if err != nil {
		return
	}
	var buf *[65535]byte
	var n int
	read := func(fd uintptr) bool {
		buf = replyBuffers.Get().(*[65535]byte)
		for {
			n, _, err = unix.Recvfrom(int(fd), buf[:], unix.MSG_DONTWAIT)
			if err != unix.EINTR {
				break
			}
		}
		if err == unix.EAGAIN {
			// Release the buffer before the runtime parks this idle socket.
			replyBuffers.Put(buf)
			buf = nil
			return false
		}
		return true
	}
	for {
		if raw.Read(read) != nil {
			return
		}
		if err != nil {
			replyBuffers.Put(buf)
			return
		}
		dst.Write(buf[:n])
		replyBuffers.Put(buf)
		buf = nil
	}
}

var halfCloseIdle = 5 * time.Minute

// meter counts the bytes read from a conn.
type meter struct {
	net.Conn
	n atomic.Int64
}

func (m *meter) Read(b []byte) (int, error) {
	n, err := m.Conn.Read(b)
	m.n.Add(int64(n))
	return n, err
}

func forwardTCP(s *state, c *gonet.TCPConn, out net.Conn, dst netip.AddrPort) {
	defer c.Close()
	defer out.Close()

	// Server->client starts first so server-speaks-first protocols aren't stalled by firstFlight.
	done := make(chan struct{})
	replies := &meter{Conn: out}
	go func() {
		io.Copy(c, replies)
		c.CloseWrite()
		close(done)
	}()

	// Desync only touches the client's first flight; everything after is a plain copy.
	var head, tail []byte
	var plan sendPlan
	switch {
	case dst.Port() == 443 && (s.cfg.TLSMethod != "" || s.cfg.TLSFrag):
		head, tail = desyncTLS(firstFlight(c), s.cfg.TLSMethod != "", s.cfg.TLSFrag)
		plan = s.tlsPlan
	case dst.Port() == 80 && s.cfg.HostTricks:
		head, tail = desyncHTTP(firstFlight(c))
	}
	if len(head) > 0 && writeFirstFlight(out, head, tail, plan) != nil {
		return
	}
	if _, err := io.Copy(out, c); err != nil {
		return // the app reset, or the engine stopped: nobody is left to read the server's half
	}
	if tc, ok := out.(halfCloseConn); ok {
		tc.CloseWrite()
	}
	// The app may be gone for good, which looks the same as a half-close, so a server that goes quiet is dropped.
	for {
		before := replies.n.Load()
		select {
		case <-done:
			return
		case <-time.After(halfCloseIdle):
			if replies.n.Load() == before {
				return
			}
		}
	}
}

// firstFlight reads the client's opening bytes, waiting for a whole TLS record
// when the stream starts with one so the SNI can be located.
func firstFlight(c net.Conn) []byte {
	buf := make([]byte, 0, 16*1024+5)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	for {
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil || len(buf) == cap(buf) || len(buf) > 0 && buf[0] != 0x16 || len(buf) >= 5 && recordLen(buf) <= len(buf) {
			return buf
		}
	}
}
