package core

import (
	"net"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

// natKey is one app socket on one route.
type natKey struct {
	src netip.AddrPort
	wg  *wgTunnel // nil = direct
}

// udpNAT is the one outgoing socket behind an app's socket, whatever it talks to, so every server
// sees the same port and apps can connect to each other directly (RFC 4787, endpoint-independent
// mapping). Only addresses the app has a flow to can answer, so each one has passed the firewall.
type udpNAT struct {
	key   natKey
	conn  net.PacketConn
	flows map[netip.AddrPort]*udpFlow // by destination, guarded by natMu
}

var (
	natMu sync.Mutex
	nats  = map[natKey]*udpNAT{}
)

// joinNAT adds c, a flow to dst, to its app socket's NAT, opening that if it's the first.
func joinNAT(key natKey, dst netip.AddrPort, c *udpFlow) (*udpNAT, error) {
	natMu.Lock()
	defer natMu.Unlock()
	n := nats[key]
	if n == nil {
		conn, err := listenUDP(key)
		if err != nil {
			return nil, err
		}
		n = &udpNAT{key: key, conn: conn, flows: map[netip.AddrPort]*udpFlow{}}
		nats[key] = n
		go n.replies()
	}
	n.flows[dst] = c
	return n, nil
}

func listenUDP(key natKey) (net.PacketConn, error) {
	if key.wg != nil {
		return key.wg.listenUDP(key.src.Addr().Is6())
	}
	network := "udp4"
	if key.src.Addr().Is6() {
		network = "udp6"
	}
	return net.ListenUDP(network, nil)
}

// leave removes c, and closes the socket with its last flow. Call it before closing c: from then on
// a new flow may take its place.
func (n *udpNAT) leave(dst netip.AddrPort, c *udpFlow) {
	natMu.Lock()
	defer natMu.Unlock()
	if n.flows[dst] == c {
		delete(n.flows, dst)
	}
	if len(n.flows) == 0 {
		n.drop()
	}
}

// drop needs natMu.
func (n *udpNAT) drop() {
	if nats[n.key] == n {
		delete(nats, n.key)
	}
	n.conn.Close()
}

func (n *udpNAT) replies() {
	deliver := func(b []byte, from netip.AddrPort) {
		natMu.Lock()
		c := n.flows[from]
		natMu.Unlock()
		if c != nil {
			c.Write(b)
		}
	}
	if sock, ok := n.conn.(*net.UDPConn); ok {
		directReplies(sock, deliver)
	} else {
		// Tunnel sockets expose only blocking reads, so reserve space for a whole datagram.
		buf := make([]byte, 65535)
		for {
			m, from, err := n.conn.ReadFrom(buf)
			if err != nil {
				break
			}
			deliver(buf[:m], from.(*net.UDPAddr).AddrPort())
		}
	}
	// Closed by the last flow, or the tunnel is gone: then the flows go too, and start afresh.
	natMu.Lock()
	defer natMu.Unlock()
	n.drop()
	for _, c := range n.flows {
		c.Close()
	}
}

var replyBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

func directReplies(sock *net.UDPConn, deliver func([]byte, netip.AddrPort)) {
	raw, err := sock.SyscallConn()
	if err != nil {
		return
	}
	var buf *[65535]byte
	var n int
	var from unix.Sockaddr
	read := func(fd uintptr) bool {
		buf = replyBuffers.Get().(*[65535]byte)
		for {
			n, from, err = unix.Recvfrom(int(fd), buf[:], unix.MSG_DONTWAIT)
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
		switch a := from.(type) {
		case *unix.SockaddrInet4:
			deliver(buf[:n], netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)))
		case *unix.SockaddrInet6:
			deliver(buf[:n], netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port)))
		}
		replyBuffers.Put(buf)
		buf = nil
	}
}
