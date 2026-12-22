package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// wgTun is a netstack behind a WireGuard device. It replaces amneziawg-go's tun/netstack, which
// panics (send on closed channel) when the device closes while flows are sending.
type wgTun struct {
	st     *stack.Stack
	ep     *channel.Endpoint
	mtu    int
	events chan awgtun.Event
	ctx    context.Context
	cancel context.CancelFunc
}

func newWGTun(addrs []netip.Addr, mtu int) (*wgTun, error) {
	t := &wgTun{
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
			HandleLocal:        true,
		}),
		ep: channel.New(1024, uint32(mtu), ""), mtu: mtu, events: make(chan awgtun.Event, 1),
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	sack := tcpip.TCPSACKEnabled(true)
	t.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	if err := t.setup(addrs); err != nil {
		t.Close()
		return nil, err
	}
	t.events <- awgtun.EventUp
	return t, nil
}

func (t *wgTun) setup(addrs []netip.Addr) error {
	if e := t.st.CreateNIC(1, t.ep); e != nil {
		return fmt.Errorf("nic: %v", e)
	}
	for _, a := range addrs {
		fa, proto := fullAddr(netip.AddrPortFrom(a, 0))
		if e := t.st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: fa.Addr.WithPrefix()}, stack.AddressProperties{}); e != nil {
			return fmt.Errorf("address %s: %v", a, e)
		}
		dst := header.IPv4EmptySubnet
		if a.Is6() {
			dst = header.IPv6EmptySubnet
		}
		t.st.AddRoute(tcpip.Route{Destination: dst, NIC: 1})
	}
	return nil
}

func fullAddr(a netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv4.ProtocolNumber
	if a.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}, proto
}

func (t *wgTun) dialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	fa, proto := fullAddr(dst)
	c, err := gonet.DialContextTCP(ctx, t.st, fa, proto)
	if err != nil {
		return nil, err
	}
	return &wgConn{c, t.st}, nil
}

// wgConn adds net.TCPConn's SetLinger to gonet's conn, which hides its endpoint.
type wgConn struct {
	*gonet.TCPConn
	st *stack.Stack
}

func (c *wgConn) SetLinger(sec int) error {
	l, lok := c.LocalAddr().(*net.TCPAddr)
	r, rok := c.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		return net.ErrClosed
	}
	la, proto := fullAddr(l.AddrPort())
	ra, _ := fullAddr(r.AddrPort())
	ep, ok := c.st.FindTransportEndpoint(proto, tcp.ProtocolNumber, stack.TransportEndpointID{
		LocalAddress: la.Addr, LocalPort: la.Port, RemoteAddress: ra.Addr, RemotePort: ra.Port}, 1).(tcpip.Endpoint)
	if !ok {
		return net.ErrClosed
	}
	ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: sec >= 0, Timeout: time.Duration(sec) * time.Second})
	return nil
}

// listenUDP opens a socket that can send to any address of its family.
func (t *wgTun) listenUDP(v6 bool) (*gonet.UDPConn, error) {
	proto := ipv4.ProtocolNumber
	if v6 {
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialUDP(t.st, &tcpip.FullAddress{}, nil, proto)
}

// Read hands the device the next packet our flows sent.
func (t *wgTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := t.ep.ReadContext(t.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	n, err := view.Read(bufs[0][offset:])
	sizes[0] = n
	return 1, err
}

// Write delivers packets the device decrypted to our flows.
func (t *wgTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		proto := header.IPv4ProtocolNumber
		switch b[0] >> 4 {
		case 4:
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return 0, syscall.EAFNOSUPPORT
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		t.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (t *wgTun) Close() error {
	t.cancel()
	t.st.RemoveNIC(1)
	t.st.Close()
	t.ep.Close()
	close(t.events)
	return nil
}

func (t *wgTun) File() *os.File              { return nil }
func (t *wgTun) MTU() (int, error)           { return t.mtu, nil }
func (t *wgTun) Name() (string, error)       { return "wg", nil }
func (t *wgTun) Events() <-chan awgtun.Event { return t.events }
func (t *wgTun) BatchSize() int              { return 1 }
