package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdev "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgnet "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func keypair(t *testing.T) (priv, pub []byte) {
	priv = make([]byte, 32)
	rand.Read(priv)
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

var b64 = base64.StdEncoding.EncodeToString

func TestParseWG(t *testing.T) {
	_, pub := keypair(t)
	priv, _ := keypair(t)
	conf := fmt.Sprintf(`
[Interface]
Jc = 4
PrivateKey = %s   # comment
Address = 10.64.0.2/32, fd00::2/128
DNS = 10.64.0.1
MTU = 1380

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = vpn.example:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, b64(priv), b64(pub), b64(pub))
	c, err := parseWG(conf)
	if err != nil {
		t.Fatal(err)
	}
	if c.mtu != 1380 || len(c.addrs) != 2 || !c.routes(netip.MustParseAddr("1.2.3.4")) {
		t.Fatalf("parsed %+v", c)
	}
	for _, want := range []string{
		"private_key=" + hex.EncodeToString(priv), "public_key=" + hex.EncodeToString(pub),
		"allowed_ip=::/0", "persistent_keepalive_interval=25",
	} {
		if !strings.Contains(c.uapi, want+"\n") {
			t.Errorf("uapi missing %q:\n%s", want, c.uapi)
		}
	}
	if p := c.peers[0]; p.host != "vpn.example" || p.port != 51820 || strings.Contains(c.uapi, "endpoint=") {
		t.Errorf("endpoint name must wait for connectLater: %q %d", p.host, p.port)
	}
	pk := strings.Index(c.uapi, "public_key=")
	for _, dev := range []string{"private_key=", "jc=4\n"} {
		if j := strings.Index(c.uapi, dev); j < 0 || j > pk {
			t.Errorf("%q must be a device line before the peer:\n%s", dev, c.uapi)
		}
	}

	split, _ := parseWG(strings.Replace(conf, "0.0.0.0/0, ::/0", "10.0.0.0/8", 1))
	if split.routes(netip.MustParseAddr("1.2.3.4")) || !split.routes(netip.MustParseAddr("10.1.2.3")) {
		t.Error("split tunnel AllowedIPs not honoured")
	}

	for _, bad := range []string{"", "[Interface]\nPrivateKey = nope", "[Peer]\nPublicKey = " + b64(pub)} {
		if _, err := parseWG(bad); err == nil {
			t.Errorf("want error for %q", bad)
		}
	}
}

// peerDev and peerNet are what upstream wireguard-go and amneziawg-go share.
type peerDev interface {
	IpcSet(string) error
	IpcGet() (string, error)
	Up() error
	Close()
}

type peerNet interface {
	ListenTCPAddrPort(netip.AddrPort) (*gonet.TCPListener, error)
	ListenUDPAddrPort(netip.AddrPort) (*gonet.UDPConn, error)
}

// echoPeer starts an in-process WireGuard server at 10.9.0.1 with TCP and UDP echo
// on :7, and returns its UDP port. awg is extra device UAPI; non-empty runs the
// server on amneziawg-go, empty on upstream wireguard-go (plain-WireGuard interop).
func echoPeer(t *testing.T, sPriv, cPub []byte, awg string) string {
	addrs := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	var (
		srv  peerDev
		snet peerNet
	)
	if awg == "" {
		stun, n, err := netstack.CreateNetTUN(addrs, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		srv, snet = device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "")), n
	} else {
		stun, n, err := awgnet.CreateNetTUN(addrs, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		srv, snet = awgdev.NewDevice(stun, awgconn.NewDefaultBind(), awgdev.NewLogger(awgdev.LogLevelSilent, "")), n
	}
	t.Cleanup(srv.Close)
	if err := srv.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n%spublic_key=%s\nallowed_ip=10.9.0.2/32\n",
		hex.EncodeToString(sPriv), awg, hex.EncodeToString(cPub))); err != nil {
		t.Fatal(err)
	}
	if err := srv.Up(); err != nil {
		t.Fatal(err)
	}
	st, _ := srv.IpcGet()
	var port string
	for _, l := range strings.Split(st, "\n") {
		if v, ok := strings.CutPrefix(l, "listen_port="); ok {
			port = v
		}
	}

	l, err := snet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	u, err := snet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(b[:n], a)
		}
	}()
	return port
}

// TestWireGuardLoopback runs a real handshake against an in-process peer and
// pushes TCP and UDP through the tunnel: once against plain WireGuard, once with
// AmneziaWG obfuscation on both ends.
func TestWireGuardLoopback(t *testing.T) {
	for _, tc := range []struct{ name, iface string }{
		{"wireguard", ""},
		{"amneziawg", "Jc=4\nJmin=40\nJmax=70\nS1=15\nS2=18\nH1=123456\nH2=234567\nH3=345678\nH4=456789\n"},
	} {
		t.Run(tc.name, func(t *testing.T) { loopback(t, tc.iface) })
	}
}

func loopback(t *testing.T, iface string) {
	sPriv, sPub := keypair(t)
	cPriv, cPub := keypair(t)
	port := echoPeer(t, sPriv, cPub, strings.ToLower(iface))

	conf := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.9.0.2/32\n%s[Peer]\nPublicKey=%s\nEndpoint=127.0.0.1:%s\nAllowedIPs=10.9.0.0/24\n",
		b64(cPriv), iface, b64(sPub), port)
	if WgHandshakeAge() != -2 {
		t.Fatal("want -2 before start")
	}
	tun := wgFor(true, conf)
	if tun.err != nil {
		t.Fatal(tun.err)
	}
	defer wgFor(false, "")
	// No traffic yet: the startup kick alone must complete a handshake.
	for i := 0; WgHandshakeAge() < 0; i++ {
		if i == 50 {
			t.Fatal("no handshake without traffic")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if wgFor(true, conf) != tun {
		t.Fatal("same config must reuse the running tunnel")
	}

	s := &state{wg: tun, cfg: config{RouteMode: "wg", RouteAll: true}}
	dst := netip.MustParseAddrPort("10.9.0.1:7")
	if s.route(1, netip.MustParseAddrPort("1.1.1.1:443")) != "direct" {
		t.Fatal("dst outside AllowedIPs must go direct")
	}
	c, rt, err := upstreamDial(s, 1, dst)
	if err != nil || rt != "wireguard" {
		t.Fatal(rt, err)
	}
	defer c.Close()
	c.Write([]byte("over wireguard"))
	got := make([]byte, 14)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "over wireguard" {
		t.Fatalf("tcp echo: %q %v", got, err)
	}

	uc, err := tun.listenUDP(false)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.WriteTo([]byte("udp"), net.UDPAddrFromAddrPort(dst))
	uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 16)
	if n, _, err := uc.ReadFrom(b); err != nil || string(b[:n]) != "udp" {
		t.Fatalf("udp echo: %q %v", b[:n], err)
	}

	if age := WgHandshakeAge(); age < 0 || age > 5 {
		t.Fatalf("handshake age %d", age)
	}
}

func TestParseWGPeers(t *testing.T) {
	_, k1 := keypair(t)
	_, k2 := keypair(t)
	iface := "[Interface]\nPrivateKey=" + b64(k1) + "\nAddress=10.0.0.2\n"
	c, err := parseWG(iface + "[Peer]\nPublicKey=" + b64(k1) + "\nAllowedIPs=10.1.0.0/16\n[Peer]\nEndpoint=192.0.2.2:2\nAllowedIPs=10.2.0.1\nPersistentKeepalive=off\nPublicKey=" + b64(k2) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	want := "public_key=" + hex.EncodeToString(k1) + "\nreplace_allowed_ips=true\nallowed_ip=10.1.0.0/16\n" +
		"public_key=" + hex.EncodeToString(k2) + "\nreplace_allowed_ips=true\nendpoint=192.0.2.2:2\nallowed_ip=10.2.0.1/32\npersistent_keepalive_interval=0\n"
	if !strings.HasSuffix(c.uapi, want) {
		t.Errorf("got:\n%s\nwant suffix:\n%s", c.uapi, want)
	}
	if _, err := parseWG(iface + "[Peer]\nAllowedIPs=::/0\n"); err == nil {
		t.Error("a peer without a key must fail")
	}
	if _, err := parseWG("[Interface]\nPrivateKey=secretTypo\n"); err == nil || strings.Contains(err.Error(), "secretTypo") {
		t.Errorf("error must not quote the key: %v", err)
	}
}

func TestDefaultRouteClaimsEverything(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		allowed string
		peers   int
		v4, v6  bool
	}{
		{"0.0.0.0/0", 1, true, true},
		{"::/0", 1, true, true},
		{"0.0.0.0/0", 2, true, false},
		{"0.0.0.0/1,128.0.0.0/1", 1, true, false},
		{"10.0.0.0/8", 1, false, false},
	} {
		c := &wgConfig{peers: make([]*wgPeer, tc.peers)}
		for _, p := range strings.Split(tc.allowed, ",") {
			c.allowed = append(c.allowed, netip.MustParsePrefix(p))
		}
		if g4, g6 := c.routes(v4), c.routes(v6); g4 != tc.v4 || g6 != tc.v6 {
			t.Errorf("%s with %d peers: v4 %v v6 %v, want %v %v", tc.allowed, tc.peers, g4, g6, tc.v4, tc.v6)
		}
	}
}

// A tunnel started before its endpoint's name resolves must connect once it does.
func TestWireGuardLateEndpoint(t *testing.T) {
	sPriv, sPub := keypair(t)
	cPriv, cPub := keypair(t)
	awg := "jc=4\njmin=40\njmax=70\ns1=15\ns2=18\nh1=123456\nh2=234567\nh3=345678\nh4=456789\n"
	port := echoPeer(t, sPriv, cPub, awg)
	c, err := parseWG(fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.9.0.2\n%s[Peer]\nPublicKey=%s\nEndpoint=vpn.example:%s\nAllowedIPs=0.0.0.0/0\n", b64(cPriv), awg, b64(sPub), port))
	if err != nil {
		t.Fatal(err)
	}
	tries := 0
	tun, err := startWG(c, func(string) (netip.Addr, error) {
		if tries++; tries == 1 {
			return netip.Addr{}, errors.New("offline")
		}
		return netip.MustParseAddr("127.0.0.1"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.dev.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tun.tnet.dialTCP(ctx, netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	v6, err := tun.listenUDP(true)
	if err != nil {
		t.Fatal(err)
	}
	defer v6.Close()
	if _, err := v6.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:443"))); err == nil {
		t.Error("a v4-only tunnel must refuse v6")
	}
}

// Closing a tunnel while flows are sending used to panic inside amneziawg-go's netstack.
func TestWireGuardCloseUnderLoad(t *testing.T) {
	priv, pub := keypair(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2\n[Peer]\nPublicKey=%s\nEndpoint=127.0.0.1:9\nAllowedIPs=0.0.0.0/0\n", b64(priv), b64(pub))
	for range 100 {
		c, err := parseWG(conf)
		if err != nil {
			t.Fatal(err)
		}
		tun, err := startWG(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		for range 8 {
			go func() {
				u, err := tun.listenUDP(false)
				to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443"))
				for b := make([]byte, 1200); err == nil; {
					_, err = u.WriteTo(b, to)
				}
			}()
		}
		time.Sleep(3 * time.Millisecond)
		tun.dev.Close()
	}
}

func TestParseWGSettings(t *testing.T) {
	priv, pub := keypair(t)
	conf := func(iface, peer string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2\n%s\n[Peer]\nPublicKey=%s\nEndpoint=192.0.2.1:1\n%s\n", b64(priv), iface, b64(pub), peer)
	}
	const all = "AllowedIPs=0.0.0.0/0"
	for name, bad := range map[string]string{
		"misspelled AllowedIPs": conf("", "AllowedIP=0.0.0.0/0"),
		"no AllowedIPs":         conf("", ""),
		"unknown interface key": conf("Jx=4", all),
		"peer key in interface": conf(all, all),
	} {
		if _, err := parseWG(bad); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// Every setting the official AmneziaWG app knows must reach the device, which validates it.
	c, err := parseWG(conf(`DNS = 1.1.1.1, corp.example
ListenPort = 51820
PostUp = iptables -A FORWARD -i %i -j ACCEPT
ExcludedApplications = com.example
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 23
H1 = 100-200
H2 = 300
H3 = 400
H4 = 500
I1 = <b 0xc0ff><r 16>
HeaderProtectionKey = `+b64(priv)+`
ContentPaddingAddition = 1-16
RekeyAfterTime = 100-120
RekeyTimeout = 5
RejectAfterTime = 180
KeepaliveTimeout = 10
MaxHandshakeAttempts = 18
RandomTrailers = on
DisableCookies = off`, all+"\nPersistentKeepalive=25-35"))
	if err != nil {
		t.Fatal(err)
	}
	if c.mtu != 1280 {
		t.Errorf("default MTU %d", c.mtu)
	}
	tun, err := startWG(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.dev.Close()
	for _, want := range []string{"random_trailers=1\n", "disable_cookies=0\n", "persistent_keepalive_interval=25-35\n", "header_protection_key=" + hex.EncodeToString(priv)} {
		if !strings.Contains(c.uapi, want) {
			t.Errorf("uapi lacks %q", want)
		}
	}
}

// A selected config that can't run must block the traffic meant for it and nothing else.
func TestWireGuardBrokenConfig(t *testing.T) {
	defer wgFor(false, "")
	web := netip.MustParseAddrPort("192.0.2.1:443")
	load := func(conf string) *state {
		js, _ := json.Marshal(map[string]any{"dnsUpstream": "https://dns.example/dns-query", "dnsBootstrap": []string{"192.0.2.53"}, "routeMode": "wg", "wgConf": conf, "routeUids": []int{7}})
		s, err := newState(string(js))
		if err != nil {
			t.Fatalf("a bad tunnel must not reject the whole config: %v", err)
		}
		t.Cleanup(func() { s.up.Close() })
		return s
	}
	for _, conf := range []string{"", "[Interface]\nnonsense"} {
		s := load(conf)
		if c, rt, err := upstreamDial(s, 7, web); err == nil || c != nil || rt != "wireguard" {
			t.Errorf("%q: tcp flow must be refused", conf)
		}
		if c, err := s.wg.listenUDP(false); err == nil || c != nil {
			t.Errorf("%q: udp flow must be refused", conf)
		}
		if s.route(8, web) != "direct" {
			t.Errorf("%q: an app that isn't routed must go direct", conf)
		}
		if len(s.problems) != 1 || WgHandshakeAge() != -2 {
			t.Errorf("%q: problems %q, age %d", conf, s.problems, WgHandshakeAge())
		}
	}
	// Switching between names that don't resolve must still follow the selection.
	priv, pub := keypair(t)
	for _, host := range []string{"a.invalid", "b.invalid"} {
		conf := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2\n[Peer]\nPublicKey=%s\nEndpoint=%s:1\nAllowedIPs=0.0.0.0/0\n", b64(priv), b64(pub), host)
		if s := load(conf); s.wg.peers[0].host != host || len(s.problems) != 0 {
			t.Errorf("selected %s, engine runs %+v, problems %q", host, s.wg.peers[0], s.problems)
		}
	}
}

func TestPreferV4(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if preferV4([]netip.Addr{v6, v4}) != v4 || preferV4([]netip.Addr{v6}) != v6 {
		t.Error("want v4 when there is one, else v6")
	}
}

func TestParseWGRepeats(t *testing.T) {
	priv, _ := keypair(t)
	_, a := keypair(t)
	_, b := keypair(t)
	peer := func(key []byte, rest string) string { return "[Peer]\nPublicKey=" + b64(key) + "\n" + rest + "\n" }
	head := "[Interface]\nPrivateKey=" + b64(priv) + "\nAddress=10.0.0.2\n"

	// The device knows peers by key: it would drop the first one's IPs, and v6 would skip a tunnel with a /0.
	if _, err := parseWG(head + peer(a, "AllowedIPs=10.1.0.0/16") + peer(a, "AllowedIPs=0.0.0.0/0")); err == nil || !strings.Contains(err.Error(), "same PublicKey") {
		t.Errorf("repeated peer: err %v", err)
	}

	// The last endpoint counts, whichever form each one has.
	for _, tc := range []struct{ first, last, host, uapi string }{
		{"old.example:1", "192.0.2.1:2", "", "endpoint=192.0.2.1:2\n"},
		{"192.0.2.1:2", "new.example:1", "new.example", ""},
		{"192.0.2.1:1", "192.0.2.2:2", "", "endpoint=192.0.2.2:2\n"},
	} {
		c, err := parseWG(head + peer(a, "Endpoint="+tc.first+"\nEndpoint="+tc.last+"\nAllowedIPs=0.0.0.0/0"))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		if tc.uapi != "" {
			n = 1
		}
		if c.peers[0].host != tc.host || !strings.Contains(c.uapi, tc.uapi) || strings.Count(c.uapi, "endpoint=") != n {
			t.Errorf("%s then %s: host %q, uapi:\n%s", tc.first, tc.last, c.peers[0].host, c.uapi)
		}
	}

	// However long a line is, what follows it still counts.
	c, err := parseWG(head + peer(a, "AllowedIPs=10.1.0.0/16") + "#" + strings.Repeat("x", 1<<17) + "\n" + peer(b, "AllowedIPs=10.2.0.0/16"))
	if err != nil || len(c.peers) != 2 || !c.routes(netip.MustParseAddr("10.2.0.1")) {
		t.Errorf("long line cut the config short: %v", err)
	}
}
