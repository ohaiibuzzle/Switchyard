package core

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

type wgConfig struct {
	addrs   []netip.Addr
	mtu     int
	uapi    string // IPC "set" body: device lines, then peers
	allowed []netip.Prefix
	peers   []*wgPeer
}

type wgPeer struct {
	key  string // hex public key
	uapi strings.Builder
	addr netip.AddrPort // the endpoint, or
	host string         // its name for connectLater to look up, with port
	port uint16
}

func wgKey(b64 string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(k) != 32 {
		return "", errors.New("bad key")
	}
	return hex.EncodeToString(k), nil
}

// awgKeys maps AmneziaWG's [Interface] settings to UAPI; IpcSet validates the values.
var awgKeys = map[string]string{
	"jc": "jc", "jmin": "jmin", "jmax": "jmax",
	"s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4",
	"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
	"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

var onOff = map[string]string{"on": "1", "yes": "1", "off": "0", "no": "0"}

// parseWG reads a wg-quick style config. Settings for DNS (ours) and for a kernel interface (we have
// none) are ignored; an unknown one is an error, since a misspelled AllowedIPs would bypass the tunnel.
func parseWG(s string) (*wgConfig, error) {
	c := &wgConfig{mtu: 1280} // what the official Android apps default to; fits mobile networks
	// UAPI wants device keys before the first public_key, so the sections build separately.
	var dev strings.Builder
	var peer *wgPeer
	hasKey := false
	section := ""
	for n, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peer = &wgPeer{}
				c.peers = append(c.peers, peer)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad line %d", n+1)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		list := func() []string {
			var out []string
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					out = append(out, x)
				}
			}
			return out
		}
		if uapi := awgKeys[k]; uapi != "" && section == "interface" {
			if b, ok := onOff[strings.ToLower(v)]; ok {
				v = b
			}
			fmt.Fprintf(&dev, "%s=%s\n", uapi, v)
			continue
		}
		switch section + "." + k {
		case "interface.dns", "interface.listenport", "interface.table", "interface.fwmark", "interface.saveconfig",
			"interface.preup", "interface.postup", "interface.predown", "interface.postdown",
			"interface.includedapplications", "interface.excludedapplications":
		case "interface.privatekey":
			h, err := wgKey(v)
			if err != nil {
				return nil, fmt.Errorf("PrivateKey: %w", err)
			}
			fmt.Fprintf(&dev, "private_key=%s\nreplace_peers=true\n", h)
			hasKey = true
		case "interface.headerprotectionkey":
			h, err := wgKey(v)
			if err != nil {
				return nil, fmt.Errorf("HeaderProtectionKey: %w", err)
			}
			fmt.Fprintf(&dev, "header_protection_key=%s\n", h)
		case "interface.address":
			for _, a := range list() {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					ip, err2 := netip.ParseAddr(a)
					if err2 != nil {
						return nil, fmt.Errorf("Address %q: %w", a, err)
					}
					p = netip.PrefixFrom(ip, ip.BitLen())
				}
				c.addrs = append(c.addrs, p.Addr())
			}
		case "interface.mtu":
			m, err := strconv.Atoi(v)
			if err != nil || m < 576 || m > 1500 {
				return nil, fmt.Errorf("bad MTU %q", v)
			}
			c.mtu = m
		case "peer.publickey":
			h, err := wgKey(v)
			if err != nil {
				return nil, fmt.Errorf("PublicKey: %w", err)
			}
			peer.key = h
		case "peer.presharedkey":
			h, err := wgKey(v)
			if err != nil {
				return nil, fmt.Errorf("PresharedKey: %w", err)
			}
			fmt.Fprintf(&peer.uapi, "preshared_key=%s\n", h)
		case "peer.endpoint":
			host, port, err := net.SplitHostPort(v)
			if err != nil {
				return nil, fmt.Errorf("Endpoint %q: %w", v, err)
			}
			p, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("Endpoint port %q", port)
			}
			// The last one counts, so it replaces both forms.
			if ip, err := netip.ParseAddr(host); err != nil {
				peer.addr, peer.host, peer.port = netip.AddrPort{}, host, uint16(p)
			} else {
				peer.addr, peer.host = netip.AddrPortFrom(ip, uint16(p)), ""
			}
		case "peer.allowedips":
			for _, a := range list() {
				p, ok := parsePrefix(a)
				if !ok {
					return nil, fmt.Errorf("bad AllowedIPs %q", a)
				}
				fmt.Fprintf(&peer.uapi, "allowed_ip=%s\n", p)
				c.allowed = append(c.allowed, p)
			}
		case "peer.persistentkeepalive":
			if strings.EqualFold(v, "off") {
				v = "0"
			}
			fmt.Fprintf(&peer.uapi, "persistent_keepalive_interval=%s\n", v) // AmneziaWG also takes a range, "25-35"
		default:
			return nil, fmt.Errorf("unknown setting %q on line %d", k, n+1)
		}
	}
	ok := hasKey && len(c.addrs) != 0 && len(c.peers) != 0
	seen := map[string]bool{}
	for _, p := range c.peers {
		if p.key != "" && seen[p.key] {
			// The device would keep only the last one's AllowedIPs, while routes counted both.
			return nil, errors.New("two [Peer] sections have the same PublicKey")
		}
		seen[p.key] = true
		ok = ok && p.key != ""
		// public_key starts a peer block in UAPI, wherever the config had it.
		fmt.Fprintf(&dev, "public_key=%s\nreplace_allowed_ips=true\n", p.key)
		if p.addr.IsValid() {
			fmt.Fprintf(&dev, "endpoint=%s\n", p.addr)
		}
		dev.WriteString(p.uapi.String())
	}
	if !ok {
		return nil, fmt.Errorf("config needs [Interface] PrivateKey and Address, then a [Peer] with PublicKey")
	}
	if len(c.allowed) == 0 {
		return nil, errors.New("no AllowedIPs, so nothing would use the tunnel")
	}
	c.uapi = dev.String()
	return c, nil
}

// routes says ip belongs in the tunnel. As in WireGuard's Windows and Android apps, a single peer with
// a /0 claims everything, so a v4-only tunnel refuses v6 instead of leaking it; two /1 halves opt out.
func (c *wgConfig) routes(ip netip.Addr) bool {
	for _, p := range c.allowed {
		if p.Contains(ip) || p.Bits() == 0 && len(c.peers) == 1 {
			return true
		}
	}
	return false
}

type wgTunnel struct {
	*wgConfig
	src  string
	dev  *device.Device
	tnet *wgTun
	err  error // why this config can't run; the tunnel then refuses every flow routed to it
}

var (
	wgMu  sync.Mutex
	wgCur *wgTunnel
)

func systemResolve(host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: %v", host, err)
	}
	return preferV4(ips), nil
}

// preferV4 picks as WireGuard's Android app does: a v6 endpoint is lost on moving to a v4-only network.
func preferV4(ips []netip.Addr) netip.Addr {
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			return ip
		}
	}
	return ips[0]
}

// wgFor returns the tunnel for src, reusing the running one when src is unchanged so unrelated
// reconfigures don't drop VPN flows; off stops it. The selected config is the only truth: if it can't
// run, the tunnel carries the error and refuses its flows, rather than an older one staying up.
func wgFor(on bool, src string) *wgTunnel {
	wgMu.Lock()
	defer wgMu.Unlock()
	if on && wgCur != nil && wgCur.src == src && wgCur.err == nil {
		return wgCur
	}
	if wgCur != nil && wgCur.dev != nil {
		wgCur.dev.Close()
	}
	wgCur = nil
	if on {
		t, err := openWG(src)
		if err != nil {
			t = &wgTunnel{err: err}
		}
		t.src = src
		wgCur = t
	}
	return wgCur
}

func openWG(src string) (*wgTunnel, error) {
	if src == "" {
		return nil, errors.New("no config added yet")
	}
	c, err := parseWG(src)
	if err != nil {
		return nil, err
	}
	return startWG(c, systemResolve)
}

func startWG(c *wgConfig, resolve func(string) (netip.Addr, error)) (*wgTunnel, error) {
	tnet, err := newWGTun(c.addrs, c.mtu)
	if err != nil {
		return nil, err
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) { logf("wg: "+f, a...) }}
	// Our app is excluded from the VPN, so the default bind's sockets go straight out.
	dev := device.NewDevice(tnet, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(c.uapi); err != nil {
		dev.Close()
		return nil, err
	}
	dev.DisableSomeRoamingForBrokenMobileSemantics() // as the official mobile apps do
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	// WireGuard handshakes lazily, on first packet. Kick it now so the status is real
	// and the first app connection doesn't pay for the handshake.
	for _, p := range c.peers {
		if p.host != "" {
			go connectLater(dev, p, resolve)
		} else {
			kick(dev, p.key)
		}
	}
	return &wgTunnel{wgConfig: c, dev: dev, tnet: tnet}, nil
}

func (t *wgTunnel) listenUDP(v6 bool) (net.PacketConn, error) {
	if t.err != nil {
		return nil, t.err
	}
	return t.tnet.listenUDP(v6)
}

func (t *wgTunnel) dial(dst netip.AddrPort) (net.Conn, error) {
	if t.err != nil {
		return nil, t.err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return t.tnet.dialTCP(ctx, dst)
}

func kick(dev *device.Device, key string) {
	var k device.NoisePublicKey
	if k.FromHex(key) == nil {
		if p := dev.LookupPeer(k); p != nil {
			p.SendKeepalive()
		}
	}
}

// connectLater is the only place endpoint names are looked up. It retries until one resolves, so
// starting before the network is up (Always-on at boot) still filters; the tunnel's flows fail meanwhile.
// shortcut: resolved once per start, restart the VPN if the server's IP changes.
func connectLater(dev *device.Device, p *wgPeer, resolve func(string) (netip.Addr, error)) {
	for wait := 3 * time.Second; ; wait = min(2*wait, 30*time.Second) {
		ip, err := resolve(p.host)
		if err == nil {
			if dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", p.key, netip.AddrPortFrom(ip, p.port))) == nil {
				dev.DisableSomeRoamingForBrokenMobileSemantics()
				kick(dev, p.key)
			}
			return
		}
		logf("wireguard: %v, retrying in %v", err, wait)
		select {
		case <-dev.Wait():
			return
		case <-time.After(wait):
		}
	}
}

// WgHandshakeAge is seconds since the newest peer handshake: -1 = none yet, -2 = WireGuard off.
func WgHandshakeAge() int64 {
	wgMu.Lock()
	t := wgCur
	wgMu.Unlock()
	if t == nil || t.err != nil {
		return -2
	}
	st, err := t.dev.IpcGet()
	if err != nil {
		return -1
	}
	var newest int64
	for _, l := range strings.Split(st, "\n") {
		if v, ok := strings.CutPrefix(l, "last_handshake_time_sec="); ok {
			if n, _ := strconv.ParseInt(v, 10, 64); n > newest {
				newest = n
			}
		}
	}
	if newest == 0 {
		return -1
	}
	return time.Now().Unix() - newest
}
