package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
)

type config struct {
	DNSUpstream  string   `json:"dnsUpstream"`  // https://, h3://, tls://, quic://, sdns://
	DNSBootstrap []string `json:"dnsBootstrap"` // IPs of the upstream host; empty = resolve via 9.9.9.9
	BlockedUIDs  []int    `json:"blockedUids"`
	Blocklists   []string `json:"blocklists"` // file paths; empty = ad-block off
	BlockBypass  bool     `json:"blockBypass"`
	TLSMethod    string   `json:"tlsMethod"` // how the first half of a split ClientHello goes out: "", split, disorder, oob, disoob, fake
	TLSFrag      bool     `json:"tlsFrag"`
	HostTricks   bool     `json:"hostTricks"`
	BlockQUIC    bool     `json:"blockQuic"`
	FakeQUIC     bool     `json:"fakeQuic"` // a low-TTL decoy before a QUIC flow's first packet
	FakeTTL      int      `json:"fakeTtl"`  // for fake QUIC and the fake method; the app sends it (default 8, byedpi's)
	ProxyOn      bool     `json:"proxyOn"`  // route mode "proxy"
	ProxyURL     string   `json:"proxyUrl"` // socks5://[user:pass@]host:port or http://host:port
	WGOn         bool     `json:"wgOn"`     // route mode "WireGuard"; takes precedence over ProxyURL
	WGConf       string   `json:"wgConf"`   // wg-quick config text; empty with WGOn fails closed
	RouteAll     bool     `json:"routeAll"` // every app goes via WireGuard/proxy/exit node; else only RouteUIDs
	RouteUIDs    []int    `json:"routeUids"`
	AllowDomains []string `json:"allowDomains"` // user rules, subdomains included
	BlockRules   []string `json:"blockRules"`   // user rules: domains, single IPs or CIDR ranges
	Log          bool     `json:"log"`
	TSDir        string   `json:"tsDir"`        // Tailscale state dir; empty = off. Tailnet IPs go here before WireGuard or proxy.
	TSHostname   string   `json:"tsHostname"`   // the device's name, as Tailscale's own app uses
	TSControlURL string   `json:"tsControlUrl"` // empty = Tailscale's own servers
	TSExit       bool     `json:"tsExit"`       // route mode "exit node": the routed apps' internet goes through Tailscale
	TSExitNode   string   `json:"tsExitNode"`   // its Tailscale IP; empty with TSExit fails closed
	TSAuthKey    string   `json:"tsAuthKey"`
	TSDNS        bool     `json:"tsDns"` // ask the tailnet first, DNSUpstream for what it can't answer
}

// cur is the live settings snapshot; nil while the engine is stopped.
var cur atomic.Pointer[state]

// state is an immutable snapshot swapped atomically on Reconfigure.
type state struct {
	cfg       config
	blocked   map[int]bool
	routed    map[int]bool
	blocklist domainSet
	allow     domainSet
	block     domainSet
	blockIPs  prefixSet
	up        upstream.Upstream
	proxy     dialFunc // nil unless the proxy is the route
	tlsPlan   sendPlan // how a cut ClientHello's head goes out
	wg        *wgTunnel
	ts        *tsNode
	problems  []string // "What: why" for each selected part that can't run, and so refuses its traffic
}

func set(xs []int) map[int]bool {
	m := map[int]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func domains(xs []string) domainSet {
	d := domainSet{}
	for _, x := range xs {
		if x = DomainRule(x); x != "" {
			d[x] = struct{}{}
		}
	}
	return d
}

func (s *state) needsUID(port uint16) bool {
	// DNS connections can outlive a change to the logging setting.
	return port == 53 || s.cfg.Log || len(s.blocked) != 0 ||
		(!s.cfg.RouteAll && len(s.routed) != 0)
}

// needsOwner says an unknown owner matters: it could be a blocked app, or one picked for the route.
func (s *state) needsOwner() bool {
	routing := s.wg != nil || s.proxy != nil || s.cfg.TSExit
	return len(s.blocked) != 0 || routing && !s.cfg.RouteAll && len(s.routed) != 0
}

func (s *state) blockReason(uid int, udp bool, dst netip.AddrPort) string {
	switch p := dst.Port(); {
	case s.blocked[uid]:
		return "app"
	case p != 53 && s.blockIPs.has(dst.Addr()): // we answer DNS ourselves, so no query reaches a blocked IP anyway
		return "rule"
	case s.cfg.BlockBypass && p == 853:
		return "dot"
	case s.cfg.BlockBypass && p == 443 && bypassIPs[dst.Addr()]:
		return "doh"
	case udp && p == 443 && (s.cfg.BlockQUIC || viaProxy(s, uid, dst)): // proxies carry only TCP; browsers fall back to it
		return "quic"
	case p != 53 && uid < 0 && s.needsOwner(): // an app that sends and closes at once is gone before the lookup
		return "unknown"
	}
	return ""
}

func routed(s *state, uid int) bool { return s.cfg.RouteAll || s.routed[uid] }

// viaWG returns the tunnel if this flow should use it: app selected and dst inside the peer's AllowedIPs.
// A tunnel that can't run takes them all, to refuse them.
func viaWG(s *state, uid int, dst netip.AddrPort) *wgTunnel {
	if s.wg != nil && routed(s, uid) && (s.wg.err != nil || s.wg.routes(dst.Addr())) {
		return s.wg
	}
	return nil
}

// viaTS returns the Tailscale node and the route's name if this flow goes through it: the
// tailnet for every app, or the routed apps' internet when an exit node is the route.
func viaTS(s *state, uid int, dst netip.AddrPort) (*tsNode, string) {
	switch {
	case s.ts == nil:
	case inTailnet(dst.Addr()):
		return s.ts, "tailscale"
	case s.cfg.TSExit && routed(s, uid):
		return s.ts, "exit node"
	}
	return nil, ""
}

func viaProxy(s *state, uid int, dst netip.AddrPort) bool {
	ts, _ := viaTS(s, uid, dst)
	return s.proxy != nil && ts == nil && routed(s, uid)
}

// upstreamDial opens the app's TCP flow and names the path it took: tailscale, exit node, wireguard, proxy or direct.
func upstreamDial(s *state, uid int, dst netip.AddrPort) (net.Conn, string, error) {
	if ts, rt := viaTS(s, uid, dst); ts != nil {
		c, err := ts.dial("tcp", dst)
		return c, rt, err
	}
	if wg := viaWG(s, uid, dst); wg != nil {
		c, err := wg.dial(dst)
		return c, "wireguard", err
	}
	if viaProxy(s, uid, dst) {
		c, err := s.proxy(dst.String())
		return c, "proxy", err
	}
	c, err := directDial(dst.String())
	return c, "direct", err
}

// dnsDecision returns why a name is blocked, or "" to resolve it.
// The user's rules beat every list, and the most specific one wins; Settings.kt's rule mirrors this.
func dnsDecision(s *state, name string) string {
	allow, block := s.allow.match(name), s.block.match(name)
	switch {
	case len(allow) > len(block):
		return ""
	case block != "":
		return "rule"
	case s.blocklist.has(name):
		return "adblock"
	case s.cfg.BlockBypass && bypassDomains.has(name):
		return "bypass"
	}
	return ""
}

// encrypted rejects upstreams dnsproxy would happily speak in plaintext (udp://, tcp://, bare IPs).
// sdns:// is DNSCrypt only; the other transports have their own schemes.
func encrypted(addr string) error {
	switch scheme, _, _ := strings.Cut(addr, "://"); scheme {
	case "https", "h3", "tls", "quic":
		return nil
	case "sdns":
		st, err := dnsstamps.NewServerStampFromString(addr)
		if err != nil {
			return err
		}
		if st.Proto != dnsstamps.StampProtoTypeDNSCrypt {
			return fmt.Errorf("%s stamp is not DNSCrypt", st.Proto.String())
		}
		return nil
	}
	return fmt.Errorf("not an encrypted protocol")
}

// badDNS answers for DNS settings that can't work: lookups fail, everything else runs.
type badDNS struct{ err error }

func (b badDNS) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) { return nil, b.err }
func (badDNS) Address() string                                        { return "none" }
func (badDNS) Close() error                                           { return nil }

func openDNS(addr string, bootstrap []string) (upstream.Upstream, error) {
	if err := encrypted(addr); err != nil {
		return nil, fmt.Errorf("server %q: %w", addr, err)
	}
	opts := &upstream.Options{Timeout: 5 * time.Second, Logger: slog.New(slog.DiscardHandler)}
	if len(bootstrap) > 0 {
		var ips upstream.StaticResolver
		for _, s := range bootstrap {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("server IP %q: %w", s, err)
			}
			ips = append(ips, ip)
		}
		opts.Bootstrap = ips
	} else {
		r, err := upstream.NewUpstreamResolver("9.9.9.9:53", opts)
		if err != nil {
			return nil, err
		}
		opts.Bootstrap = r
	}
	return upstream.AddressToUpstream(addr, opts)
}

func openTS(c config) (*tsNode, error) {
	ts, err := tsFor(c.TSDir, c.TSHostname, c.TSControlURL, c.TSAuthKey)
	if err != nil || ts == nil {
		return nil, err
	}
	var exit netip.Addr // zero = no exit node
	if c.TSExitNode != "" {
		if exit, err = netip.ParseAddr(c.TSExitNode); err != nil {
			return nil, fmt.Errorf("exit node %q: %w", c.TSExitNode, err)
		}
	}
	return ts, ts.useExit(exit)
}

// newState applies the settings. Only malformed JSON fails: a part that can't run is listed in
// problems and refuses its own traffic, so one bad setting never costs the user the whole firewall
// and nothing can fail halfway, after a tunnel was already replaced.
func newState(js string) (*state, error) {
	var c config
	dec := json.NewDecoder(strings.NewReader(js))
	dec.DisallowUnknownFields() // a key the app and engine disagree on is a bug, not a no-op
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.FakeTTL < 1 || c.FakeTTL > 255 {
		c.FakeTTL = 8 // byedpi's default, as the app's
	}
	s := &state{
		cfg: c, blocked: set(c.BlockedUIDs), routed: set(c.RouteUIDs), blocklist: loadLists(c.Blocklists),
		allow: domains(c.AllowDomains), tlsPlan: planFor(c),
	}
	s.block, s.blockIPs = splitRules(c.BlockRules)
	problem := func(what string, err error) {
		s.problems = append(s.problems, what+": "+strings.ReplaceAll(err.Error(), "\n", " "))
		logf("%s: %v", what, err)
	}
	var err error
	if s.up, err = openDNS(c.DNSUpstream, c.DNSBootstrap); err != nil {
		problem("DNS", err)
		s.up = badDNS{err}
	}
	if c.ProxyOn {
		if s.proxy, err = newDialer(c.ProxyURL); err != nil {
			perr := err // err is reused below
			problem("Proxy", perr)
			s.proxy = func(string) (net.Conn, error) { return nil, perr }
		}
	}
	if s.wg = wgFor(c.WGOn, c.WGConf); s.wg != nil && s.wg.err != nil {
		problem("WireGuard", s.wg.err)
	}
	if s.ts, err = openTS(c); err != nil {
		problem("Tailscale", err)
		s.ts = &tsNode{err: err}
	} else if s.ts != nil && c.TSDNS {
		s.up = tsUpstream{s.ts.queryDNS, s.up}
	}
	return s, nil
}

// Problems lists what the current settings ask for but can't run, one "What: why" per line.
func Problems() string {
	if s := cur.Load(); s != nil {
		return strings.Join(s.problems, "\n")
	}
	return ""
}
