package core

import (
	"net/netip"
	"testing"

	"github.com/ameshkov/dnsstamps"
)

func TestEncryptedUpstream(t *testing.T) {
	stamp := func(p dnsstamps.StampProtoType) string {
		return (&dnsstamps.ServerStamp{Proto: p, ServerAddrStr: "1.2.3.4", ProviderName: "dns.example", Path: "/dns-query"}).String()
	}
	for addr, ok := range map[string]bool{
		"https://dns.example/dns-query": true,
		"h3://dns.example/dns-query":    true,
		"tls://dns.example":             true,
		"quic://dns.example":            true,
		// AdGuard DNS's published DNSCrypt stamp.
		"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20": true,
		stamp(dnsstamps.StampProtoTypeDoH):   false,
		stamp(dnsstamps.StampProtoTypeTLS):   false,
		stamp(dnsstamps.StampProtoTypeDoQ):   false,
		stamp(dnsstamps.StampProtoTypePlain): false,
		"sdns://garbage":                     false,
		"udp://9.9.9.9":                      false,
		"tcp://9.9.9.9":                      false,
		"9.9.9.9":                            false,
	} {
		if err := encrypted(addr); (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestNeedsUID(t *testing.T) {
	apps := set([]int{1})
	for _, tc := range []struct {
		name string
		s    state
		port uint16
		want bool
	}{
		{"default", state{}, 443, false},
		{"DNS", state{}, 53, true},
		{"logging", state{cfg: config{Log: true}}, 443, true},
		{"blocked apps", state{blocked: apps}, 443, true},
		{"selected apps without backend", state{routed: apps}, 443, true},
		{"selective proxy", state{routed: apps, cfg: config{ProxyURL: "socks5://localhost"}}, 443, true},
		{"selective WireGuard", state{routed: apps, wg: &wgTunnel{}}, 443, true},
		{"selective exit node", state{routed: apps, ts: &tsNode{}, cfg: config{TSExit: true}}, 443, true},
		{"all apps", state{routed: apps, cfg: config{RouteAll: true}}, 443, false},
		{"all apps with blocking", state{blocked: apps, cfg: config{RouteAll: true}}, 443, true},
		{"all apps with logging", state{cfg: config{RouteAll: true, Log: true}}, 443, true},
	} {
		if got := tc.s.needsUID(tc.port); got != tc.want {
			t.Errorf("%s: needsUID(%d) = %t, want %t", tc.name, tc.port, got, tc.want)
		}
	}
}

func TestBlockReason(t *testing.T) {
	apps := set([]int{7})
	web, dns := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.1:53")
	_, ips := splitRules([]string{"192.0.2.0/24"})
	for name, tc := range map[string]struct {
		s    state
		uid  int
		udp  bool
		dst  netip.AddrPort
		want string
	}{
		"blocked app":                 {state{blocked: apps}, 7, false, web, "app"},
		"blocked app's DNS":           {state{blocked: apps}, 7, true, dns, "app"},
		"other app":                   {state{blocked: apps}, 8, false, web, ""},
		"unknown while blocking":      {state{blocked: apps}, -1, true, web, "unknown"},
		"unknown DNS":                 {state{blocked: apps}, -1, true, dns, ""},
		"unknown, nothing per app":    {state{}, -1, true, web, ""},
		"unknown, picked for proxy":   {state{routed: apps, cfg: config{ProxyURL: "x"}}, -1, true, web, "unknown"},
		"unknown, picks but no route": {state{routed: apps}, -1, true, web, ""},
		"unknown, all routed":         {state{routed: apps, cfg: config{ProxyURL: "x", RouteAll: true}}, -1, true, web, ""},
		"IP rule":                     {state{blockIPs: ips}, 8, false, web, "rule"},
		"IP rule spares DNS":          {state{blockIPs: ips}, 8, true, dns, ""},
		"DoT":                         {state{cfg: config{BlockBypass: true}}, 8, false, netip.MustParseAddrPort("192.0.2.1:853"), "dot"},
		"DoH":                         {state{cfg: config{BlockBypass: true}}, 8, false, netip.MustParseAddrPort("8.8.8.8:443"), "doh"},
		"QUIC":                        {state{cfg: config{BlockQUIC: true}}, 8, true, web, "quic"},
		"TCP is not QUIC":             {state{cfg: config{BlockQUIC: true}}, 8, false, web, ""},
	} {
		if got := tc.s.blockReason(tc.uid, tc.udp, tc.dst); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
