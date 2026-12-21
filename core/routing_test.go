package core

import (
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
