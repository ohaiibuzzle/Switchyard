package core

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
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
		{"selected apps without a route", state{routed: apps, cfg: config{RouteMode: "off"}}, 443, false},
		{"selective proxy", state{routed: apps, cfg: config{RouteMode: "proxy"}}, 443, true},
		{"selective WireGuard", state{routed: apps, cfg: config{RouteMode: "wg"}}, 443, true},
		{"selective exit node", state{routed: apps, cfg: config{RouteMode: "exit"}}, 443, true},
		{"all apps", state{routed: apps, cfg: config{RouteMode: "proxy", RouteAll: true}}, 443, false},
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
	web, port53 := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.1:53")
	_, ips := splitRules([]string{"192.0.2.0/24"})
	for name, tc := range map[string]struct {
		s    state
		uid  int
		udp  bool
		dst  netip.AddrPort
		want string
	}{
		"blocked app":                 {state{blocked: apps}, 7, false, web, "app"},
		"blocked app's DNS":           {state{blocked: apps}, 7, true, port53, "app"},
		"other app":                   {state{blocked: apps}, 8, false, web, ""},
		"unknown while blocking":      {state{blocked: apps}, -1, true, web, "unknown"},
		"unknown DNS":                 {state{blocked: apps}, -1, true, port53, ""},
		"unknown, nothing per app":    {state{}, -1, true, web, ""},
		"unknown, picked for proxy":   {state{routed: apps, cfg: config{RouteMode: "proxy"}}, -1, true, web, "unknown"},
		"unknown, picks but no route": {state{routed: apps}, -1, true, web, ""},
		"unknown, all routed":         {state{routed: apps, cfg: config{RouteMode: "proxy", RouteAll: true}}, -1, false, web, ""},
		"IP rule":                     {state{blockIPs: ips}, 8, false, web, "rule"},
		"IP rule spares DNS":          {state{blockIPs: ips}, 8, true, port53, ""},
		"DoT":                         {state{cfg: config{BlockBypass: true}}, 8, false, netip.MustParseAddrPort("192.0.2.1:853"), "dot"},
		"DoH":                         {state{cfg: config{BlockBypass: true}}, 8, false, netip.MustParseAddrPort("8.8.8.8:443"), "doh"},
		"QUIC":                        {state{cfg: config{BlockQUIC: true}}, 8, true, web, "quic"},
		"QUIC of a proxied app":       {state{routed: apps, cfg: config{RouteMode: "proxy"}}, 7, true, web, "quic"},
		"QUIC of an app not proxied":  {state{routed: apps, cfg: config{RouteMode: "proxy"}}, 8, true, web, ""},
		"proxied TCP":                 {state{routed: apps, cfg: config{RouteMode: "proxy"}}, 7, false, web, ""},
		"DoH, other variants":         {state{cfg: config{BlockBypass: true}}, 8, false, netip.MustParseAddrPort("9.9.9.10:443"), "doh"},
		"TCP is not QUIC":             {state{cfg: config{BlockQUIC: true}}, 8, false, web, ""},
	} {
		if got := tc.s.blockReason(tc.uid, tc.udp, tc.dst); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A bad exit node refuses internet traffic, but the tailnet and its DNS keep the running node.
func TestBrokenExitNodeKeepsTailnet(t *testing.T) {
	defer tsFor("", "", "", "")
	js, _ := json.Marshal(map[string]any{
		"dnsUpstream": "https://dns.example/dns-query", "dnsBootstrap": []string{"192.0.2.53"}, "routeAll": true, "routeMode": "exit",
		"tsDir": t.TempDir(), "tsControlUrl": "http://127.0.0.1:1", "tsExitNode": "100.64.0", "tsDns": true,
	})
	s, err := newState(string(js))
	if err != nil {
		t.Fatal(err)
	}
	defer s.up.Close()
	if len(s.problems) != 1 || !strings.HasPrefix(s.problems[0], "Exit node: ") {
		t.Errorf("problems %q", s.problems)
	}
	if _, rt, err := upstreamDial(s, 1, netip.MustParseAddrPort("192.0.2.1:443")); rt != viaExit || err == nil || err != s.exitErr {
		t.Errorf("internet went %q, err %v", rt, err)
	}
	if s.ts == nil || s.ts != tsCur.Load() || s.ts.err != nil {
		t.Error("lost the running node")
	}
	// The tailnet dial may fail, as nobody is signed in, but not because of the exit node.
	if _, rt, err := upstreamDial(s, 1, netip.MustParseAddrPort("100.64.0.9:80")); rt != viaTailscale || err == s.exitErr {
		t.Errorf("tailnet went %q, err %v", rt, err)
	}
	if _, ok := s.up.(tsUpstream); !ok {
		t.Error("lost Tailscale DNS")
	}
}

// One bad setting must be reported and refuse its own traffic, not reject the rest.
func TestBrokenPartsFailClosed(t *testing.T) {
	defer tsFor("", "", "", "")
	web, tailnet := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("100.64.0.9:80")
	for name, tc := range map[string]struct {
		over    map[string]any
		problem string
		refused netip.AddrPort
	}{
		"proxy without address":    {map[string]any{"routeMode": "proxy"}, "Proxy: ", web},
		"proxy without scheme":     {map[string]any{"routeMode": "proxy", "proxyUrl": "10.0.0.5:1080"}, "Proxy: ", web},
		"proxy without port":       {map[string]any{"routeMode": "proxy", "proxyUrl": "socks5://10.0.0.5"}, "Proxy: ", web},
		"Tailscale can't start":    {map[string]any{"tsDir": "/dev/null/x"}, "Tailscale: ", tailnet},
		"exit node, no start":      {map[string]any{"tsDir": "/dev/null/x", "routeMode": "exit"}, "Tailscale: ", web},
		"exit node, Tailscale off": {map[string]any{"routeMode": "exit"}, "Tailscale: ", web},
		"DNS typo":                 {map[string]any{"dnsUpstream": "htps://dns.example"}, "DNS: ", netip.AddrPort{}},
		"DNS IP typo":              {map[string]any{"dnsBootstrap": []string{"1.1.1"}}, "DNS: ", netip.AddrPort{}},
	} {
		cfg := map[string]any{"dnsUpstream": "https://dns.example/dns-query", "dnsBootstrap": []string{"192.0.2.53"}, "blockedUids": []int{7}, "routeAll": true}
		maps.Copy(cfg, tc.over)
		js, _ := json.Marshal(cfg)
		s, err := newState(string(js))
		if err != nil {
			t.Errorf("%s: whole config rejected: %v", name, err)
			continue
		}
		if len(s.problems) != 1 || !strings.HasPrefix(s.problems[0], tc.problem) {
			t.Errorf("%s: problems %q", name, s.problems)
		}
		if s.blockReason(7, false, web) != "app" {
			t.Errorf("%s: app blocking lost", name)
		}
		if tc.refused.IsValid() {
			if _, rt, err := upstreamDial(s, 1, tc.refused); err == nil || rt == "direct" {
				t.Errorf("%s: went %s, err %v", name, rt, err)
			}
		} else if _, err := s.up.Exchange(context.Background(), new(dns.Msg).SetQuestion("a.example.", dns.TypeA)); err == nil {
			t.Errorf("%s: lookup must fail", name)
		}
		s.up.Close()
	}
}

func TestUnknownRouteMode(t *testing.T) {
	if _, err := newState(`{"routeMode":"tor"}`); err == nil {
		t.Error("an unknown route mode must be rejected, not go direct")
	}
	// Nor may one that newState lets through but route doesn't handle.
	s := &state{cfg: config{RouteMode: "tor", RouteAll: true}}
	if _, rt, err := upstreamDial(s, 1, netip.MustParseAddrPort("192.0.2.1:443")); err != errNoRoute {
		t.Errorf("went %q, err %v", rt, err)
	}
}

// Swapping settings while flows are dialing must neither panic nor let routed flows out directly.
func TestReconfigureUnderTraffic(t *testing.T) {
	defer wgFor(false, "")
	priv, pub := keypair(t)
	conf := func(port int) string {
		return fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2\n[Peer]\nPublicKey=%s\nEndpoint=127.0.0.1:%d\nAllowedIPs=0.0.0.0/0\n", b64(priv), b64(pub), port)
	}
	var live atomic.Pointer[state]
	apply := func(wg string) {
		js, _ := json.Marshal(map[string]any{"dnsUpstream": "https://dns.example/dns-query", "dnsBootstrap": []string{"192.0.2.53"}, "routeAll": true, "routeMode": "wg", "wgConf": wg})
		s, err := newState(string(js))
		if err != nil {
			t.Fatal(err)
		}
		if old := live.Swap(s); old != nil {
			old.up.Close()
		}
	}
	apply(conf(9))
	stop := make(chan struct{})
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			dst := netip.MustParseAddrPort("192.0.2.1:9999")
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := live.Load()
				if s.route(1, dst) != "wireguard" {
					t.Error("routed flow would go direct")
					return
				}
				if c, err := s.wg.listenUDP(false); err == nil {
					c.WriteTo(make([]byte, 1200), net.UDPAddrFromAddrPort(dst))
					c.Close()
				}
			}
		})
	}
	for i := range 60 {
		apply([]string{conf(9), "broken", conf(10), ""}[i%4])
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wait.Wait()
}
