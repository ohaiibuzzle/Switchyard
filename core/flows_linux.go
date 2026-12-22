package core

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"
)

// Without a cap, one app can fill our memory, and Android killing us turns the filter off.
const maxLookups = 256 // DNS queries one app may have waiting

// shortcut: with the log off, no app blocked and no apps picked for the route, owners aren't looked up (to save
// battery), so all apps share one cap; always look up UDP owners if apps start losing quiet flows to a busy one.
var maxUDPFlows = 4096 // UDP flows one app may have open, blocked ones included; past that the idlest goes

// perApp counts something for each uid.
type perApp struct {
	mu sync.Mutex
	n  map[int]int
}

var lookups = &perApp{n: map[int]int{}}

func (p *perApp) add(uid, limit int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[uid] >= limit {
		return false
	}
	p.n[uid]++
	return true
}

func (p *perApp) done(uid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[uid]--; p.n[uid] == 0 {
		delete(p.n, uid)
	}
}

// flow is an open flow, kept so that new settings can end it.
type flow struct {
	proto    int
	src, dst netip.AddrPort
	uid      int
	udp      *udpFlow // nil for TCP
	blocked  bool     // a swallowed UDP flow
	close    func()
}

var (
	flowsMu  sync.Mutex
	flows    = map[*flow]struct{}{}
	udpCount = map[int]int{} // UDP ones in flows, by uid
)

// track registers a flow judged under s, and judges it again if the settings changed meanwhile.
// False means that ended it, so the caller must not go on under s.
func track(s *state, f *flow) bool {
	flowsMu.Lock()
	var idlest *flow
	if f.udp != nil {
		if udpCount[f.uid] >= maxUDPFlows {
			for o := range flows {
				if o.udp != nil && o.uid == f.uid && (idlest == nil || o.udp.last.Load() < idlest.udp.last.Load()) {
					idlest = o
				}
			}
			forget(idlest)
		}
		udpCount[f.uid]++
	}
	flows[f] = struct{}{}
	flowsMu.Unlock()
	if idlest != nil {
		idlest.close()
	}
	switch now := cur.Load(); now {
	case s:
		return true
	case nil:
		f.close()
		return false
	default:
		return f.recheck(now)
	}
}

func untrack(f *flow) {
	flowsMu.Lock()
	defer flowsMu.Unlock()
	forget(f)
}

// forget needs flowsMu.
func forget(f *flow) {
	if _, ok := flows[f]; !ok {
		return
	}
	delete(flows, f)
	if f.udp != nil {
		if udpCount[f.uid]--; udpCount[f.uid] == 0 {
			delete(udpCount, f.uid)
		}
	}
}

func openFlows() []*flow {
	flowsMu.Lock()
	defer flowsMu.Unlock()
	return slices.Collect(maps.Keys(flows))
}

// endFlows is for Stop, once cur is nil. Destroying the stack isn't enough: nobody reads the app's
// side of a half-closed flow anymore, so it would wait for a silent server.
func endFlows() {
	for _, f := range openFlows() {
		f.close()
	}
}

// recheckFlows ends the open flows that s decides differently on: a newly blocked one is cut, and a
// swallowed one is let go, so the app's next packet starts afresh.
func recheckFlows(s *state) {
	for _, f := range openFlows() {
		f.recheck(s)
	}
}

// recheck reports whether f stays open.
func (f *flow) recheck(s *state) bool {
	uid := f.uid
	if uid < 0 { // nobody needed the owner when it started
		uid = owner(s, f.proto, f.src, f.dst)
	}
	why := s.blockReason(uid, f.proto == unix.IPPROTO_UDP, f.dst)
	if (why != "") == f.blocked {
		return true
	}
	if why != "" {
		logFlow(uid, protoName(f.proto), f.dst, "block", why, nil)
	}
	f.close()
	return false
}

// reset closes c so that its peer sees an error, not a clean end that makes cut-off data look complete.
// shortcut: Tailscale's conns can't, so an upload an app aborts still looks finished to a tailnet server.
func reset(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		l.SetLinger(0)
	}
	c.Close()
}
