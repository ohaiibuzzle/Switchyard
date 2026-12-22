package core

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// shortcut: plain map costs ~100B/domain (~30MB for 300k), switch to a succinct trie if memory bites.
type domainSet map[string]struct{}

func normName(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

// has reports whether name or any parent domain is in the set.
func (s domainSet) has(name string) bool { return s.match(name) != "" }

// match returns the most specific entry covering name (itself or its nearest parent), or "".
func (s domainSet) match(name string) string {
	name = normName(name)
	for name != "" {
		if _, ok := s[name]; ok {
			return name
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return ""
}

// parseList accepts hosts files, plain domain lists and adblock `||domain^` rules.
func (s domainSet) parseList(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		f := strings.Fields(line)
		// Only a '#' that starts a word is a comment: "site.com##.ad" hides an element, it doesn't block the site.
		if i := slices.IndexFunc(f, func(w string) bool { return w[0] == '#' }); i >= 0 {
			f = f[:i]
		}
		if len(f) >= 2 { // hosts format: "0.0.0.0 domain [domain...]"
			if _, err := netip.ParseAddr(f[0]); err != nil {
				continue
			}
			f = f[1:]
		}
		for _, d := range f {
			s.addEntry(d)
		}
	}
}

func (s domainSet) addEntry(d string) {
	if strings.HasPrefix(d, "||") {
		if !strings.HasSuffix(d, "^") {
			return // path/regex rules are not domain rules
		}
		d = d[2 : len(d)-1]
	}
	d = normName(strings.TrimPrefix(strings.TrimPrefix(d, "*."), "."))
	if !strings.Contains(d, ".") || strings.ContainsAny(d, "/*$@|^:#") {
		return // also skips localhost, IPv6 and broadcast entries
	}
	s[d] = struct{}{}
}

func loadLists(paths []string) domainSet {
	s := domainSet{}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			logf("blocklist %s: %v", p, err)
			continue
		}
		s.parseList(f)
		f.Close()
	}
	return s
}

// prefixSet holds the user's IP rules: single IPs and CIDR ranges.
type prefixSet []netip.Prefix

// parsePrefix reads a single IP or CIDR range; a single IP becomes a full-length prefix.
func parsePrefix(x string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(x)
	if err != nil {
		a, err := netip.ParseAddr(x)
		if err != nil {
			return netip.Prefix{}, false
		}
		a = a.WithZone("")
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // flows arrive unmapped
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

// splitRules sorts the user's block rules into IPs/CIDR ranges and domains (anything else).
func splitRules(xs []string) (domainSet, prefixSet) {
	var ps prefixSet
	var ds []string
	for _, x := range xs {
		if p, ok := parsePrefix(x); ok {
			ps = append(ps, p)
		} else {
			ds = append(ds, x)
		}
	}
	return domains(ds), ps
}

// IPRule returns x as a canonical IP rule ("1.2.3.4", "10.0.0.0/8"), or "" if it isn't one.
// The app validates and stores rules through it, so stored rules are exactly what splitRules accepts.
func IPRule(x string) string {
	p, ok := parsePrefix(x)
	switch {
	case !ok:
		return ""
	case p.IsSingleIP():
		return p.Addr().String()
	}
	return p.String()
}

// Maps like browsers do (case, width, international names to punycode), but allows underscores.
var idn = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

var ruleName = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

// DomainRule returns x as a canonical domain rule, or "" if it isn't one. Rules cover subdomains, so
// "*.example.com" is "example.com". Like IPRule, the app stores rules through it.
func DomainRule(x string) string {
	x, err := idn.ToASCII(normName(strings.TrimPrefix(strings.TrimPrefix(x, "*"), ".")))
	if _, isIP := parsePrefix(x); err != nil || isIP || !ruleName.MatchString(x) {
		return ""
	}
	return x
}

// has reports whether any rule covers a.
// shortcut: linear scan, fine for hand-written rules; use a prefix trie if rules ever come from imported lists.
func (ps prefixSet) has(a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
