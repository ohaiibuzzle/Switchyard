package core

import "net/netip"

// Well-known encrypted-DNS endpoints that apps use to dodge the system resolver.
var bypassDomains = domainSet{}

var bypassIPs = map[netip.Addr]bool{}

func init() {
	for _, d := range []string{
		"dns.google", "dns.google.com", "dns64.dns.google",
		"cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
		"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
		"dns.adguard.com", "dns.adguard-dns.com", "family.adguard-dns.com", "unfiltered.adguard-dns.com",
		"doh.opendns.com", "doh.familyshield.opendns.com", "dns.opendns.com",
		"dns.nextdns.io", "doh.cleanbrowsing.org", "dns.mullvad.net", "doh.mullvad.net",
		"doh.dns.sb", "dns.alidns.com", "doh.pub", "dot.pub", "dns.twnic.tw",
		"doh.libredns.gr", "dns.controld.com", "freedns.controld.com",
		"use-application-dns.net", // Firefox canary: NXDOMAIN turns its built-in DoH off
	} {
		bypassDomains[d] = struct{}{}
	}
	for _, s := range []string{
		// Cloudflare: standard, security, family
		"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
		"1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002",
		"1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",
		// Google
		"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
		// Quad9: secured, unsecured, secured with ECS
		"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
		"9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10",
		"9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11",
		// AdGuard: default, family, unfiltered
		"94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
		"94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff",
		"94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff",
		// OpenDNS: standard, FamilyShield
		"208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
		"208.67.222.123", "208.67.220.123",
		// CleanBrowsing: family, adult, security
		"185.228.168.168", "185.228.169.168", "185.228.168.10", "185.228.169.11", "185.228.168.9", "185.228.169.9",
		// Control D, NextDNS
		"76.76.2.0", "76.76.10.0", "45.90.28.0", "45.90.30.0",
	} {
		bypassIPs[netip.MustParseAddr(s)] = true
	}
}
