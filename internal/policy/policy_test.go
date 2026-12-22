package policy

import (
	"strings"
	"testing"
)

func fixture() Config {
	return Config{Iface: "aw1", Address: "10.231.1.1", Peer: "10.231.1.2", Subnet: "192.168.1.0/24", LAN: "br-lan", NodeIP: "192.168.1.100", MTU: 1360}
}
func TestPolicyValidation(t *testing.T) {
	g := fixture()
	if err := g.validate(false); err != nil {
		t.Fatal(err)
	}
	n := g
	n.Address, n.Peer = n.Peer, n.Address
	n.Uplink = "rmnet_data1"
	n.LAN = "wlan0"
	if err := n.validate(true); err != nil {
		t.Fatal(err)
	}
	for _, patch := range []func(*Config){
		func(c *Config) { c.LAN = "br-lan\";" },
		func(c *Config) { c.Iface = "../aw" },
		func(c *Config) { c.NodeIP = "192.168.9.5" },
		func(c *Config) { c.MTU = 0 },
		func(c *Config) { c.Peer = "10.231.2.2" },
		func(c *Config) { c.NodeIP = ""; c.Subnet = "10.0.0.0/8" },
		func(c *Config) { c.Subnet = "0.0.0.0/0" },
		func(c *Config) { c.Uplink = c.LAN },
		func(c *Config) { c.Uplink = "cell0 -j RETURN" },
	} {
		bad := n
		patch(&bad)
		if bad.validate(true) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
func TestDistinctTagsAndTables(t *testing.T) {
	a, b := fixture(), fixture()
	b.Address, b.Peer = "10.231.2.1", "10.231.2.2"
	if a.table() == b.table() || a.mark() == b.mark() || a.mark() & ^markMask != 0 {
		t.Fatal("policy identifiers collide")
	}
}
func TestGatewayClassifier(t *testing.T) {
	g := fixture()
	s := gatewayScript(g)
	for _, want := range []string{`iifname != "br-lan" return`, "ip saddr 192.168.1.100 return", "ct status dnat return", "ct direction reply return", "ct state new ct mark set", "fib daddr type local return", "ip6 daddr 2000::/3", "ct mark & 0xffff0000 == 0xa7010000", "tcp option maxseg size set 1320"} {
		if !strings.Contains(s, want) {
			t.Error(want)
		}
	}
	if strings.Contains(s, "hook output") || strings.Contains(s, "flush") || strings.Contains(s, "%!") || strings.Contains(s, "dns_out") || strings.Contains(s, "reject with tcp reset") {
		t.Error(s)
	}
	g.WAN = "pppoe-wan"
	sw := gatewayScript(g)
	for _, want := range []string{
		`iifname "br-lan" oifname "pppoe-wan" ip saddr != 192.168.1.100 ct direction original ct status != dnat ct mark & 0xffff0000 != 0xa7010000 meta l4proto tcp reject with tcp reset`,
		`iifname "br-lan" oifname "pppoe-wan" ip saddr != 192.168.1.100 ct direction original ct status != dnat ct mark & 0xffff0000 != 0xa7010000 reject with icmp host-unreachable`,
		`iifname "pppoe-wan" oifname "br-lan" ip daddr != 192.168.1.100 ct direction reply ct status != dnat ct mark & 0xffff0000 != 0xa7010000 meta l4proto tcp reject with tcp reset`,
		`iifname "br-lan" oifname "pppoe-wan" ct direction original ct status != dnat ip6 daddr 2000::/3 meta l4proto tcp reject with tcp reset`,
	} {
		if !strings.Contains(sw, want) {
			t.Errorf("missing stale-WAN rule %q in %s", want, sw)
		}
	}
	rs := resetScript()
	for _, want := range []string{"table inet anywan_reset", "ct mark & 0xff000000 == 0xa7000000", "reject with tcp reset"} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing reset rule %q in %s", want, rs)
		}
	}
	g.DNSPort = 5354
	g.DNSUID = 453
	sd := gatewayScript(g)
	for _, want := range []string{"chain dns_out", "meta skuid 453 ip daddr != 127.0.0.0/8", "dnat ip to 127.0.0.1:5354", "dnat ip6 to [::1]:5354"} {
		if !strings.Contains(sd, want) {
			t.Errorf("missing %q in %s", want, sd)
		}
	}
	if !strings.Contains(guardScript(g), `iifname "aw1" drop`) {
		t.Fatal("missing unsolicited traffic guard")
	}
	// Dual-stack IPv6 mode emits nat6, IPv6 classify, IPv6 MSS clamp, and drops the IPv6 reject rule.
	g.IPv6 = "2408:8000:1234:5678:a701::1"
	g.IPv6Peer = "fd77:231:1::2"
	g.IPv6Ready = true
	g.LAN6 = []string{"2408:8000:abcd::/64"}
	if err := g.validate(false); err != nil {
		t.Fatal(err)
	}
	s6 := gatewayScript(g)
	for _, want := range []string{
		"chain nat6",
		"snat ip6 to 2408:8000:1234:5678:a701::1",
		"meta nfproto ipv6 ip6 daddr != 2000::/3 return",
		"meta nfproto ipv6 ip6 daddr { 2408:8000:abcd::/64 } return",
		"meta nfproto ipv6 tcp flags & syn == syn tcp option maxseg size > 1300 tcp option maxseg size set 1300",
		`iifname "br-lan" oifname "pppoe-wan" ct direction original ct status != dnat ip6 daddr 2000::/3 ct mark & 0xffff0000 != 0xa7010000`,
	} {
		if !strings.Contains(s6, want) {
			t.Errorf("missing dual-stack rule %q in:\n%s", want, s6)
		}
	}
	if strings.Contains(s6, "ct state new reject with icmpv6 type no-route") {
		t.Error("dual-stack mode must not reject new IPv6")
	}
	if !strings.Contains(guardScript(g), `ip6 daddr 2408:8000:1234:5678:a701::1 ct direction reply`) {
		t.Error("missing IPv6 reply guard")
	}
}
