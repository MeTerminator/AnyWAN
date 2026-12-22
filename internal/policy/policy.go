// Package policy owns the routing state for a gateway or a forwarding node.
// Callers serialize changes and create/destroy the actual tunnel interface.
package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

type Config struct {
	Iface, Address, Peer, LAN, WAN, Subnet, Uplink, Uplink6, NodeIP string
	IPv6, IPv6Peer                                                  string
	LAN6                                                            []string
	MTU                                                             int
	DNSPort, DNSUID                                                 int
	IPv6Ready                                                       bool
	Android                                                         bool
}

const (
	firstTable          = 52777
	lastTable           = firstTable + 255
	nodeOut             = lastTable + 1
	nodeIn              = lastTable + 2
	ruleProbe           = 810
	ruleLAN             = 811
	ruleOutbound        = 812
	ruleReturn          = 813
	proto               = 177
	markMask     uint32 = 0xffff0000
	markBase     uint32 = 0xa7000000
)

var (
	validLink   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,14}$`)
	validTunnel = regexp.MustCompile(`^aw[a-zA-Z0-9_]{1,13}$`)
)

func (c Config) validate(node bool) error {
	if !validTunnel.MatchString(c.Iface) || !validLink.MatchString(c.LAN) || c.Iface == c.LAN || c.LAN == "lo" {
		return fmt.Errorf("invalid tunnel or LAN device name")
	}
	if c.WAN != "" && (!validLink.MatchString(c.WAN) || c.WAN == c.LAN || c.WAN == c.Iface || c.WAN == "lo") {
		return fmt.Errorf("invalid WAN device name")
	}
	if c.Uplink6 != "" && (!validLink.MatchString(c.Uplink6) || c.Uplink6 == c.LAN || c.Uplink6 == c.Iface || c.Uplink6 == "lo") {
		return fmt.Errorf("invalid IPv6 uplink interface name")
	}
	if c.IPv6 != "" {
		ip6, err := netip.ParseAddr(c.IPv6)
		if err != nil || !ip6.Is6() || ip6.Is4In6() || !ip6.IsGlobalUnicast() || ip6.IsPrivate() || ip6.IsLinkLocalUnicast() {
			return fmt.Errorf("invalid global IPv6 address %q", c.IPv6)
		}
	}
	if c.IPv6Peer != "" {
		p6, err := netip.ParseAddr(c.IPv6Peer)
		if err != nil || !p6.Is6() || p6.Is4In6() || !p6.IsPrivate() {
			return fmt.Errorf("invalid private IPv6 peer address %q", c.IPv6Peer)
		}
	}
	for _, p := range c.LAN6 {
		pf, err := netip.ParsePrefix(p)
		if err != nil || !pf.Addr().Is6() || pf.Addr().Is4In6() {
			return fmt.Errorf("invalid LAN IPv6 prefix %q", p)
		}
	}
	if node && (!validLink.MatchString(c.Uplink) || c.Uplink == c.LAN || c.Uplink == c.Iface || c.Uplink == "lo") {
		return fmt.Errorf("a distinct outbound network interface is required")
	}
	if c.MTU < 1280 || c.MTU > 1440 {
		return fmt.Errorf("tunnel MTU must be 1280–1440")
	}
	lan, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !lan.Addr().Is4() || lan != lan.Masked() || lan.Bits() < 1 || lan.Bits() > 30 {
		return fmt.Errorf("invalid LAN subnet %q", c.Subnet)
	}
	if c.NodeIP != "" {
		ip, err := netip.ParseAddr(c.NodeIP)
		if err != nil || !lan.Contains(ip) {
			return fmt.Errorf("invalid node IPv4 address")
		}
	}
	gateway, peer := c.Address, c.Peer
	if node {
		gateway, peer = peer, gateway
	}
	ip, err := netip.ParseAddr(gateway)
	if err != nil || !ip.Is4() || ip.As4()[3] != 1 || ip.Next().String() != peer || !ip.IsPrivate() ||
		lan.Overlaps(netip.PrefixFrom(ip, 30)) {
		return fmt.Errorf("expected distinct private tunnel X.Y.Z.1/30 and X.Y.Z.2/30 outside LAN")
	}
	return nil
}

// A distinct routing table and conntrack tag per allocated /30. Keep the
// low 16 bits intact for other local traffic classifiers.
func (c Config) index() int   { return int(netip.MustParseAddr(c.Address).As4()[2]) }
func (c Config) table() int   { return firstTable + c.index() }
func (c Config) mark() uint32 { return markBase | uint32(c.index())<<16 }

func guardScript(c Config) string {
	// Even an idle interface can receive datagrams. Don't let the peer
	// initiate connections to gateway services or unsolicited LAN traffic.
	v6Reply := ""
	if c.IPv6 != "" {
		v6Reply = fmt.Sprintf("  iifname \"%[1]s\" ip6 daddr %[2]s ct direction reply ct state { established, related } accept\n", c.Iface, c.IPv6)
	}
	return fmt.Sprintf(`table inet anywan_guard_%[1]s {
 chain inbound {
  type filter hook prerouting priority -195; policy accept;
  iifname "%[1]s" ip daddr %[2]s ct direction reply ct state { established, related } accept
  iifname "%[1]s" ip daddr %[3]s ct direction reply ct state { established, related } ct mark & 0xffff0000 == 0x%08[4]x accept
%[5]s  iifname "%[1]s" drop
 }
}
`, c.Iface, c.Address, c.Subnet, c.mark(), v6Reply)
}

func resetScript() string {
	// Reset stale node-marked flows when switching back to WAN so clients
	// immediately reconnect over PPPoE instead of hanging on a dead NAT mapping.
	return `table inet anywan_reset {
 chain forward {
  type filter hook forward priority -2; policy accept;
  ct direction original ct mark & 0xff000000 == 0xa7000000 meta l4proto tcp reject with tcp reset
  ct direction original ct mark & 0xff000000 == 0xa7000000 meta nfproto ipv4 reject with icmp host-unreachable
  ct direction original ct mark & 0xff000000 == 0xa7000000 meta nfproto ipv6 reject with icmpv6 type no-route
 }
}
`
}

// gatewayScript emits a single transaction to install policy classification,
// stale-WAN connection reset rules, IPv6 forwarding/NAT66 (or reject fallback),
// DNS redirect and fw4 exceptions. Prerouting runs AFTER dstnat.
func gatewayScript(c Config) string {
	dualStack := c.IPv6Ready && c.IPv6 != ""
	skipNode := ""
	skipNodeReply := ""
	skipNodeOrig := ""
	if c.NodeIP != "" {
		skipNode = "ip saddr " + c.NodeIP + " return"
		skipNodeReply = "ip daddr != " + c.NodeIP + " "
		skipNodeOrig = "ip saddr != " + c.NodeIP + " "
	}

	var classify strings.Builder
	fmt.Fprintf(&classify, "  iifname != %q return\n", c.LAN)
	classify.WriteString("  ct direction reply return\n")
	classify.WriteString("  ct status dnat return\n")
	classify.WriteString("  fib daddr type local return\n")
	if dualStack {
		// IPv4 selection (skip non-LAN, node itself, LAN/private destinations)
		if c.NodeIP != "" {
			fmt.Fprintf(&classify, "  meta nfproto ipv4 ip saddr %s return\n", c.NodeIP)
		}
		fmt.Fprintf(&classify, "  meta nfproto ipv4 ip saddr != %s return\n", c.Subnet)
		fmt.Fprintf(&classify, "  meta nfproto ipv4 ip daddr %s return\n", c.Subnet)
		classify.WriteString("  meta nfproto ipv4 ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n")
		// IPv6 selection (only global unicast 2000::/3, skip LAN global prefixes)
		classify.WriteString("  meta nfproto ipv6 ip6 daddr != 2000::/3 return\n")
		if len(c.LAN6) > 0 {
			fmt.Fprintf(&classify, "  meta nfproto ipv6 ip6 daddr { %s } return\n", strings.Join(c.LAN6, ", "))
		}
	} else {
		classify.WriteString("  meta nfproto != ipv4 return\n")
		fmt.Fprintf(&classify, "  ip saddr != %s return\n", c.Subnet)
		if skipNode != "" {
			classify.WriteString("  " + skipNode + "\n")
		}
		fmt.Fprintf(&classify, "  ip daddr %s return\n", c.Subnet)
		classify.WriteString("  ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n")
	}
	fmt.Fprintf(&classify, "  ct state new ct mark set ct mark & 0x0000ffff | 0x%08x\n", c.mark())
	fmt.Fprintf(&classify, "  ct mark & 0xffff0000 == 0x%08x meta mark set meta mark & 0x0000ffff | 0x%08x\n", c.mark(), c.mark())

	staleWAN := ""
	if c.WAN != "" {
		if dualStack {
			staleWAN = fmt.Sprintf(`  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta nfproto ipv4 reject with icmp host-unreachable
  iifname "%[2]s" oifname "%[1]s" %[5]sct direction reply ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 ct mark & 0xffff0000 != 0x%08[4]x reject with icmpv6 type no-route
  iifname "%[2]s" oifname "%[1]s" ct direction reply ct status != dnat meta nfproto ipv6 ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
`, c.LAN, c.WAN, skipNodeOrig, c.mark(), skipNodeReply)
		} else {
			staleWAN = fmt.Sprintf(`  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x reject with icmp host-unreachable
  iifname "%[2]s" oifname "%[1]s" %[5]sct direction reply ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 reject with icmpv6 type no-route
`, c.LAN, c.WAN, skipNodeOrig, c.mark(), skipNodeReply)
		}
	}

	v6Forward := ""
	nat6Chain := ""
	if dualStack {
		mss6 := c.MTU - 60
		v6Forward = fmt.Sprintf(`  oifname "%[1]s" meta nfproto ipv6 tcp flags & syn == syn tcp option maxseg size > %[2]d tcp option maxseg size set %[2]d
  iifname "%[1]s" meta nfproto ipv6 tcp flags & syn == syn tcp option maxseg size > %[2]d tcp option maxseg size set %[2]d
`, c.Iface, mss6)
		nat6Chain = fmt.Sprintf(` chain nat6 {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "%[1]s" meta nfproto ipv6 ip6 saddr != %[2]s ct mark & 0xffff0000 == 0x%08[3]x snat ip6 to %[2]s
 }
`, c.Iface, c.IPv6, c.mark())
	} else {
		v6Forward = fmt.Sprintf(`  iifname "%[1]s" ip6 daddr 2000::/3 ct direction original ct state new reject with icmpv6 type no-route
`, c.LAN)
	}

	dnsChain := ""
	if c.DNSPort > 0 && c.DNSUID > 0 {
		dnsChain = fmt.Sprintf(` chain dns_out {
  type nat hook output priority -100; policy accept;
  meta skuid %[1]d ip daddr != 127.0.0.0/8 meta l4proto { udp, tcp } th dport 53 dnat ip to 127.0.0.1:%[2]d
  meta skuid %[1]d ip6 daddr != ::1 meta l4proto { udp, tcp } th dport 53 dnat ip6 to [::1]:%[2]d
 }
`, c.DNSUID, c.DNSPort)
	}
	return fmt.Sprintf(`table inet anywan_active {
 chain classify {
  type filter hook prerouting priority -90; policy accept;
%[6]s }
 chain forward {
  type filter hook forward priority -2; policy accept;
%[8]s%[9]s  oifname "%[4]s" meta nfproto ipv4 tcp flags & syn == syn tcp option maxseg size > %[5]d tcp option maxseg size set %[5]d
  iifname "%[4]s" meta nfproto ipv4 tcp flags & syn == syn tcp option maxseg size > %[5]d tcp option maxseg size set %[5]d
 }
%[10]s%[7]s}
insert rule inet fw4 forward iifname "%[1]s" oifname "%[4]s" ct mark & 0xffff0000 == 0x%08[3]x counter accept comment "anywan-out"
insert rule inet fw4 forward iifname "%[4]s" oifname "%[1]s" ct direction reply ct state { established, related } counter accept comment "anywan-in"
`, c.LAN, c.Subnet, c.mark(), c.Iface, c.MTU-40, classify.String(), dnsChain, staleWAN, v6Forward, nat6Chain)
}
