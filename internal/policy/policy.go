// Package policy owns the routing state for a gateway or a forwarding node.
// Callers serialize changes and create/destroy the actual tunnel interface.
package policy

import (
	"fmt"
	"net/netip"
	"regexp"
)

type Config struct {
	Iface, Address, Peer, LAN, WAN, Subnet, Uplink, NodeIP string
	MTU                                                    int
	DNSPort, DNSUID                                        int
	Android                                                bool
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
	return fmt.Sprintf(`table inet anywan_guard_%[1]s {
 chain inbound {
  type filter hook prerouting priority -195; policy accept;
  iifname "%[1]s" ip daddr %[2]s ct direction reply ct state { established, related } accept
  iifname "%[1]s" ip daddr %[3]s ct direction reply ct state { established, related } ct mark & 0xffff0000 == 0x%08[4]x accept
  iifname "%[1]s" drop
 }
}
`, c.Iface, c.Address, c.Subnet, c.mark())
}

func resetScript() string {
	// Reset stale node-marked flows when switching back to WAN so clients
	// immediately reconnect over PPPoE instead of hanging on a dead NAT mapping.
	return `table inet anywan_reset {
 chain forward {
  type filter hook forward priority -2; policy accept;
  ct direction original ct mark & 0xff000000 == 0xa7000000 meta l4proto tcp reject with tcp reset
  ct direction original ct mark & 0xff000000 == 0xa7000000 reject with icmp host-unreachable
 }
}
`
}

// gatewayScript emits a single transaction to install policy classification,
// stale-WAN connection reset rules, IPv6 guard, DNS redirect and fw4 exceptions.
// Prerouting runs AFTER dstnat. Classification is limited to original-direction
// LAN packets, never router-originated traffic.
func gatewayScript(c Config) string {
	skipNode := ""
	skipNodeReply := ""
	if c.NodeIP != "" {
		skipNode = "ip saddr " + c.NodeIP + " return"
		skipNodeReply = "ip daddr != " + c.NodeIP + " "
	}
	skipNodeOrig := ""
	if c.NodeIP != "" {
		skipNodeOrig = "ip saddr != " + c.NodeIP + " "
	}
	staleWAN := ""
	if c.WAN != "" {
		staleWAN = fmt.Sprintf(`  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" %[3]sct direction original ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x reject with icmp host-unreachable
  iifname "%[2]s" oifname "%[1]s" %[5]sct direction reply ct status != dnat ct mark & 0xffff0000 != 0x%08[4]x meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 meta l4proto tcp reject with tcp reset
  iifname "%[1]s" oifname "%[2]s" ct direction original ct status != dnat ip6 daddr 2000::/3 reject with icmpv6 type no-route
`, c.LAN, c.WAN, skipNodeOrig, c.mark(), skipNodeReply)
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
  iifname != "%[1]s" return
  meta nfproto != ipv4 return
  ip saddr != %[2]s return
  %[6]s
  ct direction reply return
  ct status dnat return
  ip daddr %[2]s return
  ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return
  fib daddr type local return
  ct state new ct mark set ct mark & 0x0000ffff | 0x%08[3]x
  ct mark & 0xffff0000 == 0x%08[3]x meta mark set meta mark & 0x0000ffff | 0x%08[3]x
 }
 chain forward {
  type filter hook forward priority -2; policy accept;
%[8]s  iifname "%[1]s" ip6 daddr 2000::/3 ct direction original ct state new reject with icmpv6 type no-route
  oifname "%[4]s" tcp flags & syn == syn tcp option maxseg size > %[5]d tcp option maxseg size set %[5]d
  iifname "%[4]s" tcp flags & syn == syn tcp option maxseg size > %[5]d tcp option maxseg size set %[5]d
 }
%[7]s}
insert rule inet fw4 forward iifname "%[1]s" oifname "%[4]s" ct mark & 0xffff0000 == 0x%08[3]x counter accept comment "anywan-out"
insert rule inet fw4 forward iifname "%[4]s" oifname "%[1]s" ct direction reply ct state { established, related } counter accept comment "anywan-in"
`, c.LAN, c.Subnet, c.mark(), c.Iface, c.MTU-40, skipNode, dnsChain, staleWAN)
}
