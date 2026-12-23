package policy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Use dedicated chains and -I to take precedence over tethering policy. We
// never flush built-in tables or switch global net.ipv4.ip_forward. Enabling
// forwarding only on the TUN and return interface leaves WLAN ingress alone.
type nodeChain struct{ table, parent, name string }

var nodeChains = []nodeChain{
	{"filter", "FORWARD", "ANYWAN_FWD"},
	{"filter", "INPUT", "ANYWAN_INPUT"},
	{"nat", "POSTROUTING", "ANYWAN_NAT"},
}

var nodeChains6 = []nodeChain{
	{"filter", "FORWARD", "ANYWAN_FWD"},
	{"filter", "INPUT", "ANYWAN_INPUT"},
}

func (ch nodeChain) ipt(args ...string) (string, error) {
	a := []string{"-w", "2", "-t", ch.table}
	return run("", "iptables", append(a, args...)...)
}

func (ch nodeChain) ipt6(args ...string) (string, error) {
	a := []string{"-w", "2", "-t", ch.table}
	return run("", "ip6tables", append(a, args...)...)
}

func (ch nodeChain) clear6() error {
	rules, err := ch.ipt6("-S")
	if err != nil {
		return err
	}
	if ch.name == "ANYWAN_FWD" {
		if prior := priorUplink(rules); prior != "" {
			if e := writeKnob6("all", "forwarding", "0"); e != nil && !os.IsNotExist(e) {
				return e
			}
			if e := writeKnob6(prior, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
	}
	exists := false
	for _, line := range strings.Split(rules, "\n") {
		if line == "-N "+ch.name {
			exists = true
		}
		if line == "-A "+ch.parent+" -j "+ch.name {
			if _, err = ch.ipt6("-D", ch.parent, "-j", ch.name); err != nil {
				return err
			}
		}
	}
	if !exists {
		return nil
	}
	if _, err = ch.ipt6("-F", ch.name); err != nil {
		return err
	}
	_, err = ch.ipt6("-X", ch.name)
	return err
}

func nodeFirewall6(c Config, closeOther6 bool) map[string][]string {
	byChain := map[string][]string{
		"ANYWAN_INPUT": {"-i " + c.Iface + " -j DROP"},
		"ANYWAN_FWD": {
			"-i " + c.Uplink6 + " -o " + c.Iface + " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-i " + c.Iface + " -o " + c.Uplink6 + " -s " + c.IPv6 + "/128 -j ACCEPT",
			"-i " + c.Iface + " -j DROP",
			"-o " + c.Iface + " -j DROP",
		},
	}
	if closeOther6 {
		// We flipped global net.ipv6.conf.all.forwarding from 0 -> 1.
		// Block LAN devices from using the phone's Wi-Fi as an IPv6 router
		// bypassing OpenWrt, and block unsolicited cellular ingress to other
		// interfaces (also acts as the crash-recovery marker for clear6).
		byChain["ANYWAN_FWD"] = append(byChain["ANYWAN_FWD"],
			"-i "+c.LAN+" -o "+c.Uplink6+" -j DROP",
			"-i "+c.Uplink6+" -j DROP",
		)
	}
	return byChain
}

func setFirewall6(c Config, closeOther6 bool) error {
	byChain := nodeFirewall6(c, closeOther6)
	for _, ch := range nodeChains6 {
		if _, err := ch.ipt6("-N", ch.name); err != nil {
			return err
		}
		for _, line := range byChain[ch.name] {
			if _, err := ch.ipt6(append([]string{"-A", ch.name}, strings.Fields(line)...)...); err != nil {
				return err
			}
		}
		if _, err := ch.ipt6("-I", ch.parent, "1", "-j", ch.name); err != nil {
			return err
		}
	}
	return nil
}

// DetectIPv6 inspects uplink for a non-deprecated global unicast /64 (or <= 64)
// IPv6 address and a usable IPv6 default route. Returns a dedicated /128 inside
// that prefix (e.g. <prefix>:a701::1) for OpenWrt NAT66, or "" if unavailable.
func DetectIPv6(uplink string) string {
	if !validLink.MatchString(uplink) {
		return ""
	}
	l, err := nl.LinkByName(uplink)
	if err != nil || l.Attrs().Flags&net.FlagUp == 0 {
		return ""
	}
	if _, err := uplinkRoute6(uplink); err != nil {
		return ""
	}
	addrs, err := nl.AddrList(l, nl.FAMILY_V6)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if a.IP == nil || !a.IP.IsGlobalUnicast() || a.IP.IsPrivate() || a.IP.IsLinkLocalUnicast() {
			continue
		}
		if a.Flags&unix.IFA_F_DEPRECATED != 0 || a.Flags&unix.IFA_F_TENTATIVE != 0 {
			continue
		}
		ones, bits := a.Mask.Size()
		if bits != 128 || ones > 64 {
			continue
		}
		var cand [16]byte
		ip16 := a.IP.To16()
		if ip16 == nil {
			continue
		}
		copy(cand[:8], ip16[:8])
		cand[8], cand[9] = 0xa7, 0x01
		cand[15] = 0x01
		if net.IP(cand[:]).Equal(a.IP) {
			cand[15] = 0x02
		}
		return net.IP(cand[:]).String()
	}
	return ""
}

func uplinkRoute6(name string) (nl.Route, error) {
	l, err := nl.LinkByName(name)
	if err != nil {
		return nl.Route{}, err
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		return nl.Route{}, fmt.Errorf("IPv6 uplink %s is down", name)
	}
	idx := l.Attrs().Index
	all, err := nl.RouteListFiltered(nl.FAMILY_V6, &nl.Route{LinkIndex: idx}, nl.RT_FILTER_OIF|nl.RT_FILTER_TABLE)
	if err != nil {
		return nl.Route{}, err
	}
	best := bestDefault(all)
	if best == nil {
		return nl.Route{}, fmt.Errorf("%s has no usable IPv6 default route", name)
	}
	_, def, _ := net.ParseCIDR("::/0")
	out := nl.Route{Table: nodeOut, Family: nl.FAMILY_V6, Dst: def, LinkIndex: idx, Scope: nl.SCOPE_UNIVERSE, Protocol: proto}
	if best.Gw.To16() != nil && !best.Gw.IsUnspecified() {
		out.Gw = best.Gw
	} else {
		out.Scope = nl.SCOPE_LINK
	}
	return out, nil
}

func nodeRoutes6(c Config, tunIdx int, out nl.Route) error {
	if err := addRoute(out); err != nil {
		return err
	}
	if err := addRule(routingRule6(ruleOutbound, nodeOut, c.Iface)); err != nil {
		return err
	}
	if err := addRoute(route6(nodeIn, tunIdx, c.IPv6+"/128")); err != nil {
		return err
	}
	r := routingRule6(ruleReturn, nodeIn, c.Uplink6)
	_, r.Dst, _ = net.ParseCIDR(c.IPv6 + "/128")
	return addRule(r)
}

func (ch nodeChain) clear() error {
	// List first so missing chains are a normal state but backend errors
	// (e.g. an SELinux denial) cannot be mistaken for harmless absence.
	rules, err := ch.ipt("-S")
	if err != nil {
		return err
	}
	// The last DROP on the old uplink records that we changed its
	// forwarding knob. A SIGKILL can leave it set until the next start.
	if ch.name == "ANYWAN_FWD" {
		if prior := priorUplink(rules); prior != "" {
			if e := writeKnob(prior, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
				return e // retain guard until forwarding has actually stopped
			}
		}
	}
	exists := false
	for _, line := range strings.Split(rules, "\n") {
		if line == "-N "+ch.name {
			exists = true
		}
		if line == "-A "+ch.parent+" -j "+ch.name {
			if _, err = ch.ipt("-D", ch.parent, "-j", ch.name); err != nil {
				return err
			}
		}
	}
	if !exists {
		return nil
	}
	if _, err = ch.ipt("-F", ch.name); err != nil {
		return err
	}
	_, err = ch.ipt("-X", ch.name)
	return err
}

func priorUplink(rules string) string {
	lines := "\n" + rules + "\n"
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || f[0] != "-A" || f[1] != "ANYWAN_FWD" || f[2] != "-i" || f[4] != "-o" ||
			!validLink.MatchString(f[3]) || !validTunnel.MatchString(f[5]) {
			continue
		}
		if strings.Contains(lines, "\n-A ANYWAN_FWD -i "+f[3]+" -j DROP\n") {
			return f[3]
		}
	}
	return ""
}

func nodeFirewall(c Config, closeOther bool) map[string][]string {
	byChain := map[string][]string{
		"ANYWAN_INPUT": {"-i " + c.Iface + " -j DROP"},
		"ANYWAN_FWD": {
			"-i " + c.Uplink + " -o " + c.Iface + " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			// A device pointing its default gateway at the phone cannot
			// bypass OpenWrt. Also fail closed if the tunnel disappears.
			"-i " + c.LAN + " -o " + c.Uplink + " -s " + c.Subnet + " -j DROP",
			"-i " + c.Uplink + " -d " + c.Subnet + " -j DROP",
		},
	}
	for _, source := range []string{c.Subnet, c.Peer + "/32"} {
		byChain["ANYWAN_FWD"] = append(byChain["ANYWAN_FWD"], "-i "+c.Iface+" -o "+c.Uplink+" -s "+source+" -j ACCEPT")
		byChain["ANYWAN_NAT"] = append(byChain["ANYWAN_NAT"], "-o "+c.Uplink+" -s "+source+" -j MASQUERADE")
	}
	byChain["ANYWAN_FWD"] = append(byChain["ANYWAN_FWD"], "-i "+c.Iface+" -j DROP", "-o "+c.Iface+" -j DROP")
	if closeOther {
		// This interface was not forwarding before AnyWAN. Don't start
		// forwarding unsolicited incoming traffic to other interfaces now.
		byChain["ANYWAN_FWD"] = append(byChain["ANYWAN_FWD"], "-i "+c.Uplink+" -j DROP")
	}
	return byChain
}

func setFirewall(c Config, closeOther bool) error {
	rules := nodeFirewall(c, closeOther)
	for _, ch := range nodeChains {
		if _, err := ch.ipt("-N", ch.name); err != nil {
			return err
		}
		for _, line := range rules[ch.name] {
			if _, err := ch.ipt(append([]string{"-A", ch.name}, strings.Fields(line)...)...); err != nil {
				return err
			}
		}
		if _, err := ch.ipt("-I", ch.parent, "1", "-j", ch.name); err != nil {
			return err
		}
	}
	return nil
}

func uplinkRoute(name string) (nl.Route, error) {
	l, err := nl.LinkByName(name)
	if err != nil {
		return nl.Route{}, err
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		return nl.Route{}, fmt.Errorf("uplink %s is down", name)
	}
	// Android keeps defaults in per-network tables, often no IPv4 default
	// in main. Look up routes in ALL tables for the requested interface.
	idx := l.Attrs().Index
	all, err := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{LinkIndex: idx}, nl.RT_FILTER_OIF|nl.RT_FILTER_TABLE)
	if err != nil {
		return nl.Route{}, err
	}
	best := bestDefault(all)
	if best == nil {
		return nl.Route{}, fmt.Errorf("%s has no usable IPv4 default route", name)
	}
	out := route(nodeOut, idx, "0.0.0.0/0")
	if best.Gw.To4() != nil && !best.Gw.IsUnspecified() {
		out.Gw = best.Gw
		out.Flags = int(nl.FLAG_ONLINK)
		out.Scope = nl.SCOPE_UNIVERSE
	}
	return out, nil
}

func bestDefault(routes []nl.Route) *nl.Route {
	var best *nl.Route
	for i := range routes {
		r := &routes[i]
		if r.Type != unix.RTN_UNICAST || r.Table == nodeOut || r.Table == nodeIn || r.Flags&unix.RTNH_F_LINKDOWN != 0 {
			continue
		}
		if r.Dst != nil {
			bits, _ := r.Dst.Mask.Size()
			if bits > 0 {
				continue
			}
		}
		if best == nil || r.Priority < best.Priority {
			best = r
		}
	}
	return best
}

func nodeRoutes(c Config, tunIdx int, out nl.Route) error {
	if err := addRoute(out); err != nil {
		return err
	}
	if err := addRule(routingRule(ruleOutbound, nodeOut, c.Iface)); err != nil {
		return err
	}
	// Route only replies arriving on the selected uplink. Locally generated
	// packets (heartbeat and encrypted UDP) continue to use the LAN directly.
	// The ingress constraint disambiguates the overlapping physical LAN.
	for _, dst := range []string{c.Subnet, c.Peer + "/32"} {
		if err := addRoute(route(nodeIn, tunIdx, dst)); err != nil {
			return err
		}
		r := routingRule(ruleReturn, nodeIn, c.Uplink)
		_, r.Dst, _ = net.ParseCIDR(dst)
		if err := addRule(r); err != nil {
			return err
		}
	}
	return nil
}

var node struct {
	sync.Mutex
	iface           string
	restore         bool
	v6Active        bool
	uplink6         string
	lan6            string
	restoreAllV6    bool
	restoreRAUplink string
	restoreRALAN    string
}

func StartNode(c Config) (err error) {
	node.Lock()
	defer node.Unlock()
	if err = c.validate(true); err != nil {
		return err
	}
	if node.iface != "" {
		return errors.New("another node session is active")
	}
	if err = cleanupNode(c); err != nil {
		return err
	}
	out, err := uplinkRoute(c.Uplink)
	if err != nil {
		return err
	}
	index, err := configure(c)
	if err != nil {
		return err
	}
	current, err := os.ReadFile(sysctl(c.Uplink, "forwarding"))
	if err != nil {
		return err
	}
	node.iface = c.Iface
	node.restore = strings.TrimSpace(string(current)) == "0"
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanupNode(c))
		}
	}()
	if err = setFirewall(c, node.restore); err != nil {
		return err
	}
	if err = nodeRoutes(c, index, out); err != nil {
		return err
	}
	if err = writeKnob(c.Uplink, "forwarding", "1"); err != nil {
		return err
	}
	if err = writeKnob(c.Iface, "forwarding", "1"); err != nil {
		return err
	}
	// Optional pure-L3 IPv6 forwarding (no NAT66 required on Android).
	// Errors here are non-fatal so IPv4 continues working via Scheme B fallback.
	if c.IPv6 != "" && c.Uplink6 != "" {
		if out6, e6 := uplinkRoute6(c.Uplink6); e6 == nil {
			curAll6, eAll := os.ReadFile(sysctl6("all", "forwarding"))
			raUplink, _ := os.ReadFile(sysctl6(c.Uplink6, "accept_ra"))
			raLAN, _ := os.ReadFile(sysctl6(c.LAN, "accept_ra"))
			closeOther6 := eAll == nil && strings.TrimSpace(string(curAll6)) == "0"
			prevRAUplink := strings.TrimSpace(string(raUplink))
			prevRALAN := strings.TrimSpace(string(raLAN))
			if e := setFirewall6(c, closeOther6); e == nil {
				if e := nodeRoutes6(c, index, out6); e == nil {
					if prevRAUplink == "1" {
						_ = writeKnob6(c.Uplink6, "accept_ra", "2")
					}
					if prevRALAN == "1" {
						_ = writeKnob6(c.LAN, "accept_ra", "2")
					}
					if writeKnob6("all", "forwarding", "1") == nil &&
						writeKnob6(c.Uplink6, "forwarding", "1") == nil &&
						writeKnob6(c.Iface, "forwarding", "1") == nil {
						node.v6Active = true
						node.uplink6 = c.Uplink6
						node.lan6 = c.LAN
						node.restoreAllV6 = closeOther6
						if prevRAUplink == "1" {
							node.restoreRAUplink = "1"
						}
						if prevRALAN == "1" {
							node.restoreRALAN = "1"
						}
					} else {
						if closeOther6 {
							_ = writeKnob6("all", "forwarding", "0")
						}
						if prevRAUplink == "1" {
							_ = writeKnob6(c.Uplink6, "accept_ra", "1")
						}
						if prevRALAN == "1" {
							_ = writeKnob6(c.LAN, "accept_ra", "1")
						}
						for _, ch := range nodeChains6 {
							_ = ch.clear6()
						}
						_ = removePolicy6(func(p, t int) bool {
							return (p == ruleOutbound && t == nodeOut) || (p == ruleReturn && t == nodeIn)
						}, func(t int) bool { return t == nodeOut || t == nodeIn })
					}
				} else {
					for _, ch := range nodeChains6 {
						_ = ch.clear6()
					}
					_ = removePolicy6(func(p, t int) bool {
						return (p == ruleOutbound && t == nodeOut) || (p == ruleReturn && t == nodeIn)
					}, func(t int) bool { return t == nodeOut || t == nodeIn })
				}
			}
		}
	}
	return nil
}

func StopNode(c Config) error {
	node.Lock()
	defer node.Unlock()
	if err := c.validate(true); err != nil {
		return err
	}
	if node.iface != "" && node.iface != c.Iface {
		return fmt.Errorf("a different session is active")
	}
	return cleanupNode(c)
}

func cleanupNode(c Config) error {
	var err error
	if node.iface != "" {
		if e := writeKnob(c.Iface, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
			err = e
		}
		if node.restore {
			if e := writeKnob(c.Uplink, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
				err = errors.Join(err, e)
			}
		}
		if node.v6Active {
			if e := writeKnob6(c.Iface, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
				err = errors.Join(err, e)
			}
			if node.restoreAllV6 {
				if e := writeKnob6("all", "forwarding", "0"); e != nil && !os.IsNotExist(e) {
					err = errors.Join(err, e)
				}
				if node.uplink6 != "" {
					if e := writeKnob6(node.uplink6, "forwarding", "0"); e != nil && !os.IsNotExist(e) {
						err = errors.Join(err, e)
					}
				}
			}
			if node.restoreRAUplink != "" && node.uplink6 != "" {
				_ = writeKnob6(node.uplink6, "accept_ra", node.restoreRAUplink)
			}
			if node.restoreRALAN != "" && node.lan6 != "" {
				_ = writeKnob6(node.lan6, "accept_ra", node.restoreRALAN)
			}
		}
	}
	node.iface = ""
	node.restore = false
	node.v6Active = false
	node.uplink6 = ""
	node.lan6 = ""
	node.restoreAllV6 = false
	node.restoreRAUplink = ""
	node.restoreRALAN = ""
	for _, ch := range nodeChains {
		err = errors.Join(err, ch.clear())
	}
	for _, ch := range nodeChains6 {
		_ = ch.clear6()
	}
	err = errors.Join(err, removePolicy(func(p, t int) bool {
		return (p == ruleOutbound && t == nodeOut) || (p == ruleReturn && t == nodeIn)
	}, func(t int) bool { return t == nodeOut || t == nodeIn }))
	_ = removePolicy6(func(p, t int) bool {
		return (p == ruleOutbound && t == nodeOut) || (p == ruleReturn && t == nodeIn)
	}, func(t int) bool { return t == nodeOut || t == nodeIn })
	return err
}
