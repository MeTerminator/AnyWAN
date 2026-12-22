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

func (ch nodeChain) ipt(args ...string) (string, error) {
	a := []string{"-w", "2", "-t", ch.table}
	return run("", "iptables", append(a, args...)...)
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
	iface   string
	restore bool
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
	return writeKnob(c.Iface, "forwarding", "1")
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
	}
	node.iface = ""
	node.restore = false
	for _, ch := range nodeChains {
		err = errors.Join(err, ch.clear())
	}
	return errors.Join(err, removePolicy(func(p, t int) bool {
		return (p == ruleOutbound && t == nodeOut) || (p == ruleReturn && t == nodeIn)
	}, func(t int) bool { return t == nodeOut || t == nodeIn }))
}
