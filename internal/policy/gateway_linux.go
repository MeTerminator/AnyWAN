package policy

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	nl "github.com/vishvananda/netlink"
)

func nft(script string) error {
	if script == "" {
		return nil
	}
	_, err := run(script, "nft", "-f", "-")
	return err
}

// Prepare a source-specific path so gateway health probes never test
// the ordinary WAN. Neither a fresh registration nor a probe selects a node.
func Prepare(c Config) (err error) {
	if err = c.validate(false); err != nil {
		return err
	}
	if err = nft(guardScript(c)); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, Unprepare(c))
		}
	}()
	index, err := configure(c)
	if err != nil {
		return err
	}
	if err = addRoute(route(c.table(), index, "0.0.0.0/0")); err != nil {
		return err
	}
	r := routingRule(ruleProbe, c.table(), "lo")
	_, r.Src, _ = net.ParseCIDR(c.Address + "/32")
	if err = addRule(r); err != nil {
		return err
	}
	if c.IPv6 != "" {
		r6 := route6(c.table(), index, "::/0")
		if err = addRoute(r6); err != nil {
			return err
		}
		rule6 := routingRule6(ruleProbe, c.table(), "lo")
		_, rule6.Src, _ = net.ParseCIDR(c.IPv6 + "/128")
		if err = addRule(rule6); err != nil {
			return err
		}
	}
	return nil
}

func Unprepare(c Config) error {
	if err := c.validate(false); err != nil {
		return err
	}
	routeErr := removePolicy(func(p, t int) bool { return t == c.table() && (p == ruleProbe || p == ruleLAN) }, func(t int) bool { return t == c.table() })
	route6Err := removePolicy6(func(p, t int) bool { return t == c.table() && (p == ruleProbe || p == ruleLAN) }, func(t int) bool { return t == c.table() })
	return errors.Join(routeErr, route6Err, deleteGuards(c.Iface))
}

func Activate(c Config) error {
	if err := c.validate(false); err != nil {
		return err
	}
	l, err := nl.LinkByName(c.Iface)
	if err != nil {
		return err
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("%s is down", c.Iface)
	}
	tables, err := tableList()
	if err != nil {
		return err
	}
	if !tables["anywan_guard_"+c.Iface] || tables["anywan_active"] {
		return errors.New("gateway firewall state changed; reconnect node")
	}
	if tables["anywan_reset"] {
		if err = nft("delete table inet anywan_reset\n"); err != nil {
			return err
		}
	}
	if c.IPv6Ready && len(c.LAN6) == 0 {
		c.LAN6 = lanGlobalIPv6Prefixes(c.LAN)
	}
	// The administrator switches via Deactivate -> Activate. Firewall
	// classification and BOTH fw4 exceptions commit as one nft transaction.
	mask := markMask
	r := routingRule(ruleLAN, c.table(), c.LAN)
	r.Mark = c.mark()
	r.Mask = &mask
	if err = addRule(r); err != nil {
		return err
	}
	var r6 *nl.Rule
	if c.IPv6Ready && c.IPv6 != "" {
		r6 = routingRule6(ruleLAN, c.table(), c.LAN)
		r6.Mark = c.mark()
		r6.Mask = &mask
		if err = addRule(r6); err != nil {
			return errors.Join(err, nl.RuleDel(r))
		}
	}
	if err = nft(gatewayScript(c)); err != nil {
		if r6 != nil {
			err = errors.Join(err, nl.RuleDel(r6))
		}
		return errors.Join(err, nl.RuleDel(r))
	}
	return nil
}

func gatewayTable(table int) bool { return table >= firstTable && table <= lastTable }

var ownedHandles = regexp.MustCompile(`(?m)comment "anywan-(?:in|out)"\s+# handle ([0-9]+)\s*$`)

func fwRules() (string, error) {
	return run("", "nft", "-a", "list", "chain", "inet", "fw4", "forward")
}

func Healthy(c Config) error {
	if err := c.validate(false); err != nil {
		return err
	}
	chain, err := fwRules()
	if err != nil {
		return err
	}
	if len(ownedHandles.FindAllString(chain, -1)) != 2 || !strings.Contains(chain, `"`+c.Iface+`"`) {
		return errors.New("fw4 reloaded or AnyWAN forwarding rules missing")
	}
	tables, err := tableList()
	if err != nil {
		return err
	}
	if !tables["anywan_active"] || !tables["anywan_guard_"+c.Iface] {
		return errors.New("missing ANYWAN classification or guard")
	}
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	found4 := false
	for _, r := range rules {
		if r.Priority == ruleLAN && r.Table == c.table() && r.IifName == c.LAN && r.Mark == c.mark() && r.Mask != nil && *r.Mask == markMask {
			found4 = true
			break
		}
	}
	if !found4 {
		return errors.New("missing AnyWAN routing policy")
	}
	if c.IPv6Ready && c.IPv6 != "" {
		rules6, err := nl.RuleList(nl.FAMILY_V6)
		if err != nil {
			return err
		}
		found6 := false
		for _, r := range rules6 {
			if r.Priority == ruleLAN && r.Table == c.table() && r.IifName == c.LAN && r.Mark == c.mark() && r.Mask != nil && *r.Mask == markMask {
				found6 = true
				break
			}
		}
		if !found6 {
			return errors.New("missing AnyWAN IPv6 routing policy")
		}
	}
	return nil
}

// Repair restores guard/active nftables rules and policy routing after an
// external fw4 reload without dropping the active node selection.
func Repair(c Config) error {
	if err := c.validate(false); err != nil {
		return err
	}
	tables, err := tableList()
	if err != nil {
		return err
	}
	if !tables["anywan_guard_"+c.Iface] {
		if err := nft(guardScript(c)); err != nil {
			return err
		}
	}
	if err := Deactivate(); err != nil {
		return err
	}
	return Activate(c)
}

func tableList() (map[string]bool, error) {
	out, err := run("", "nft", "list", "tables")
	if err != nil {
		return nil, err
	}
	tables := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if name, ok := strings.CutPrefix(line, "table inet "); ok {
			tables[strings.TrimSpace(name)] = true
		}
	}
	return tables, nil
}

func Deactivate() error {
	var result error
	tables, err := tableList()
	if err != nil {
		result = err
	}
	if tables["anywan_active"] {
		result = errors.Join(result, nft("delete table inet anywan_active\n"))
		if !tables["anywan_reset"] {
			result = errors.Join(result, nft(resetScript()))
		}
	}
	// fw4 may have been reloaded independently. Do not depend on it to
	// deactivate classification or remove the actual policy-routing rule.
	if tables["fw4"] {
		if chain, e := fwRules(); e == nil {
			var script strings.Builder
			for _, m := range ownedHandles.FindAllStringSubmatch(chain, -1) {
				fmt.Fprintf(&script, "delete rule inet fw4 forward handle %s\n", m[1])
			}
			result = errors.Join(result, nft(script.String()))
		}
	}
	return errors.Join(
		result,
		removePolicy(func(p, t int) bool { return p == ruleLAN && gatewayTable(t) }, nil),
		removePolicy6(func(p, t int) bool { return p == ruleLAN && gatewayTable(t) }, nil),
	)
}

func deleteGuards(iface string) error {
	tables, err := tableList()
	if err != nil {
		return err
	}
	var script strings.Builder
	for name := range tables {
		tun, ok := strings.CutPrefix(name, "anywan_guard_")
		if ok && validTunnel.MatchString(tun) && (iface == "" || tun == iface) {
			fmt.Fprintf(&script, "delete table inet %s\n", name)
		}
	}
	return nft(script.String())
}

// Cleanup is for gateway startup/shutdown only, with no live tunnel owners.
func Cleanup() error {
	err := Deactivate()
	if tables, terr := tableList(); terr == nil && tables["anywan_reset"] {
		err = errors.Join(err, nft("delete table inet anywan_reset\n"))
	}
	return errors.Join(err, deleteGuards(""),
		removePolicy(func(p, t int) bool { return p == ruleProbe && gatewayTable(t) }, gatewayTable),
		removePolicy6(func(p, t int) bool { return p == ruleProbe && gatewayTable(t) }, gatewayTable),
	)
}
