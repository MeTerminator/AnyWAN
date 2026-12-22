package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func run(input string, binary string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w %s", binary, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func sysctl(dev, key string) string { return "/proc/sys/net/ipv4/conf/" + dev + "/" + key }
func writeKnob(dev, key, v string) error {
	path := sysctl(dev, key)
	val, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(val)) == v {
		return nil
	}
	return os.WriteFile(path, []byte(v+"\n"), 0644)
}

func configure(c Config) (int, error) {
	link, err := nl.LinkByName(c.Iface)
	if err != nil {
		return 0, err
	}
	addr, err := nl.ParseAddr(c.Address + "/30")
	if err != nil {
		return 0, err
	}
	if err = nl.LinkSetMTU(link, c.MTU); err != nil {
		return 0, err
	}
	if err = nl.AddrReplace(link, addr); err != nil {
		return 0, err
	}
	// When PPPoE is down even loose RPF rejects a public source without a
	// main-table default. On the gateway the per-TUN conntrack guard is
	// stricter: it only admits replies for our probes or the matching tag.
	// Never change the LAN, WAN or global RPF setting.
	rpf := "0"
	if c.Uplink != "" {
		rpf = "2"
	}
	if err = writeKnob(c.Iface, "rp_filter", rpf); err != nil {
		return 0, err
	}
	if err = nl.LinkSetUp(link); err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

func route(table, idx int, dst string) nl.Route {
	_, network, _ := net.ParseCIDR(dst)
	return nl.Route{Table: table, Family: nl.FAMILY_V4, Dst: network, LinkIndex: idx, Scope: nl.SCOPE_LINK, Protocol: proto}
}

func routingRule(priority, table int, input string) *nl.Rule {
	r := nl.NewRule()
	r.Family = nl.FAMILY_V4
	r.Table = table
	r.Priority = priority
	r.IifName = input
	return r
}

func addRoute(r nl.Route) error {
	if err := nl.RouteAdd(&r); err != nil {
		return fmt.Errorf("anywan route table %d: %w", r.Table, err)
	}
	return nil
}

func addRule(r *nl.Rule) error {
	if err := nl.RuleAdd(r); err != nil {
		return fmt.Errorf("anywan ip rule %d: %w", r.Priority, err)
	}
	return nil
}

// Only remove our priority/table pairs and our privately tagged routes.
// Never clear an entire system routing table or affect the local/main rules.
func removePolicy(match func(priority, table int) bool, matchRoute func(table int) bool) error {
	var result error
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if match(r.Priority, r.Table) {
			if err = nl.RuleDel(&r); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				result = errors.Join(result, err)
			}
		}
	}
	if matchRoute == nil {
		return result
	}
	routes, err := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{Protocol: proto}, nl.RT_FILTER_TABLE|nl.RT_FILTER_PROTOCOL)
	if err != nil {
		return errors.Join(result, err)
	}
	for _, r := range routes {
		if matchRoute(r.Table) {
			if err = nl.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
				result = errors.Join(result, err)
			}
		}
	}
	return result
}
