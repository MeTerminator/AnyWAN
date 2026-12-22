//go:build linux

package policy

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestNodeRouteAndFilter(t *testing.T) {
	_, notDefault, _ := net.ParseCIDR("192.168.3.0/24")
	got := bestDefault([]nl.Route{
		{Type: unix.RTN_UNICAST, Dst: notDefault},
		{Type: unix.RTN_UNICAST, Table: nodeOut},
		{Type: unix.RTN_UNICAST, Table: 104, Flags: unix.RTNH_F_LINKDOWN},
		{Type: unix.RTN_UNICAST, Table: 105, Priority: 20},
		{Type: unix.RTN_UNICAST, Table: 106, Priority: 10},
	})
	if got == nil || got.Table != 106 {
		t.Fatalf("wrong cellular default %v", got)
	}
	c := fixture()
	c.Address, c.Peer = c.Peer, c.Address
	c.Uplink = "cell0"
	rules := nodeFirewall(c, true)
	forward := strings.Join(rules["ANYWAN_FWD"], "\n")
	for _, want := range []string{"-i cell0 -o aw1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-i aw1 -o cell0 -s 192.168.1.0/24 -j ACCEPT", "-i aw1 -o cell0 -s 10.231.1.1/32 -j ACCEPT", "-i aw1 -j DROP", "-i cell0 -j DROP"} {
		if !strings.Contains(forward, want) {
			t.Fatal(want)
		}
	}
}

func TestNodeCrashRecovery(t *testing.T) {
	rules := "-A ANYWAN_FWD -i rmnet_data0 -o awNode -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A ANYWAN_FWD -i awNode -j DROP"
	if priorUplink(rules) != "" {
		t.Error("must preserve forwarding when previously enabled")
	}
	if priorUplink(rules+"\n-A ANYWAN_FWD -i rmnet_data0 -j DROP") != "rmnet_data0" {
		t.Error("missing recovery marker")
	}
}

// TestIsolatedPolicy exercises the real kernel in a disposable virtual
// machine. It never runs on a user's system under default go test.
func TestIsolatedPolicy(t *testing.T) {
	if b, _ := os.ReadFile("/proc/cmdline"); os.Getenv("ANYWAN_VM_TEST") != "isolated-test-guest" || !strings.Contains(string(b), "anywan_disposable_test=1") {
		t.Skip("only in disposable VM")
	}
	g := fixture()
	n := g
	n.Address, n.Peer = n.Peer, n.Address
	n.Uplink = "cell0"
	n.LAN = "wlan0"
	var err error
	switch os.Getenv("STEP") {
	case "prepare":
		err = Prepare(g)
	case "activate":
		err = Activate(g)
	case "healthy":
		err = Healthy(g)
	case "deactivate":
		err = Deactivate()
	case "cleanup":
		err = Cleanup()
	case "node":
		err = StartNode(n)
		if err == nil {
			t.Cleanup(func() {
				if err := os.WriteFile("/tmp/node_ready", nil, 0600); err != nil {
					t.Error(err)
				}
				until := time.Now().Add(30 * time.Second)
				for time.Now().Before(until) {
					if _, err := os.Stat("/tmp/test_done"); err == nil {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				if e := StopNode(n); e != nil {
					t.Error(e)
				}
			})
		}
	default:
		t.Fatal("unknown step")
	}
	if err != nil {
		t.Fatal(err)
	}
}
