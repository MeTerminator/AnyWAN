//go:build linux

package app

import (
	"anywan/internal/policy"
	"anywan/internal/tunnel"
	"os"
	"testing"
)

func TestOpenWrtTunnelLifecycle(t *testing.T) {
	if os.Getenv("ANYWAN_VM_TEST") != "isolated-test-guest" {
		t.Skip("requires disposable OpenWrt VM")
	}
	if _, err := os.Stat("/.anywan-disposable"); err != nil {
		t.Skip("not a lab")
	}
	g := newGateway(Config{Gateway: "192.168.1.1", Subnet: "192.168.1.0/24", LAN: "br-lan", MTU: 1360})
	defer g.close()
	keys, _ := tunnel.Generate()
	l, err := g.prepare(record{Slot: 1}, hello{Name: "test", Public: keys.Public}, "192.168.1.100")
	if err != nil {
		t.Fatal(err)
	}
	g.links["lab"] = l
	l.last = g.now()
	l.ready = true
	if err = g.selectExit("lab"); err != nil {
		t.Fatal(err)
	}
	if err = policy.Healthy(l.pc); err != nil {
		t.Fatal(err)
	}
	if err = g.selectExit("wan"); err != nil {
		t.Fatal(err)
	}
	if err = g.drop("lab"); err != nil {
		t.Fatal(err)
	}
	if err = policy.Cleanup(); err != nil {
		t.Fatal(err)
	}
}
