//go:build linux

package policy

import (
	"slices"
	"testing"
)

func TestNodeFirewall6(t *testing.T) {
	c := Config{
		Iface:   "awNode",
		LAN:     "wlan0",
		Uplink6: "rmnet_data5",
		IPv6:    "2408:8000:1234:5678:a701::1",
	}

	closed := nodeFirewall6(c, true)
	fwdClosed := closed["ANYWAN_FWD"]
	for _, want := range []string{
		"-i rmnet_data5 -o awNode -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-i awNode -o rmnet_data5 -s 2408:8000:1234:5678:a701::1/128 -j ACCEPT",
		"-i awNode -j DROP",
		"-o awNode -j DROP",
		"-i wlan0 -o rmnet_data5 -j DROP",
		"-i rmnet_data5 -j DROP",
	} {
		if !slices.Contains(fwdClosed, want) {
			t.Errorf("closeOther6=true missing %q in %v", want, fwdClosed)
		}
	}

	open := nodeFirewall6(c, false)
	fwdOpen := open["ANYWAN_FWD"]
	for _, unwanted := range []string{
		"-i wlan0 -o rmnet_data5 -j DROP",
		"-i rmnet_data5 -j DROP",
	} {
		if slices.Contains(fwdOpen, unwanted) {
			t.Errorf("closeOther6=false must omit %q in %v", unwanted, fwdOpen)
		}
	}
	if !slices.Contains(open["ANYWAN_INPUT"], "-i awNode -j DROP") {
		t.Errorf("missing ANYWAN_INPUT drop rule: %v", open["ANYWAN_INPUT"])
	}
}
