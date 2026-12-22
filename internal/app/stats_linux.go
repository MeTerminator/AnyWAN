//go:build linux

package app

import (
	"os"
	"strconv"
	"strings"
)

func readIfaceBytes(iface string) (rxBytes, txBytes uint64, ok bool) {
	rx, err := readSysUint("/sys/class/net/" + iface + "/statistics/rx_bytes")
	if err != nil {
		return 0, 0, false
	}
	tx, err := readSysUint("/sys/class/net/" + iface + "/statistics/tx_bytes")
	if err != nil {
		return 0, 0, false
	}
	return rx, tx, true
}

func readSysUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}
