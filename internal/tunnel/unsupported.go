//go:build !linux

package tunnel

import (
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"syscall"
)

func create(string, int) (tun.Device, error) { return nil, fmt.Errorf("Linux required") }
func newBind(string) conn.Bind               { return conn.NewDefaultBind() }
func Control(string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return fmt.Errorf("Linux required") }
}
