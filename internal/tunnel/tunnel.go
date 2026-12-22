// Package tunnel embeds WireGuard. It never launches wg, wg-quick or a service.
package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
)

type Keys struct{ Private, Public string }

func Generate() (Keys, error) {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return Keys{}, e
	}
	return Keys{hex.EncodeToString(k.Bytes()), hex.EncodeToString(k.PublicKey().Bytes())}, nil
}

type Config struct {
	Name, Peer, Endpoint, LAN string
	Keys                      Keys
	Allowed                   []string
	Port, MTU                 int
}

func ValidKey(s string) bool {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return false
	}
	var zero [32]byte
	return [32]byte(b) != zero
}
func Open(c Config) (*device.Device, error) {
	if !ValidKey(c.Peer) || !ValidKey(c.Keys.Private) {
		return nil, errors.New("invalid WG keys")
	}
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\n", c.Keys.Private, c.Port, c.Peer)
	if c.Endpoint != "" {
		if _, err := netip.ParseAddrPort(c.Endpoint); err != nil {
			return nil, err
		}
		cfg += "endpoint=" + c.Endpoint + "\npersistent_keepalive_interval=5\n"
	}
	for _, s := range c.Allowed {
		if _, e := netip.ParsePrefix(s); e != nil {
			return nil, e
		}
		cfg += "allowed_ip=" + s + "\n"
	}
	t, err := create(c.Name, c.MTU)
	if err != nil {
		return nil, fmt.Errorf("TUN %s: %w", c.Name, err)
	}
	return start(t, newBind(c.LAN), cfg)
}
func start(t tun.Device, b conn.Bind, cfg string) (*device.Device, error) {
	d := device.NewDevice(t, b, device.NewLogger(device.LogLevelSilent, ""))
	err := d.IpcSet(cfg)
	if err == nil {
		err = d.Up()
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}
