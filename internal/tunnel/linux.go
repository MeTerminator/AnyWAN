//go:build linux

package tunnel

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"net"
	"os"
	"syscall"
)

func create(name string, mtu int) (tun.Device, error) {
	path := "/dev/net/tun"
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = "/dev/tun"
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	// Exclusive creation avoids attaching to an unrelated persistent interface.
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, err
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fd = -1
	t, err := tun.CreateTUNFromFile(f, mtu)
	if err != nil {
		f.Close()
	}
	return t, err
}
func newBind(lan string) conn.Bind {
	if lan == "" {
		return conn.NewDefaultBind()
	}
	return &lanBind{Bind: conn.NewDefaultBind(), lan: lan}
}

// Bind both tunnel and registration sockets to the LAN. Avoid accidentally
// sending transport packets via a mobile default route on multi-homed nodes.
type lanBind struct {
	conn.Bind
	lan string
	udp *net.UDPConn
}

func (l *lanBind) BatchSize() int { return 1 }
func (l *lanBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if l.udp != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	lc := net.ListenConfig{Control: Control(l.lan)}
	c, e := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if e != nil {
		return nil, 0, e
	}
	u := c.(*net.UDPConn)
	l.udp = u
	receive := func(buf [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, a, err := u.ReadFromUDPAddrPort(buf[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: a}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(u.LocalAddr().(*net.UDPAddr).Port), nil
}
func (l *lanBind) Close() error {
	if l.udp == nil {
		return nil
	}
	u := l.udp
	l.udp = nil
	return u.Close()
}
func (l *lanBind) Send(buf [][]byte, ep conn.Endpoint) error {
	if l.udp == nil {
		return net.ErrClosed
	}
	a := ep.(*conn.StdNetEndpoint).AddrPort
	for _, p := range buf {
		if _, e := l.udp.WriteToUDPAddrPort(p, a); e != nil {
			return e
		}
	}
	return nil
}
func Control(iface string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), iface) }); e != nil {
			return e
		}
		return err
	}
}
