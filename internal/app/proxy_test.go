package app

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProxyTunnels(t *testing.T) {
	for _, mode := range []string{"connect", "socks5"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			a.SetDeadline(time.Now().Add(2 * time.Second))
			target := make(chan string, 1)
			go proxyConn(b, func(_ context.Context, addr string) (net.Conn, error) {
				target <- addr
				c, d := net.Pipe()
				go func() { defer d.Close(); io.Copy(d, d) }()
				return c, nil
			})
			r := bufio.NewReader(a)
			if mode == "connect" {
				io.WriteString(a, "CONNECT dav.test:443 HTTP/1.1\r\nHost: dav.test:443\r\n\r\n")
				if s, e := r.ReadString('\n'); e != nil || !strings.Contains(s, "200") {
					t.Fatal(s, e)
				}
				r.ReadString('\n')
			} else {
				a.Write([]byte{5, 1, 0})
				p := make([]byte, 10)
				if _, e := io.ReadFull(r, p[:2]); e != nil || p[1] != 0 {
					t.Fatal(e)
				}
				a.Write(append(append([]byte{5, 1, 0, 3, 8}, []byte("dav.test")...), 1, 187))
				if _, e := io.ReadFull(r, p); e != nil || p[1] != 0 {
					t.Fatal(e)
				}
			}
			if addr := <-target; addr != "dav.test:443" {
				t.Fatal(addr)
			}
			io.WriteString(a, "upload data\n")
			if s, e := r.ReadString('\n'); e != nil || s != "upload data\n" {
				t.Fatal(s, e)
			}
		})
	}
}

func TestProxyHotReload(t *testing.T) {
	cfg := Config{
		Gateway:      "127.0.0.1",
		LAN:          "lo",
		Subnet:       "127.0.0.0/8",
		WAN:          "eth0",
		MTU:          1360,
		Probes:       []string{"1.1.1.1:443"},
		ProxyPort:    0,
		ProxyClients: []string{"127.0.0.2"},
		DNS:          []string{"1.1.1.1:53"},
	}
	ps, err := newProxyServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.close()

	// Pick an unused port by probing ephemerally.
	tmpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port1 := tmpLn.Addr().(*net.TCPAddr).Port
	tmpLn.Close()

	cfg.ProxyPort = port1
	if err := ps.reload(cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := ps.allowed("127.0.0.1"); ok {
		t.Fatal("127.0.0.1 should be rejected by whitelist")
	}
	if _, ok := ps.allowed("127.0.0.2"); !ok {
		t.Fatal("127.0.0.2 should be allowed by whitelist")
	}

	// Enable allow_all in-place without changing port.
	cfg.ProxyAllowAll = true
	if err := ps.reload(cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := ps.allowed("127.0.0.1"); !ok {
		t.Fatal("127.0.0.1 should be allowed when allow_all=true")
	}
	if _, ok := ps.allowed("192.168.1.9"); ok {
		t.Fatal("outside LAN subnet should be rejected")
	}

	// Disable proxy closes listener.
	cfg.ProxyPort = 0
	if err := ps.reload(cfg); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strings.TrimSpace(itoa(port1))), 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("expected listener closed")
	}
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
