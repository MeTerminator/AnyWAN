package app

import (
	"anywan/internal/tunnel"
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type proxyServer struct {
	mu       sync.RWMutex
	cfg      Config
	lan      netip.Prefix
	listener net.Listener
	slots    chan struct{}
}

func newProxyServer(cfg Config) (*proxyServer, error) {
	p := &proxyServer{slots: make(chan struct{}, 128)}
	if err := p.reload(cfg); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *proxyServer) reload(cfg Config) error {
	lan, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if cfg.ProxyPort == 0 {
		if p.listener != nil {
			_ = p.listener.Close()
			p.listener = nil
		}
		p.cfg = cfg
		p.lan = lan
		return nil
	}

	if p.listener == nil || p.cfg.ProxyPort != cfg.ProxyPort || p.cfg.Gateway != cfg.Gateway {
		ln, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", cfg.Gateway, cfg.ProxyPort))
		if err != nil {
			return err
		}
		old := p.listener
		p.listener = ln
		p.cfg = cfg
		p.lan = lan
		go p.acceptLoop(ln)
		if old != nil {
			_ = old.Close()
		}
		return nil
	}

	p.cfg = cfg
	p.lan = lan
	return nil
}

func (p *proxyServer) close() {
	p.mu.Lock()
	ln := p.listener
	p.listener = nil
	p.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (p *proxyServer) allowed(ip string) (Config, bool) {
	p.mu.RLock()
	cfg := p.cfg
	lan := p.lan
	p.mu.RUnlock()
	if cfg.ProxyAllowAll {
		addr, err := netip.ParseAddr(ip)
		return cfg, err == nil && lan.Contains(addr)
	}
	return cfg, slices.Contains(cfg.ProxyClients, ip)
}

func (p *proxyServer) acceptLoop(l net.Listener) {
	for {
		client, e := l.Accept()
		if e != nil {
			return
		}
		ip, _, _ := net.SplitHostPort(client.RemoteAddr().String())
		cfg, ok := p.allowed(ip)
		if !ok {
			client.Close()
			continue
		}
		select {
		case p.slots <- struct{}{}:
			go func() { defer func() { <-p.slots }(); proxyConn(client, cfg.wanDial) }()
		default:
			client.Close()
		}
	}
}

// The OpenList listener fails closed: both DNS and the final connection use
// SO_BINDTODEVICE. Never retry a failed dial using the system default route.
func (c Config) wanDial(ctx context.Context, target string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(target)
	if e != nil {
		return nil, e
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 {
		return nil, errors.New("invalid port")
	}
	d := net.Dialer{Control: tunnel.Control(c.WAN)}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		for _, ns := range c.DNS {
			resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) { return d.DialContext(ctx, network, ns) }}
			q, done := context.WithTimeout(ctx, 3*time.Second)
			ips, e = resolver.LookupNetIP(q, "ip4", strings.TrimSuffix(host, ".")+".")
			done()
			if e == nil && len(ips) > 0 {
				break
			}
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			continue
		}
		if up, e := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port)); e == nil {
			return up, nil
		}
	}
	return nil, errors.New("WAN unavailable")
}
func socksRequest(r *bufio.Reader, w io.Writer) (string, error) {
	bad := errors.New("unsupported SOCKS request")
	var b [260]byte
	if _, e := io.ReadFull(r, b[:2]); e != nil || b[0] != 5 {
		return "", bad
	}
	methods := b[:int(b[1])]
	if _, e := io.ReadFull(r, methods); e != nil || !slices.Contains(methods, byte(0)) {
		w.Write([]byte{5, 255})
		return "", bad
	}
	w.Write([]byte{5, 0})
	if _, e := io.ReadFull(r, b[:4]); e != nil || b[0] != 5 || b[1] != 1 || b[2] != 0 {
		return "", bad
	}
	var host string
	switch b[3] {
	case 1:
		if _, e := io.ReadFull(r, b[:4]); e != nil {
			return "", e
		}
		host = net.IP(b[:4]).String()
	case 3:
		n, e := r.ReadByte()
		if e != nil || n == 0 {
			return "", bad
		}
		if _, e = io.ReadFull(r, b[:n]); e != nil {
			return "", e
		}
		host = string(b[:n])
	default:
		return "", bad
	}
	if _, e := io.ReadFull(r, b[:2]); e != nil {
		return "", e
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[:2])))), nil
}
func proxyConn(client net.Conn, dial func(context.Context, string) (net.Conn, error)) {
	defer client.Close()
	client.SetDeadline(time.Now().Add(12 * time.Second))
	lr := &io.LimitedReader{R: client, N: 32768}
	r := bufio.NewReader(lr)
	b, e := r.Peek(1)
	if e != nil {
		return
	}
	socks := b[0] == 5
	var target string
	var req *http.Request
	if socks {
		target, e = socksRequest(r, client)
		if e != nil {
			return
		}
	} else {
		req, e = http.ReadRequest(r)
		if e != nil {
			return
		}
		if req.Method == http.MethodConnect {
			target = req.Host
		} else {
			if req.URL.Scheme != "http" || req.URL.Host == "" || req.Header.Get("Upgrade") != "" {
				return
			}
			target = req.URL.Host
			if req.URL.Port() == "" {
				target = net.JoinHostPort(req.URL.Hostname(), "80")
			}
		}
	}
	lr.N = 1 << 62
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	up, e := dial(ctx, target)
	if e != nil {
		if socks {
			client.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		} else {
			fmt.Fprint(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	defer up.Close()
	client.SetDeadline(time.Time{})
	if socks {
		client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	} else if req.Method == http.MethodConnect {
		fmt.Fprint(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		req.Close = true
		go func() {
			if e := req.Write(up); e != nil {
				up.Close()
			}
		}()
		io.Copy(client, up)
		return
	}
	go func() {
		io.Copy(up, r)
		if tcp, ok := up.(*net.TCPConn); ok {
			tcp.CloseWrite()
		} else {
			up.Close()
		}
	}()
	io.Copy(client, up)
}
