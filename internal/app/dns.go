package app

import (
	"anywan/internal/tunnel"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dnsTimeout      = 2500 * time.Millisecond
	maxDNSPacket    = 4096
	maxDNSConns     = 256
	dnsmasqPIDGlob  = "/var/run/dnsmasq/*.pid"
)

type dnsTarget struct {
	iface      string
	localIP    string
	upstreams  []string
	filterAAAA bool
}

func (g *gateway) activeDNS() dnsTarget {
	g.Lock()
	defer g.Unlock()
	if g.active != "wan" {
		if l := g.links[g.active]; l != nil && l.ready {
			seen := map[string]bool{}
			var up []string
			for _, s := range l.dns {
				if !seen[s] {
					seen[s] = true
					up = append(up, s)
				}
			}
			for _, s := range g.cfg.DNS {
				if !seen[s] {
					seen[s] = true
					up = append(up, s)
				}
			}
			return dnsTarget{iface: l.pc.Iface, localIP: l.pc.Address, upstreams: up, filterAAAA: !l.pc.IPv6Ready}
		}
	}
	return dnsTarget{iface: g.cfg.WAN, upstreams: append([]string(nil), g.cfg.DNS...), filterAAAA: false}
}

// isAAAAQuery reports whether msg is a standard DNS query with a single
// Question asking for QTYPE=AAAA (28) in QCLASS=IN (1).
func isAAAAQuery(msg []byte) (end int, ok bool) {
	if len(msg) < 17 {
		return 0, false
	}
	// Must be a standard query (QR=0, OPCODE=0) with QDCOUNT==1.
	if msg[2]&0xf8 != 0 {
		return 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return 0, false
	}
	i := 12
	for {
		if i >= len(msg) {
			return 0, false
		}
		l := int(msg[i])
		i++
		if l == 0 {
			break
		}
		if l >= 64 || i+l > len(msg) {
			return 0, false
		}
		i += l
	}
	if i+4 > len(msg) {
		return 0, false
	}
	qtype := binary.BigEndian.Uint16(msg[i : i+2])
	qclass := binary.BigEndian.Uint16(msg[i+2 : i+4])
	if qtype != 28 || qclass != 1 {
		return 0, false
	}
	return i + 4, true
}

// makeNODATAResponse synthesizes a valid NOERROR empty answer (NODATA) for an
// AAAA query so dual-stack clients immediately fall back to IPv4 without delay.
func makeNODATAResponse(query []byte, qend int) []byte {
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	rd := query[2] & 0x01
	resp[2] = 0x80 | rd // QR=1, OPCODE=0, AA=0, TC=0, RD=copied
	resp[3] = 0x80      // RA=1, Z=0, RCODE=0 (NOERROR)
	resp[4], resp[5] = 0, 1
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	return resp
}

func forwardDNSUDP(ctx context.Context, target dnsTarget, query []byte) ([]byte, error) {
	if len(target.upstreams) == 0 {
		return nil, errors.New("no DNS upstreams")
	}
	var localAddr net.Addr
	if target.localIP != "" {
		localAddr = &net.UDPAddr{IP: net.ParseIP(target.localIP)}
	}
	d := net.Dialer{Timeout: dnsTimeout, LocalAddr: localAddr, Control: tunnel.Control(target.iface)}
	var lastErr error
	buf := make([]byte, maxDNSPacket)
	for _, up := range target.upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		qctx, cancel := context.WithTimeout(ctx, dnsTimeout)
		conn, err := d.DialContext(qctx, "udp4", up)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		conn.SetDeadline(time.Now().Add(dnsTimeout))
		if _, err = conn.Write(query); err != nil {
			conn.Close()
			cancel()
			lastErr = err
			continue
		}
		n, err := conn.Read(buf)
		conn.Close()
		cancel()
		if err != nil || n < 2 {
			if err != nil {
				lastErr = err
			} else {
				lastErr = errors.New("short DNS response")
			}
			continue
		}
		// Match transaction ID
		if len(query) >= 2 && (buf[0] != query[0] || buf[1] != query[1]) {
			lastErr = errors.New("mismatched DNS transaction ID")
			continue
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("DNS forward failed")
	}
	return nil, lastErr
}

func forwardDNSTCP(ctx context.Context, target dnsTarget, query []byte) ([]byte, error) {
	if len(target.upstreams) == 0 {
		return nil, errors.New("no DNS upstreams")
	}
	var localAddr net.Addr
	if target.localIP != "" {
		localAddr = &net.TCPAddr{IP: net.ParseIP(target.localIP)}
	}
	d := net.Dialer{Timeout: dnsTimeout, LocalAddr: localAddr, Control: tunnel.Control(target.iface)}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)

	var lastErr error
	for _, up := range target.upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		qctx, cancel := context.WithTimeout(ctx, dnsTimeout)
		conn, err := d.DialContext(qctx, "tcp4", up)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		conn.SetDeadline(time.Now().Add(dnsTimeout))
		if _, err = conn.Write(frame); err != nil {
			conn.Close()
			cancel()
			lastErr = err
			continue
		}
		var lenBuf [2]byte
		if _, err = io.ReadFull(conn, lenBuf[:]); err != nil {
			conn.Close()
			cancel()
			lastErr = err
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 2 || respLen > 65535 {
			conn.Close()
			cancel()
			lastErr = errors.New("invalid DNS TCP response length")
			continue
		}
		resp := make([]byte, respLen)
		if _, err = io.ReadFull(conn, resp); err != nil {
			conn.Close()
			cancel()
			lastErr = err
			continue
		}
		conn.Close()
		cancel()
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("DNS TCP forward failed")
	}
	return nil, lastErr
}

func serveDNSUDP(ctx context.Context, pc net.PacketConn, g *gateway, slots chan struct{}) {
	buf := make([]byte, maxDNSPacket)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 2 {
			continue
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				target := g.activeDNS()
				var resp []byte
				if target.filterAAAA {
					if qend, ok := isAAAAQuery(query); ok {
						resp = makeNODATAResponse(query, qend)
					}
				}
				if resp == nil {
					resp, err = forwardDNSUDP(ctx, target, query)
					if err != nil {
						return
					}
				}
				pc.SetWriteDeadline(time.Now().Add(dnsTimeout))
				_, _ = pc.WriteTo(resp, addr)
			}()
		default:
		}
	}
}

func serveDNSTCPConn(ctx context.Context, c net.Conn, g *gateway) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qlen < 2 || qlen > maxDNSPacket {
			return
		}
		query := make([]byte, qlen)
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}
		target := g.activeDNS()
		var resp []byte
		if target.filterAAAA {
			if qend, ok := isAAAAQuery(query); ok {
				resp = makeNODATAResponse(query, qend)
			}
		}
		if resp == nil {
			var err error
			resp, err = forwardDNSTCP(ctx, target, query)
			if err != nil {
				return
			}
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		c.SetWriteDeadline(time.Now().Add(dnsTimeout))
		if _, err := c.Write(out); err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
	}
}

func serveDNSTCP(ctx context.Context, ln net.Listener, g *gateway, slots chan struct{}) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				serveDNSTCPConn(ctx, c, g)
			}()
		default:
			c.Close()
		}
	}
}

func serveDNS(ctx context.Context, g *gateway, port int) error {
	var closers []io.Closer
	closeAll := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, maxDNSConns)

	addrs := []string{
		fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("[::1]:%d", port),
	}
	for _, a := range addrs {
		netUDP := "udp4"
		netTCP := "tcp4"
		if strings.HasPrefix(a, "[") {
			netUDP = "udp6"
			netTCP = "tcp6"
		}
		pc, err := net.ListenPacket(netUDP, a)
		if err != nil {
			if strings.HasPrefix(a, "[") {
				continue // IPv6 loopback may be disabled on some hosts
			}
			closeAll()
			return fmt.Errorf("DNS UDP listen %s: %w", a, err)
		}
		closers = append(closers, pc)

		ln, err := net.Listen(netTCP, a)
		if err != nil {
			if strings.HasPrefix(a, "[") {
				continue
			}
			closeAll()
			return fmt.Errorf("DNS TCP listen %s: %w", a, err)
		}
		closers = append(closers, ln)

		wg.Add(2)
		go func() {
			defer wg.Done()
			serveDNSUDP(ctx, pc, g, slots)
		}()
		go func() {
			defer wg.Done()
			serveDNSTCP(ctx, ln, g, slots)
		}()
	}

	<-ctx.Done()
	closeAll()
	wg.Wait()
	return nil
}

// flushDNSCache sends SIGHUP to running dnsmasq instances so cached ISP/CDN
// answers are cleared immediately when the default exit changes.
func flushDNSCache() {
	matches, err := filepath.Glob(dnsmasqPIDGlob)
	if err != nil {
		return
	}
	for _, path := range matches {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 {
			continue
		}
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
}
