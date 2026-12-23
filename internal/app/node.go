package app

import (
	"anywan/internal/policy"
	"anywan/internal/tunnel"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"
)

type NodeConfig struct {
	Name       string   `json:"name"`
	Gateway    string   `json:"gateway"`
	Credential string   `json:"credential"`
	LAN        string   `json:"lan"`
	Uplink     string   `json:"uplink"`
	Uplink6    string   `json:"uplink6,omitempty"`
	DNS        []string `json:"dns,omitempty"`
}

func (n NodeConfig) validate() error {
	if !validName(n.Name) {
		return errors.New("必须提供 1–32 字设备名")
	}
	ip, e := netip.ParseAddr(n.Gateway)
	if e != nil || !ip.Is4() || !ip.IsPrivate() {
		return errors.New("请输入网关的局域网 IPv4 地址")
	}
	if !ifaceRE.MatchString(n.LAN) || !ifaceRE.MatchString(n.Uplink) || n.LAN == n.Uplink {
		return errors.New("必须指定不同的局域网和出网接口")
	}
	parts := strings.Split(n.Credential, ".")
	if len(parts) != 2 {
		return errors.New("配对凭证格式无效")
	}
	for _, v := range parts {
		if b, e := b64.DecodeString(v); e != nil || len(b) != 32 {
			return errors.New("配对凭证格式无效")
		}
	}
	return nil
}
func pinnedTLS(pin string) *tls.Config {
	// The QR/pasted pairing credential pins the server SPKI, including on LAN
	// addresses with no public CA. Reject all chains except this one identity.
	return &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) != 1 || digest(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return errors.New("网关身份不符")
		}
		return nil
	}}
}

type session struct {
	client     http.Client
	url, token string
	hello      hello
}

func (s *session) post(ctx context.Context, method string, target string) (reply, error) {
	var data reply
	h := s.hello
	h.Target = target
	b, _ := json.Marshal(h)
	req, e := http.NewRequestWithContext(ctx, "POST", s.url+"/v1/"+method, bytes.NewReader(b))
	if e != nil {
		return data, e
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	res, e := s.client.Do(req)
	if e != nil {
		return data, e
	}
	defer res.Body.Close()
	if e = decode(res.Body, &data); e != nil {
		return data, fmt.Errorf("路由器返回异常 (%d)", res.StatusCode)
	}
	if data.Error != "" {
		return data, errors.New(data.Error)
	}
	if res.StatusCode != 200 {
		return data, errors.New("注册失败")
	}
	return data, nil
}
func RunNode(ctx context.Context, n NodeConfig, cmds <-chan string, status func(string, string, string), onStats func(downBps, upBps, downTotal, upTotal uint64)) error {
	if e := n.validate(); e != nil {
		return e
	}
	status("starting", "", "正在注册虚拟出口")
	key, e := tunnel.Generate()
	if e != nil {
		return e
	}
	pin, token, _ := strings.Cut(n.Credential, ".")
	uplink6 := n.Uplink6
	if uplink6 == "" {
		uplink6 = strings.TrimPrefix(n.Uplink, "v4-")
	}
	ipv6 := policy.DetectIPv6(uplink6)
	d := net.Dialer{Control: tunnel.Control(n.LAN)}
	s := session{url: fmt.Sprintf("https://%s:%d", n.Gateway, controlPort), token: token, hello: hello{Name: n.Name, Public: key.Public, DNS: validateIPv4AddrPorts(n.DNS, 4), IPv6: ipv6}, client: http.Client{
		Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: pinnedTLS(pin), DialContext: d.DialContext},
	}}
	defer s.client.CloseIdleConnections()
	a, e := s.post(ctx, "register", "")
	if e != nil {
		return e
	}
	registered := true
	leave := func() {
		if registered {
			registered = false
			t, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			s.post(t, "leave", "")
		}
	}
	defer leave()
	o := a.Offer
	if o == nil || o.Port <= portBase || o.Port > portBase+32 || o.MTU < 1280 || o.MTU > 1420 {
		return errors.New("无效隧道参数")
	}
	p, e := netip.ParsePrefix(o.Subnet)
	if e != nil || p.Bits() < 8 || !p.Contains(netip.MustParseAddr(n.Gateway)) {
		return errors.New("无效网关网段")
	}
	pc := policy.Config{Iface: "awNode", Address: o.Address, Peer: o.Peer, LAN: n.LAN, Subnet: o.Subnet, Uplink: n.Uplink, MTU: o.MTU, Android: runtime.GOOS == "android"}
	allowed := []string{o.Subnet, o.Peer + "/32"}
	if validGlobalIPv6(o.IPv6) && o.IPv6Peer != "" {
		pc.Uplink6 = uplink6
		pc.IPv6 = o.IPv6
		pc.IPv6Peer = o.IPv6Peer
		allowed = append(allowed, o.IPv6+"/128")
	}
	dev, e := tunnel.Open(tunnel.Config{Name: pc.Iface, Peer: o.Public, Endpoint: fmt.Sprintf("%s:%d", n.Gateway, o.Port), LAN: n.LAN, Keys: key, Allowed: allowed, MTU: o.MTU})
	if e != nil {
		return e
	}
	defer dev.Close()
	if e = policy.StartNode(pc); e != nil {
		return e
	}
	defer policy.StopNode(pc)
	defer leave()
	startedAt := time.Now()
	online := a.Online
	nextHB := func() time.Duration {
		if !online && time.Since(startedAt) < 15*time.Second {
			return 400 * time.Millisecond
		}
		return 3 * time.Second
	}
	hbTimer := time.NewTimer(0)
	defer hbTimer.Stop()
	statsTicker := time.NewTicker(1 * time.Second)
	defer statsTicker.Stop()
	prevRX, prevTX, hasPrev := readIfaceBytes(pc.Iface)
	prevTime := time.Now()
	baseRX, baseTX := prevRX, prevTX
	last := time.Now()
	state := ""
	emit := func(r reply) {
		online = r.Online
		exit := r.ActiveExit
		if exit == "" {
			if r.Active {
				exit = "self"
			} else {
				exit = "wan"
			}
		}
		var next, msg string
		switch {
		case !r.Online:
			next = "checking"
			msg = "接口已提供，等待网关连通性检测"
		case r.Active:
			next = "forwarding"
			msg = "正在转发家庭流量"
		default:
			next = "standby"
			if exit == "other" {
				msg = "已连接，当前由其他设备出网"
			} else {
				msg = "已连接，当前使用宽带"
			}
		}
		key := next + ":" + exit
		if state != key {
			state = key
			if next == "checking" {
				status("starting", exit, msg)
			} else {
				status(next, exit, msg)
			}
		}
	}
	emit(a)
	for {
		select {
		case <-ctx.Done():
			return nil
		case target, ok := <-cmds:
			if !ok {
				cmds = nil
				continue
			}
			if target != "self" && target != "wan" {
				continue
			}
			r, e := s.post(ctx, "switch", target)
			if e != nil {
				status("notice", "", e.Error())
				continue
			}
			last = time.Now()
			emit(r)
		case <-statsTicker.C:
			if onStats == nil {
				continue
			}
			rx, tx, ok := readIfaceBytes(pc.Iface)
			if !ok {
				continue
			}
			now := time.Now()
			if !hasPrev || rx < prevRX || tx < prevTX {
				prevRX, prevTX, prevTime, hasPrev = rx, tx, now, true
				baseRX, baseTX = rx, tx
				continue
			}
			dt := now.Sub(prevTime).Seconds()
			if dt <= 0 {
				continue
			}
			// On awNode: TX = 5G -> LAN download, RX = LAN upload -> 5G.
			downBps := uint64(float64(tx-prevTX) / dt)
			upBps := uint64(float64(rx-prevRX) / dt)
			prevRX, prevTX, prevTime = rx, tx, now
			onStats(downBps, upBps, tx-baseTX, rx-baseRX)
		case <-hbTimer.C:
			r, e := s.post(ctx, "heartbeat", "")
			if e != nil {
				if r.Error != "" || time.Since(last) > lease {
					return e
				}
				online = false
				status("starting", "", "正在等待网关响应")
				state = ""
				hbTimer.Reset(nextHB())
				continue
			}
			last = time.Now()
			emit(r)
			hbTimer.Reset(nextHB())
		}
	}
}
