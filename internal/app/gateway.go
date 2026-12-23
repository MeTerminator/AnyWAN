package app

import (
	"anywan/internal/policy"
	"anywan/internal/tunnel"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Only the local administrator handler can switch to arbitrary exits or revoke
// devices. Paired nodes may switch only between themselves ("self") and WAN.
type link struct {
	offer                offer
	pub, ip              string
	dns                  []string
	pc                   policy.Config
	last, lastProbe      time.Time
	ready, checking      bool
	checking6            bool
	failures, failures6  int
	close                func()
}
type gateway struct {
	sync.Mutex
	cfg                                Config
	cfgPath                            string
	proxySrv                           *proxyServer
	db                                 state
	path, pin, active, notice          string
	dnsUID                             int
	invites                            map[string]time.Time
	links                              map[string]*link
	seen                               map[string]int64
	now                                func() time.Time
	open                               func(record, hello, string) (*link, error)
	activate                           func(policy.Config) error
	deactivate                         func() error
	healthy                            func(policy.Config) error
	repair                             func(policy.Config) error
	probe                              func(policy.Config) bool
	probe6                             func(policy.Config) bool
	flushDNS                           func()
}

func newGateway(c Config) *gateway {
	g := &gateway{
		cfg:        c,
		active:     "wan",
		links:      map[string]*link{},
		invites:    map[string]time.Time{},
		seen:       map[string]int64{},
		now:        time.Now,
		activate:   policy.Activate,
		deactivate: policy.Deactivate,
		healthy:    policy.Healthy,
		repair:     policy.Repair,
		flushDNS:   flushDNSCache,
	}
	g.open = g.prepare
	g.probe = g.check
	g.probe6 = g.check6
	return g
}
func (g *gateway) prepare(r record, h hello, ip string) (*link, error) {
	k, e := tunnel.Generate()
	if e != nil {
		return nil, e
	}
	pc := policy.Config{
		Iface:   fmt.Sprintf("aw%d", r.Slot),
		LAN:     g.cfg.LAN,
		WAN:     g.cfg.WAN,
		Subnet:  g.cfg.Subnet,
		Address: fmt.Sprintf("10.231.%d.1", r.Slot),
		Peer:    fmt.Sprintf("10.231.%d.2", r.Slot),
		MTU:     g.cfg.MTU,
		NodeIP:  ip,
		DNSPort: g.cfg.dnsPort(),
		DNSUID:  g.dnsUID,
	}
	allowed := []string{"0.0.0.0/0"}
	if validGlobalIPv6(h.IPv6) {
		pc.IPv6 = h.IPv6
		pc.IPv6Peer = fmt.Sprintf("fd77:231:%d::2", r.Slot)
		allowed = append(allowed, "::/0")
	}
	port := portBase + r.Slot
	d, e := tunnel.Open(tunnel.Config{Name: pc.Iface, Keys: k, Peer: h.Public, Port: port, Allowed: allowed, MTU: pc.MTU, LAN: pc.LAN})
	if e != nil {
		return nil, e
	}
	if e = policy.Prepare(pc); e != nil {
		d.Close()
		return nil, e
	}
	return &link{
		pc: pc,
		offer: offer{
			Public:   k.Public,
			Port:     port,
			Subnet:   pc.Subnet,
			Address:  pc.Peer,
			Peer:     pc.Address,
			IPv6:     pc.IPv6,
			IPv6Peer: pc.IPv6Peer,
			MTU:      pc.MTU,
		},
		close: func() { d.Close(); policy.Unprepare(pc) },
	}, nil
}
func (g *gateway) check(pc policy.Config) bool {
	d := net.Dialer{Timeout: 2300 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(pc.Address)}, Control: tunnel.Control(pc.Iface)}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	ch := make(chan bool, len(g.cfg.Probes))
	for _, a := range g.cfg.Probes {
		go func() {
			c, e := d.DialContext(ctx, "tcp4", a)
			if e == nil {
				c.Close()
			}
			ch <- e == nil
		}()
	}
	for range g.cfg.Probes {
		if <-ch {
			return true
		}
	}
	return false
}
func (g *gateway) check6(pc policy.Config) bool {
	if pc.IPv6 == "" {
		return false
	}
	probes := g.cfg.probes6()
	d := net.Dialer{Timeout: 2300 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(pc.IPv6)}, Control: tunnel.Control(pc.Iface)}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	ch := make(chan bool, len(probes))
	for _, a := range probes {
		go func() {
			c, e := d.DialContext(ctx, "tcp6", a)
			if e == nil {
				c.Close()
			}
			ch <- e == nil
		}()
	}
	for range probes {
		if <-ch {
			return true
		}
	}
	return false
}
func (g *gateway) pair() (Pair, error) {
	g.Lock()
	defer g.Unlock()
	now := g.now()
	for h, t := range g.invites {
		if !now.Before(t) {
			delete(g.invites, h)
		}
	}
	if len(g.invites) >= 16 || len(g.db.Records) >= 32 {
		return Pair{}, errors.New("配对名额已满，请等待旧码过期或移除设备")
	}
	token := b64.EncodeToString(random(32))
	exp := now.Add(5 * time.Minute)
	g.invites[digest([]byte(token))] = exp
	return Pair{g.pin + "." + token, exp.Unix()}, nil
}
func (g *gateway) request(path, token, ip string, h hello) (reply, error) {
	g.Lock()
	defer g.Unlock()
	if !validName(h.Name) || !tunnel.ValidKey(h.Public) {
		return reply{}, errors.New("请使用有效公钥和 1–32 字的设备名，不能使用「路由器 WAN」")
	}
	now := g.now()
	hash := digest([]byte(token))
	var key string
	var r record
	used := [33]bool{}
	for k, v := range g.db.Records {
		used[v.Slot] = true
		if v.Hash == hash {
			key = k
			r = v
		}
	}
	fresh := key == ""
	if fresh {
		if path != "register" || !now.Before(g.invites[hash]) {
			return reply{}, errors.New("凭证无效或已过期，请重新配对")
		}
		for i := 1; i <= 32; i++ {
			if !used[i] {
				r.Slot = i
				break
			}
		}
		if r.Slot == 0 {
			return reply{}, errors.New("节点已满")
		}
		key = id(r.Slot)
		r.Hash = hash
	}
	l := g.links[key]
	if l != nil && now.Sub(l.last) >= lease {
		if err := g.drop(key); err != nil {
			return reply{}, err
		}
		l = nil
	}
	if l != nil && (l.pub != h.Public || l.ip != ip) {
		return reply{}, errors.New("该凭证有活动会话，请先关闭或等待 16 秒")
	}
	switch path {
	case "leave":
		if l == nil {
			return reply{}, nil
		}
		return reply{}, g.drop(key)
	case "heartbeat":
		if l == nil {
			return reply{}, errors.New("会话已失效，请重新开启")
		}
		if h.Name != r.Name {
			return reply{}, errors.New("设备名不匹配")
		}
		if dns := validateIPv4AddrPorts(h.DNS, 4); len(dns) > 0 {
			l.dns = dns
		}
		if !l.ready {
			g.startProbeLocked(key, l)
		}
	case "switch":
		if l == nil {
			return reply{}, errors.New("会话已失效，请重新开启")
		}
		if h.Name != r.Name {
			return reply{}, errors.New("设备名不匹配")
		}
		if dns := validateIPv4AddrPorts(h.DNS, 4); len(dns) > 0 {
			l.dns = dns
		}
		switch h.Target {
		case "self":
			if !l.ready {
				return reply{}, errors.New("出口尚未通过连通性检查")
			}
			if e := g.selectExitLocked(key); e != nil {
				return reply{}, e
			}
		case "wan":
			if e := g.wan(""); e != nil {
				return reply{}, e
			}
		default:
			return reply{}, errors.New("仅支持切换到本机或路由器 WAN")
		}
	case "register":
		for k, v := range g.db.Records {
			if key != k && strings.EqualFold(v.Name, h.Name) {
				return reply{}, errors.New("设备名已被使用")
			}
		}
		if l == nil {
			opened, e := g.open(r, h, ip)
			if e != nil {
				return reply{}, fmt.Errorf("无法建立虚拟出口: %w", e)
			}
			l = opened
			l.pub = h.Public
			l.ip = ip
			l.dns = validateIPv4AddrPorts(h.DNS, 4)
			if fresh || r.Name != h.Name {
				prev := r
				r.Name = h.Name
				g.db.Records[key] = r
				if e = g.db.save(g.path); e != nil {
					l.close()
					if fresh {
						delete(g.db.Records, key)
					} else {
						g.db.Records[key] = prev
					}
					return reply{}, e
				}
				delete(g.invites, hash)
			}
			g.links[key] = l
		} else if dns := validateIPv4AddrPorts(h.DNS, 4); len(dns) > 0 {
			l.dns = dns
		}
	default:
		return reply{}, errors.New("unknown operation")
	}
	l.last = now
	g.seen[key] = now.Unix()
	return g.replyFor(key, l), nil
}
func (g *gateway) replyFor(key string, l *link) reply {
	exit := "other"
	if g.active == "wan" {
		exit = "wan"
	} else if g.active == key {
		exit = "self"
	}
	return reply{Online: l.ready, Active: g.active == key, ActiveExit: exit, Offer: &l.offer}
}
func (g *gateway) status() Status {
	g.Lock()
	defer g.Unlock()
	return g.statusLocked()
}
func (g *gateway) statusLocked() Status {
	s := Status{
		Active:  g.active,
		Nodes:   []NodeInfo{},
		Gateway: g.cfg.Gateway,
		Notice:  g.notice,
		ProxyCfg: ProxyConfig{
			Enabled:  g.cfg.ProxyPort > 0,
			Port:     g.cfg.ProxyPort,
			AllowAll: g.cfg.ProxyAllowAll,
			Clients:  append([]string{}, g.cfg.ProxyClients...),
			DNS:      append([]string{}, g.cfg.DNS...),
		},
	}
	if g.cfg.ProxyPort != 0 {
		s.Proxy = fmt.Sprintf("%s:%d", g.cfg.Gateway, g.cfg.ProxyPort)
	}
	for k, r := range g.db.Records {
		n := NodeInfo{ID: k, Name: r.Name, Last: g.seen[k], Iface: fmt.Sprintf("aw%d", r.Slot)}
		if l := g.links[k]; l != nil {
			n.IP = l.ip
			n.Online = l.ready && g.now().Sub(l.last) < lease
			n.IPv6 = n.Online && l.pc.IPv6Ready
		}
		s.Nodes = append(s.Nodes, n)
	}
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].Name < s.Nodes[j].Name })
	return s
}

func (g *gateway) updateProxy(p ProxyConfig) error {
	g.Lock()
	defer g.Unlock()

	var cleanClients []string
	seenClient := map[string]bool{}
	for _, raw := range p.Clients {
		c := strings.TrimSpace(raw)
		if c == "" || seenClient[c] {
			continue
		}
		seenClient[c] = true
		cleanClients = append(cleanClients, c)
	}
	var cleanDNS []string
	seenDNS := map[string]bool{}
	for _, raw := range p.DNS {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, ":") {
			s += ":53"
		}
		if seenDNS[s] {
			continue
		}
		seenDNS[s] = true
		cleanDNS = append(cleanDNS, s)
	}

	prev := g.cfg
	next := g.cfg
	next.ProxyAllowAll = p.AllowAll
	next.ProxyClients = cleanClients
	if len(cleanDNS) > 0 {
		next.DNS = cleanDNS
	}
	if p.Enabled {
		next.ProxyPort = p.Port
	} else {
		next.ProxyPort = 0
	}
	if err := next.validate(); err != nil {
		return fmt.Errorf("代理配置无效：%w", err)
	}
	if g.proxySrv != nil {
		if err := g.proxySrv.reload(next); err != nil {
			return fmt.Errorf("无法监听代理端口 %d：%w", next.ProxyPort, err)
		}
	}
	if err := saveConfig(g.cfgPath, next); err != nil {
		if g.proxySrv != nil {
			_ = g.proxySrv.reload(prev)
		}
		return fmt.Errorf("保存代理配置失败：%w", err)
	}
	g.cfg = next
	return nil
}
func (g *gateway) wan(reason string) error {
	changed := g.active != "wan"
	if changed {
		if e := g.deactivate(); e != nil {
			g.notice = "恢复 WAN 失败，将重试：" + e.Error()
			return e
		}
	}
	g.active = "wan"
	g.notice = reason
	if changed && g.flushDNS != nil {
		g.flushDNS()
	}
	return nil
}
func (g *gateway) selectExit(k string) error {
	g.Lock()
	defer g.Unlock()
	return g.selectExitLocked(k)
}
func (g *gateway) selectExitLocked(k string) error {
	if k == "wan" {
		return g.wan("")
	}
	l := g.links[k]
	if l == nil || !l.ready || g.now().Sub(l.last) >= lease {
		return errors.New("出口未通过连通性检查或已离线")
	}
	if g.active == k {
		return nil
	}
	if g.active != "wan" {
		if e := g.deactivate(); e != nil {
			g.notice = "恢复 WAN 失败，将重试：" + e.Error()
			return e
		}
		g.active = "wan"
	}
	if e := g.activate(l.pc); e != nil {
		g.notice = "切换失败，已保留 WAN：" + e.Error()
		return e
	}
	g.active = k
	g.notice = ""
	if g.flushDNS != nil {
		g.flushDNS()
	}
	return nil
}
func (g *gateway) drop(k string) error {
	if k == g.active {
		if e := g.wan("设备下线，已恢复 WAN"); e != nil {
			return e
		}
	}
	if l := g.links[k]; l != nil {
		delete(g.links, k)
		l.close()
	}
	return nil
}
func (g *gateway) revoke(k string) error {
	g.Lock()
	defer g.Unlock()
	old, ok := g.db.Records[k]
	if !ok {
		return errors.New("未知设备")
	}
	if e := g.drop(k); e != nil {
		return e
	}
	delete(g.db.Records, k)
	delete(g.seen, k)
	if e := g.db.save(g.path); e != nil {
		g.db.Records[k] = old
		return e
	}
	return nil
}
func (g *gateway) startProbeLocked(k string, l *link) {
	now := g.now()
	if !l.checking && (l.ready || l.lastProbe.IsZero() || now.Sub(l.lastProbe) >= time.Second) {
		l.checking = true
		l.lastProbe = now
		pc := l.pc
		go func() {
			ok := g.probe(pc)
			g.Lock()
			defer g.Unlock()
			if g.links[k] != l {
				return
			}
			l.checking = false
			if ok {
				l.ready = true
				l.failures = 0
				return
			}
			l.failures++
			if l.failures >= 2 {
				l.ready = false
				l.failures6 = 0
				l.pc.IPv6Ready = false
				if g.active == k {
					g.wan("出口探测失败，已恢复 WAN")
				}
			}
		}()
	}
	if l.pc.IPv6 != "" && g.probe6 != nil && !l.checking6 {
		l.checking6 = true
		pc6 := l.pc
		go func() {
			ok6 := g.probe6(pc6)
			g.Lock()
			defer g.Unlock()
			if g.links[k] != l {
				return
			}
			l.checking6 = false
			prev6 := l.pc.IPv6Ready
			if ok6 {
				l.failures6 = 0
				l.pc.IPv6Ready = true
			} else {
				l.failures6++
				if l.failures6 >= 2 {
					l.pc.IPv6Ready = false
				}
			}
			if g.active == k && l.ready && prev6 != l.pc.IPv6Ready {
				if g.repair != nil {
					_ = g.repair(l.pc)
				}
				if g.flushDNS != nil {
					g.flushDNS()
				}
			}
		}()
	}
}

func (g *gateway) tick() {
	g.Lock()
	defer g.Unlock()
	for k, l := range g.links {
		if g.now().Sub(l.last) >= lease {
			g.drop(k)
			continue
		}
		if g.active == k {
			if !l.ready {
				g.wan("出口不可用，已恢复 WAN")
			} else if err := g.healthy(l.pc); err != nil {
				if g.repair == nil || g.repair(l.pc) != nil {
					g.wan("分流规则发生变化，已恢复 WAN")
				}
			}
		}
		g.startProbeLocked(k, l)
	}
}
func (g *gateway) close() {
	g.Lock()
	defer g.Unlock()
	g.wan("")
	for _, l := range g.links {
		l.close()
	}
}
func (g *gateway) allowed(ip string) bool {
	p, err := netip.ParseAddr(ip)
	return err == nil && ip != g.cfg.Gateway && netip.MustParsePrefix(g.cfg.Subnet).Contains(p)
}
