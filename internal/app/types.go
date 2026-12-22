package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Socket         = "/var/run/anywan.sock"
	controlPort    = 48443
	defaultDNSPort = 5354
	portBase       = 51900
	lease          = 16 * time.Second
)

type Config struct {
	Gateway      string   `json:"gateway"`
	LAN          string   `json:"lan"`
	Subnet       string   `json:"subnet"`
	WAN          string   `json:"wan"`
	MTU          int      `json:"mtu"`
	Probes        []string `json:"probes"`
	Probes6       []string `json:"probes6,omitempty"`
	ProxyPort     int      `json:"proxy_port"`
	ProxyAllowAll bool     `json:"proxy_allow_all,omitempty"`
	DNSPort       int      `json:"dns_port,omitempty"`
	ProxyClients  []string `json:"proxy_clients"`
	DNS           []string `json:"wan_dns"`
}

type ProxyConfig struct {
	Enabled  bool     `json:"enabled"`
	Port     int      `json:"port"`
	AllowAll bool     `json:"allow_all"`
	Clients  []string `json:"clients"`
	DNS      []string `json:"wan_dns"`
}

func (c Config) probes6() []string {
	if len(c.Probes6) > 0 {
		return c.Probes6
	}
	return []string{"[2400:3200::1]:443", "[2402:4e00::]:443", "[2606:4700:4700::1111]:443"}
}

func (c Config) dnsPort() int {
	if c.DNSPort == 0 {
		return defaultDNSPort
	}
	return c.DNSPort
}

var ifaceRE = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")

func (c Config) validate() error {
	p, e := netip.ParsePrefix(c.Subnet)
	g, _ := netip.ParseAddr(c.Gateway)
	if e != nil || p != p.Masked() || !g.Is4() || !g.IsPrivate() || !p.Contains(g) || p.Bits() < 8 || p.Overlaps(netip.MustParsePrefix("10.231.0.0/16")) {
		return errors.New("invalid LAN subnet or overlap with 10.231.0.0/16")
	}
	if !ifaceRE.MatchString(c.LAN) || !ifaceRE.MatchString(c.WAN) || c.WAN == c.LAN || c.MTU < 1280 || c.MTU > 1420 || len(c.Probes) == 0 {
		return errors.New("check interfaces, MTU and probes")
	}
	if c.ProxyPort != 0 && (c.ProxyPort < 1024 || c.ProxyPort > 65535 || c.ProxyPort == controlPort || (!c.ProxyAllowAll && len(c.ProxyClients) == 0) || len(c.DNS) == 0) {
		return errors.New("invalid proxy configuration")
	}
	if c.DNSPort != 0 && (c.DNSPort < 1024 || c.DNSPort > 65535 || c.DNSPort == controlPort || c.DNSPort == c.ProxyPort) {
		return errors.New("invalid DNS port configuration")
	}
	if c.DNSPort == 0 && c.ProxyPort == defaultDNSPort {
		return errors.New("default DNS port conflicts with proxy port")
	}
	for _, ip := range c.ProxyClients {
		a, e := netip.ParseAddr(ip)
		if e != nil || !p.Contains(a) {
			return errors.New("proxy client outside LAN")
		}
	}
	for _, s := range append(append([]string{}, c.Probes...), c.DNS...) {
		a, e := netip.ParseAddrPort(s)
		if e != nil || !a.Addr().Is4() || a.Port() == 0 {
			return errors.New("expected IPv4:port for probe/DNS")
		}
	}
	for _, s := range c.Probes6 {
		a, e := netip.ParseAddrPort(s)
		if e != nil || !a.Addr().Is6() || a.Port() == 0 {
			return errors.New("expected [IPv6]:port for probes6")
		}
	}
	return nil
}

func validGlobalIPv6(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}
func validName(s string) bool {
	return !strings.EqualFold(strings.Join(strings.Fields(s), ""), "路由器WAN") && s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 32 && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

var b64 = base64.RawURLEncoding

func random(n int) []byte {
	v := make([]byte, n)
	if _, err := rand.Read(v); err != nil {
		panic(err)
	}
	return v
}
func digest(b []byte) string { x := sha256.Sum256(b); return b64.EncodeToString(x[:]) }
func id(slot int) string     { return fmt.Sprintf("n%d-%s", slot, hex.EncodeToString(random(6))) }

type record struct {
	Slot int
	Name string
	Hash string
}
type state struct {
	Seed    []byte
	Records map[string]record
}

func (s *state) load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s.Seed = random(32)
		s.Records = map[string]record{}
		return s.save(path)
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, s); err != nil {
		return err
	}
	if len(s.Seed) != 32 || s.Records == nil {
		return errors.New("bad state")
	}
	used := map[int]bool{}
	for _, r := range s.Records {
		if !validName(r.Name) || r.Slot < 1 || r.Slot > 32 || used[r.Slot] {
			return errors.New("bad node record")
		}
		used[r.Slot] = true
	}
	return nil
}
func (s *state) save(path string) error {
	if path == "" {
		return nil
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".state.*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(s)
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

func saveConfig(path string, c Config) error {
	if path == "" {
		return nil
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".config.*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	e = enc.Encode(c)
	if e == nil {
		e = f.Chmod(0600)
	}
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

type NodeInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
	IPv6   bool   `json:"ipv6"`
	IP     string `json:"ip"`
	Iface  string `json:"iface"`
	Last   int64  `json:"last_seen"`
}
type Status struct {
	Active   string      `json:"active"`
	Nodes    []NodeInfo  `json:"nodes"`
	Proxy    string      `json:"proxy"`
	ProxyCfg ProxyConfig `json:"proxy_config"`
	Notice   string      `json:"notice"`
	Gateway  string      `json:"gateway"`
}
type Pair struct {
	Credential string `json:"credential"`
	Expires    int64  `json:"expires"`
}
func validateIPv4AddrPorts(list []string, max int) []string {
	if max <= 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range list {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
			continue
		}
		a := ap.Addr()
		if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
			continue
		}
		norm := ap.String()
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
		if len(out) >= max {
			break
		}
	}
	return out
}

type hello struct {
	Name   string   `json:"name"`
	Public string   `json:"public"`
	DNS    []string `json:"dns,omitempty"`
	IPv6   string   `json:"ipv6,omitempty"`
	Target string   `json:"target,omitempty"`
}
type offer struct {
	Public   string `json:"public"`
	Port     int    `json:"port"`
	Subnet   string `json:"subnet"`
	Address  string `json:"address"`
	Peer     string `json:"peer"`
	IPv6     string `json:"ipv6,omitempty"`
	IPv6Peer string `json:"ipv6_peer,omitempty"`
	MTU      int    `json:"mtu"`
}
type reply struct {
	Error      string `json:"error,omitempty"`
	Online     bool   `json:"online"`
	Active     bool   `json:"active"`
	ActiveExit string `json:"active_exit,omitempty"`
	Offer      *offer `json:"offer,omitempty"`
}
