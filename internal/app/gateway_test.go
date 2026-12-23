package app

import (
	"anywan/internal/policy"
	"anywan/internal/tunnel"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) *gateway {
	t.Helper()
	g := newGateway(Config{Gateway: "192.168.1.1", Subnet: "192.168.1.0/24"})
	g.path = filepath.Join(t.TempDir(), "state.json")
	if err := g.db.load(g.path); err != nil {
		t.Fatal(err)
	}
	if _, err := g.cert(); err != nil {
		t.Fatal(err)
	}
	g.open = func(r record, h hello, ip string) (*link, error) {
		return &link{close: func() {}, pc: policy.Config{NodeIP: ip}}, nil
	}
	g.activate = func(policy.Config) error { return nil }
	g.deactivate = func() error { return nil }
	g.healthy = func(policy.Config) error { return nil }
	g.repair = func(policy.Config) error { return nil }
	g.probe = func(policy.Config) bool { return true }
	g.flushDNS = func() {}
	return g
}
func invite(t *testing.T, g *gateway) string {
	t.Helper()
	p, e := g.pair()
	if e != nil {
		t.Fatal(e)
	}
	return strings.Split(p.Credential, ".")[1]
}
func TestAuthorityAndLease(t *testing.T) {
	g := fixture(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	token := invite(t, g)
	key, _ := tunnel.Generate()
	call := func(method, body string, code int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/"+method, strings.NewReader(body))
		r.RemoteAddr = "192.168.1.100:5555"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		g.nodeAPI(w, r)
		if w.Code != code {
			t.Fatalf("%s expected %d, got %d %s", method, code, w.Code, w.Body.String())
		}
	}
	for _, name := range []string{"", "    ", "路由器 WAN", "\u200b", "test\nabc", strings.Repeat("x", 33)} {
		data, _ := json.Marshal(hello{Name: name, Public: key.Public})
		call("register", string(data), 400)
	}
	body := `{"name":"备用手机","public":"` + key.Public + `"}`
	call("register", body[:len(body)-1]+`,"active":"self"}`, 400)
	call("register", body, 200)
	id := g.status().Nodes[0].ID
	if g.selectExit(id) == nil {
		t.Fatal("accepted unchecked exit")
	}
	g.links[id].ready = true
	for _, op := range []string{"pair", "revoke", "admin/switch", "status"} {
		call(op, body, 404)
	}
	call("heartbeat", body, 200)
	if g.status().Active != "wan" {
		t.Fatal("automatic takeover")
	}
	// Node can switch to self or wan, never to another node's ID or empty target.
	call("switch", body[:len(body)-1]+`,"target":""}`, 400)
	call("switch", body[:len(body)-1]+`,"target":"n2-other"}`, 400)
	// Switch to self while ready -> active becomes self.
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/switch", strings.NewReader(body[:len(body)-1]+`,"target":"self"}`))
	req.RemoteAddr = "192.168.1.100:5555"
	req.Header.Set("Authorization", "Bearer "+token)
	g.nodeAPI(w, req)
	if w.Code != 200 {
		t.Fatalf("switch self failed: %d %s", w.Code, w.Body.String())
	}
	var sr reply
	if err := json.Unmarshal(w.Body.Bytes(), &sr); err != nil || !sr.Active || sr.ActiveExit != "self" {
		t.Fatalf("unexpected self reply: %+v %v", sr, err)
	}
	if g.status().Active != id {
		t.Fatalf("expected active %s, got %s", id, g.status().Active)
	}
	// Switch back to wan keeps node online in standby.
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/v1/switch", strings.NewReader(body[:len(body)-1]+`,"target":"wan"}`))
	req.RemoteAddr = "192.168.1.100:5555"
	req.Header.Set("Authorization", "Bearer "+token)
	g.nodeAPI(w, req)
	if w.Code != 200 {
		t.Fatalf("switch wan failed: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sr); err != nil || sr.Active || !sr.Online || sr.ActiveExit != "wan" {
		t.Fatalf("unexpected wan reply: %+v %v", sr, err)
	}
	if g.status().Active != "wan" || !g.status().Nodes[0].Online {
		t.Fatal("expected wan active with node still online")
	}
	if e := g.selectExit(id); e != nil {
		t.Fatal(e)
	}
	other := invite(t, g)
	if _, e := g.request("register", other, "192.168.1.11", hello{Name: "备用手机", Public: key.Public}); e == nil {
		t.Fatal("duplicate accepted")
	}
	call("heartbeat", body, 200)
	if g.status().Active != id {
		t.Fatal("unexpected WAN reset")
	}
	now = now.Add(lease)
	g.tick()
	if g.status().Active != "wan" || g.status().Nodes[0].Online {
		t.Fatal("lease expiry")
	}
	call("register", body, 200)
	if g.status().Active != "wan" || g.status().Nodes[0].ID != id {
		t.Fatal("reconnect changed role/identity")
	}
	call("leave", body, 200)
	data, err := os.ReadFile(g.path)
	if err != nil || bytes.Contains(data, []byte(token)) {
		t.Fatal("credential persisted in clear")
	}
	if st, _ := os.Stat(g.path); st.Mode().Perm() != 0600 {
		t.Fatal("state file permissions")
	}
	if err := g.revoke(id); err != nil {
		t.Fatal(err)
	}
	call("register", body, 400)
	now = now.Add(6 * time.Minute)
	if _, e := g.request("register", other, "192.168.1.11", hello{Name: "Linux", Public: key.Public}); e == nil {
		t.Fatal("expired invite")
	}
}
func TestPairedTLSAndRestart(t *testing.T) {
	g := fixture(t)
	cert, _ := g.cert()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.RemoteAddr = "192.168.1.66:123"; g.nodeAPI(w, r) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	k, _ := tunnel.Generate()
	s := session{token: invite(t, g), url: srv.URL, hello: hello{Name: "Linux", Public: k.Public}}
	s.client.Transport = &http.Transport{TLSClientConfig: pinnedTLS("wrong")}
	if _, e := s.post(context.Background(), "register", ""); e == nil {
		t.Fatal("wrong pin accepted")
	}
	s.client.Transport = &http.Transport{TLSClientConfig: pinnedTLS(g.pin)}
	if _, e := s.post(context.Background(), "register", ""); e != nil {
		t.Fatal(e)
	}
	g2 := newGateway(g.cfg)
	if e := g2.db.load(g.path); e != nil {
		t.Fatal(e)
	}
	g2.cert()
	if g2.pin != g.pin || g2.status().Nodes[0].Name != "Linux" || g2.status().Active != "wan" || g2.status().Nodes[0].Online {
		t.Fatal("restart state")
	}
}

func TestTwoNodeIsolationAndRepair(t *testing.T) {
	g := fixture(t)
	tokA := invite(t, g)
	tokB := invite(t, g)
	kA, _ := tunnel.Generate()
	kB, _ := tunnel.Generate()
	if _, err := g.request("register", tokA, "192.168.1.101", hello{Name: "A", Public: kA.Public, DNS: []string{"223.5.5.5:53", "127.0.0.1:53", "::1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.request("register", tokB, "192.168.1.102", hello{Name: "B", Public: kB.Public, DNS: []string{"8.8.8.8:53"}}); err != nil {
		t.Fatal(err)
	}
	var idA, idB string
	for _, n := range g.status().Nodes {
		if n.Name == "A" {
			idA = n.ID
		} else {
			idB = n.ID
		}
	}
	// DNS sanitization dropped loopback/IPv6.
	if got := g.links[idA].dns; len(got) != 1 || got[0] != "223.5.5.5:53" {
		t.Fatalf("unexpected sanitized DNS: %v", got)
	}
	// Switch before ready must fail.
	if _, err := g.request("switch", tokA, "192.168.1.101", hello{Name: "A", Public: kA.Public, Target: "self"}); err == nil {
		t.Fatal("switched unready node")
	}
	g.links[idA].ready = true
	g.links[idB].ready = true
	flushed := 0
	g.flushDNS = func() { flushed++ }
	// Activate B from B.
	rB, err := g.request("switch", tokB, "192.168.1.102", hello{Name: "B", Public: kB.Public, Target: "self"})
	if err != nil || !rB.Active || rB.ActiveExit != "self" {
		t.Fatalf("B switch failed: %+v %v", rB, err)
	}
	// A heartbeat reports active_exit == "other".
	rA, err := g.request("heartbeat", tokA, "192.168.1.101", hello{Name: "A", Public: kA.Public})
	if err != nil || rA.Active || rA.ActiveExit != "other" {
		t.Fatalf("A heartbeat expected other: %+v %v", rA, err)
	}
	// A cannot switch to B.
	if _, err := g.request("switch", tokA, "192.168.1.101", hello{Name: "A", Public: kA.Public, Target: idB}); err == nil {
		t.Fatal("A switched to B")
	}
	// Active DNS follows B and enables AAAA fallback filter when IPv6 is not ready.
	g.links[idB].pc.Iface = "aw2"
	g.links[idB].pc.Address = "10.231.2.1"
	dns := g.activeDNS()
	if dns.iface != "aw2" || len(dns.upstreams) == 0 || dns.upstreams[0] != "8.8.8.8:53" || !dns.filterAAAA {
		t.Fatalf("unexpected activeDNS (v4-only): %+v", dns)
	}
	// When IPv6 becomes ready, AAAA filtering turns off automatically.
	g.links[idB].pc.IPv6Ready = true
	if dns6 := g.activeDNS(); dns6.filterAAAA {
		t.Fatalf("expected filterAAAA=false when IPv6Ready=true: %+v", dns6)
	}
	g.links[idB].pc.IPv6Ready = false
	// Simulate fw4 reload: healthy fails, repair succeeds -> stays on B.
	repaired := 0
	g.healthy = func(policy.Config) error { return os.ErrNotExist }
	g.repair = func(policy.Config) error { repaired++; return nil }
	g.tick()
	if repaired != 1 || g.status().Active != idB {
		t.Fatalf("expected repair to keep %s active, got repaired=%d active=%s", idB, repaired, g.status().Active)
	}
	// If repair fails -> fallback to WAN and flush DNS.
	g.repair = func(policy.Config) error { return os.ErrPermission }
	g.tick()
	if g.status().Active != "wan" || flushed < 2 {
		t.Fatalf("expected fallback to WAN with DNS flush, active=%s flushed=%d", g.status().Active, flushed)
	}
}

func TestUpdateProxyPersistenceAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Gateway:      "192.168.1.1",
		LAN:          "br-lan",
		Subnet:       "192.168.1.0/24",
		WAN:          "pppoe-wan",
		MTU:          1360,
		Probes:       []string{"223.5.5.5:443"},
		ProxyPort:    1080,
		ProxyClients: []string{"192.168.1.10"},
		DNS:          []string{"223.5.5.5:53"},
	}
	g := newGateway(cfg)
	g.cfgPath = filepath.Join(dir, "config.json")
	g.path = filepath.Join(dir, "state.json")
	g.db.load(g.path)

	// Reject non-LAN client
	if err := g.updateProxy(ProxyConfig{Enabled: true, Port: 1081, Clients: []string{"10.0.0.5"}, DNS: []string{"223.5.5.5"}}); err == nil {
		t.Fatal("accepted non-LAN proxy client")
	}
	// Reject empty whitelist when allow_all=false
	if err := g.updateProxy(ProxyConfig{Enabled: true, Port: 1081, AllowAll: false, Clients: nil, DNS: []string{"223.5.5.5"}}); err == nil {
		t.Fatal("accepted empty proxy whitelist")
	}
	// Accept valid update (auto-appending :53 to bare DNS IP)
	if err := g.updateProxy(ProxyConfig{Enabled: true, Port: 1088, AllowAll: true, Clients: []string{"192.168.1.10", " 192.168.1.20 "}, DNS: []string{"119.29.29.29", "223.5.5.5:53"}}); err != nil {
		t.Fatal(err)
	}
	st := g.status()
	if st.Proxy != "192.168.1.1:1088" || !st.ProxyCfg.Enabled || !st.ProxyCfg.AllowAll || len(st.ProxyCfg.Clients) != 2 || st.ProxyCfg.DNS[0] != "119.29.29.29:53" {
		t.Fatalf("unexpected proxy status: %+v", st)
	}
	// Verify config persisted with 0600 permissions
	fi, err := os.Stat(g.cfgPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("bad config permissions: %v %v", fi, err)
	}
	data, err := os.ReadFile(g.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved Config
	if err := json.Unmarshal(data, &saved); err != nil || saved.ProxyPort != 1088 || !saved.ProxyAllowAll {
		t.Fatalf("unexpected saved config: %+v %v", saved, err)
	}
	// Disable proxy
	if err := g.updateProxy(ProxyConfig{Enabled: false, Port: 1088, AllowAll: true, Clients: []string{"192.168.1.10"}, DNS: []string{"223.5.5.5"}}); err != nil {
		t.Fatal(err)
	}
	if g.status().Proxy != "" || g.status().ProxyCfg.Enabled {
		t.Fatalf("expected proxy disabled: %+v", g.status())
	}
}

func TestImmediateProbeAndNonBlockingIPv6(t *testing.T) {
	g := fixture(t)
	tok := invite(t, g)
	k, _ := tunnel.Generate()
	g.open = func(r record, h hello, ip string) (*link, error) {
		return &link{close: func() {}, pc: policy.Config{NodeIP: ip, IPv6: "2408:8000:1234:5678:a701::1"}}, nil
	}
	v4Done := make(chan struct{}, 1)
	v6Release := make(chan struct{})
	g.probe = func(policy.Config) bool {
		v4Done <- struct{}{}
		return true
	}
	g.probe6 = func(policy.Config) bool {
		<-v6Release
		return true
	}
	if _, err := g.request("register", tok, "192.168.1.101", hello{Name: "FastNode", Public: k.Public, IPv6: "2408:8000:1234:5678:a701::1"}); err != nil {
		t.Fatal(err)
	}
	id := g.status().Nodes[0].ID
	// First heartbeat while !ready must trigger probe immediately without calling tick().
	if _, err := g.request("heartbeat", tok, "192.168.1.101", hello{Name: "FastNode", Public: k.Public}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-v4Done:
	case <-time.After(1 * time.Second):
		t.Fatal("heartbeat did not trigger immediate IPv4 probe")
	}
	// IPv4 readiness must flip to true even while IPv6 probe is still blocked.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if g.status().Nodes[0].Online {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !g.status().Nodes[0].Online {
		t.Fatal("slow IPv6 probe blocked IPv4 readiness")
	}
	if g.status().Nodes[0].IPv6 {
		t.Fatal("IPv6 should not be ready before probe6 completes")
	}
	close(v6Release)
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if g.status().Nodes[0].IPv6 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !g.status().Nodes[0].IPv6 || g.active != "wan" || g.links[id].pc.IPv6Ready != true {
		t.Fatal("expected IPv6Ready after probe6 completes")
	}
}

func TestIPv6ProbeHysteresis(t *testing.T) {
	g := fixture(t)
	tok := invite(t, g)
	k, _ := tunnel.Generate()
	g.open = func(r record, h hello, ip string) (*link, error) {
		return &link{close: func() {}, pc: policy.Config{NodeIP: ip, IPv6: "2408:8000:1234:5678:a701::1"}}, nil
	}
	v6Result := false
	g.probe = func(policy.Config) bool { return true }
	g.probe6 = func(policy.Config) bool { return v6Result }
	repaired := 0
	flushed := 0
	g.repair = func(policy.Config) error { repaired++; return nil }
	g.flushDNS = func() { flushed++ }

	if _, err := g.request("register", tok, "192.168.1.101", hello{Name: "V6Node", Public: k.Public, IPv6: "2408:8000:1234:5678:a701::1"}); err != nil {
		t.Fatal(err)
	}
	id := g.status().Nodes[0].ID
	g.Lock()
	g.links[id].ready = true
	g.links[id].pc.IPv6Ready = true
	g.active = id
	g.Unlock()

	runProbe6 := func() {
		t.Helper()
		g.Lock()
		g.startProbeLocked(id, g.links[id])
		g.Unlock()
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			g.Lock()
			busy := g.links[id].checking6
			g.Unlock()
			if !busy {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("probe6 timed out")
	}

	// Single IPv6 failure must NOT flip IPv6Ready or trigger repair.
	runProbe6()
	g.Lock()
	if !g.links[id].pc.IPv6Ready || g.links[id].failures6 != 1 || repaired != 0 || flushed != 0 {
		g.Unlock()
		t.Fatalf("single IPv6 failure should keep IPv6Ready=true without repair (repaired=%d flushed=%d)", repaired, flushed)
	}
	g.Unlock()

	// Second consecutive IPv6 failure drops IPv6Ready and triggers repair + DNS flush.
	runProbe6()
	g.Lock()
	if g.links[id].pc.IPv6Ready || g.links[id].failures6 != 2 || repaired != 1 || flushed != 1 {
		g.Unlock()
		t.Fatalf("second IPv6 failure should drop IPv6Ready and trigger repair (repaired=%d flushed=%d)", repaired, flushed)
	}
	g.Unlock()

	// Recovery resets failures6 and triggers repair + DNS flush.
	v6Result = true
	runProbe6()
	g.Lock()
	if !g.links[id].pc.IPv6Ready || g.links[id].failures6 != 0 || repaired != 2 || flushed != 2 {
		g.Unlock()
		t.Fatalf("IPv6 recovery should restore IPv6Ready and reset failures6 (repaired=%d flushed=%d)", repaired, flushed)
	}
	g.Unlock()
}
