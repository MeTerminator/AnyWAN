package app

import (
	"anywan/internal/policy"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func decode(r io.Reader, obj any) error {
	d := json.NewDecoder(io.LimitReader(r, 8192))
	d.DisallowUnknownFields()
	if err := d.Decode(obj); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("extra data")
	}
	return nil
}
func write(w http.ResponseWriter, obj any, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		obj = map[string]string{"error": err.Error()}
		w.WriteHeader(400)
	}
	json.NewEncoder(w).Encode(obj)
}
func (g *gateway) adminAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/proxy" {
		var p ProxyConfig
		if err := decode(r.Body, &p); err != nil {
			write(w, nil, err)
			return
		}
		err := g.updateProxy(p)
		write(w, g.status(), err)
		return
	}
	var q struct {
		ID string `json:"id"`
	}
	if err := decode(r.Body, &q); err != nil {
		write(w, nil, err)
		return
	}
	var err error
	switch r.URL.Path {
	case "/status":
	case "/switch":
		err = g.selectExit(q.ID)
	case "/revoke":
		err = g.revoke(q.ID)
	case "/pair":
		p, e := g.pair()
		write(w, p, e)
		return
	default:
		http.NotFound(w, r)
		return
	}
	write(w, g.status(), err)
}
func (g *gateway) nodeAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/register", "/v1/leave", "/v1/heartbeat", "/v1/switch":
	default:
		http.NotFound(w, r)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || r.Method != "POST" || !g.allowed(ip) || len(auth) != 43 {
		http.Error(w, "forbidden", 403)
		return
	}
	var h hello
	if e := decode(r.Body, &h); e != nil {
		write(w, nil, errors.New("无效注册请求"))
		return
	}
	a, e := g.request(strings.TrimPrefix(r.URL.Path, "/v1/"), auth, ip, h)
	write(w, a, e)
}
func (g *gateway) cert() (tls.Certificate, error) {
	priv := ed25519.NewKeyFromSeed(g.db.Seed)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(20, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if e != nil {
		return tls.Certificate{}, e
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		return tls.Certificate{}, e
	}
	g.pin = digest(c.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func RunGateway(ctx context.Context, path string) error {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if err = cfg.validate(); err != nil {
		return err
	}
	// A second process must never clean up the live instance's routing rules.
	lock, err := os.OpenFile(Socket+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_NB|syscall.LOCK_EX); err != nil {
		return err
	}
	g := newGateway(cfg)
	g.cfgPath = path
	if u, err := user.Lookup("dnsmasq"); err == nil {
		if uid, err := strconv.Atoi(u.Uid); err == nil && uid > 0 {
			g.dnsUID = uid
		}
	}
	g.path = filepath.Join(filepath.Dir(path), "state.json")
	if err = g.db.load(g.path); err != nil {
		return err
	}
	cert, err := g.cert()
	if err != nil {
		return err
	}
	if err = policy.Cleanup(); err != nil {
		return err
	}
	defer policy.Cleanup()
	defer g.close()
	os.Remove(Socket)
	admin, err := net.Listen("unix", Socket)
	if err != nil {
		return err
	}
	defer admin.Close()
	if err = os.Chmod(Socket, 0600); err != nil {
		return err
	}
	lan, err := tls.Listen("tcp4", fmt.Sprintf("%s:%d", cfg.Gateway, controlPort), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return err
	}
	defer lan.Close()
	errc := make(chan error, 4)
	go func() {
		if err := serveDNS(ctx, g, cfg.dnsPort()); err != nil {
			errc <- err
		}
	}()
	ps, err := newProxyServer(cfg)
	if err != nil {
		return err
	}
	g.proxySrv = ps
	defer ps.close()
	for l, h := range map[net.Listener]http.HandlerFunc{lan: g.nodeAPI, admin: g.adminAPI} {
		srv := &http.Server{Handler: h, ReadTimeout: 6 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 12 * time.Second}
		go func() { errc <- srv.Serve(l) }()
		defer func() {
			t, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			srv.Shutdown(t)
		}()
	}
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-errc:
			return e
		case <-tick.C:
			g.tick()
		}
	}
}
func Admin(action string, in io.Reader, out io.Writer) error {
	switch action {
	case "status", "pair":
		in = strings.NewReader("{}")
	case "switch", "revoke":
	case "proxy":
		var wrap struct {
			Enabled     bool     `json:"enabled"`
			Port        int      `json:"port"`
			AllowAll    bool     `json:"allow_all"`
			Clients     []string `json:"clients"`
			DNS         []string `json:"wan_dns"`
			UbusSession string   `json:"ubus_rpc_session,omitempty"`
		}
		if err := decode(in, &wrap); err != nil {
			return err
		}
		b, err := json.Marshal(ProxyConfig{
			Enabled:  wrap.Enabled,
			Port:     wrap.Port,
			AllowAll: wrap.AllowAll,
			Clients:  wrap.Clients,
			DNS:      wrap.DNS,
		})
		if err != nil {
			return err
		}
		in = bytes.NewReader(b)
	default:
		return errors.New("unknown action")
	}
	client := http.Client{Timeout: 14 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", Socket)
	}}}
	r, e := client.Post("http://localhost/"+action, "application/json", io.LimitReader(in, 8192))
	if e != nil {
		return e
	}
	defer r.Body.Close()
	_, e = io.Copy(out, r.Body)
	return e
}
