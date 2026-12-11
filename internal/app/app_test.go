package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tioan/shelly-cert-push/internal/acme"
	"github.com/tioan/shelly-cert-push/internal/certs"
	"github.com/tioan/shelly-cert-push/internal/config"
	"github.com/tioan/shelly-cert-push/internal/shelly"
)

// fakeShelly emulates the parts of a Gen2+ device we use. The HTTPS listener is
// (re)started on reboot from the stored key/cert pair; a mismatched pair means
// no TLS listener, like the real device.
type fakeShelly struct {
	mu        sync.Mutex
	cert, key string
	ver       string
	gen       int
	chunks    int
	maxChunk  int
	es        bool
	http      *httptest.Server
	tlsLn     net.Listener
	tlsSrv    *http.Server
	rebooted  int
	ha1       string // set by Shelly.SetAuth; empty means auth disabled
}

func newFake(t *testing.T) *fakeShelly {
	f := &fakeShelly{ver: "2.2.0", gen: 4, maxChunk: 4096}
	f.http = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(func() { f.http.Close(); f.stopTLS() })
	return f
}

func (f *fakeShelly) addr() string { return strings.TrimPrefix(f.http.URL, "http://") }

func (f *fakeShelly) stopTLS() {
	if f.tlsSrv != nil {
		f.tlsSrv.Close()
		f.tlsSrv, f.tlsLn = nil, nil
	}
}

func (f *fakeShelly) startTLS() {
	f.stopTLS()
	pair, err := tls.X509KeyPair([]byte(f.cert), []byte(f.key))
	if err != nil {
		return // device silently skips HTTPS
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	f.tlsLn = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{pair}})
	f.tlsSrv = &http.Server{Handler: http.NotFoundHandler()}
	go f.tlsSrv.Serve(f.tlsLn)
}

func (f *fakeShelly) tlsAddr() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tlsLn == nil {
		return "", false
	}
	return f.tlsLn.Addr().String(), true
}

func (f *fakeShelly) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/shelly" {
		json.NewEncoder(w).Encode(map[string]any{"id": "fake", "model": "S4PL", "gen": f.gen, "ver": f.ver, "auth_en": f.ha1 != ""})
		return
	}
	var req struct {
		Method string
		Params map[string]any
	}
	json.NewDecoder(r.Body).Decode(&req)
	if f.ha1 != "" {
		// Same shape as real firmware: Digest challenge in a header, empty body.
		const nonce = "bm9uY2U="
		ok := false
		if a := r.Header.Get("Authorization"); a != "" {
			get := func(k string) string {
				i := strings.Index(a, k+"=")
				if i < 0 {
					return ""
				}
				v := a[i+len(k)+1:]
				if strings.HasPrefix(v, `"`) {
					v = v[1:]
					return v[:strings.Index(v, `"`)]
				}
				v, _, _ = strings.Cut(v, ",")
				return v
			}
			x := sha256.Sum256([]byte("POST:/rpc"))
			y := sha256.Sum256([]byte(strings.Join([]string{f.ha1, nonce, get("nc"), get("cnonce"), "auth", hex.EncodeToString(x[:])}, ":")))
			ok = get("nonce") == nonce && get("response") == hex.EncodeToString(y[:])
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Digest qop="auth", realm="fake", nonce="`+nonce+`", algorithm=SHA-256`)
			w.WriteHeader(401)
			return
		}
	}
	reply := func(res any) { json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": res}) }
	put := func(dst *string) {
		data := req.Params["data"]
		if data == nil {
			*dst = ""
			reply(map[string]any{"len": 0})
			return
		}
		s := data.(string)
		if len(s) > f.maxChunk {
			json.NewEncoder(w).Encode(map[string]any{"id": 1, "error": map[string]any{"code": -103, "message": "too large"}})
			return
		}
		f.chunks++
		if app, _ := req.Params["append"].(bool); app {
			*dst += s
		} else {
			*dst = s
		}
		reply(map[string]any{"len": len(*dst)})
	}
	switch req.Method {
	case "Shelly.PutHTTPServerCert":
		put(&f.cert)
	case "Shelly.PutHTTPServerKey":
		put(&f.key)
	case "Shelly.Reboot":
		f.rebooted++
		f.startTLS()
		reply(nil)
	case "Shelly.SetAuth":
		if v, ok := req.Params["ha1"].(string); ok {
			f.ha1 = v
		} else {
			f.ha1 = ""
		}
		reply(nil)
	case "Sys.GetConfig":
		reply(map[string]any{"device": map[string]any{"enhanced_security": f.es}})
	case "Sys.SetConfig":
		f.es = true
		reply(map[string]any{"restart_required": true})
	default:
		w.WriteHeader(404)
	}
}

func selfSigned(t *testing.T, notAfter time.Time) (certPEM, keyPEM string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "dev.example.test"},
		DNSNames: []string{"dev.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

type fakeIssuer struct {
	calls int
	pad   int // extra PEM comment bytes to force multiple chunks
	cert  string
	key   string
}

func (i *fakeIssuer) Obtain(_ context.Context, names []string) (*acme.Result, error) {
	i.calls++
	c, k := selfSigned(nil2t, time.Now().Add(90*24*time.Hour))
	c += strings.Repeat("# padding\n", i.pad)
	i.cert, i.key = c, k
	return &acme.Result{CertChainPEM: c, KeyPEM: k}, nil
}

var nil2t *testing.T

func setup(t *testing.T, f *fakeShelly, iss Issuer) (*App, *bytes.Buffer) {
	nil2t = t
	dir := t.TempDir()
	cfg := &config.Config{
		Renew:   config.Renew{ChunkSize: 700, Threshold: config.Duration{Duration: 30 * 24 * time.Hour}},
		Metrics: config.Metrics{TextfilePath: filepath.Join(dir, "m.prom")},
		Devices: []config.Device{{Name: "d1", Address: f.addr(), Hostnames: []string{"dev.example.test"}}},
	}
	var out bytes.Buffer
	a := New(cfg, iss, &out)
	a.RebootWait = 10 * time.Second
	a.Probe = func(ctx context.Context, d config.Device) (*certs.Served, error) {
		addr, ok := f.tlsAddr()
		if !ok {
			return nil, certs.ErrNoTLS
		}
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return certs.Describe(conn.ConnectionState().PeerCertificates[0]), nil
	}
	return a, &out
}

func TestStatusNoTLS(t *testing.T) {
	f := newFake(t)
	a, out := setup(t, f, nil)
	err := a.Status(context.Background(), "")
	if err == nil || !strings.Contains(out.String(), "HTTP only") {
		t.Fatalf("want error + HTTP only, got %v / %s", err, out)
	}
}

func TestRenewUploadsChunkedAndVerifies(t *testing.T) {
	f := newFake(t)
	iss := &fakeIssuer{pad: 200}
	a, out := setup(t, f, iss)
	if err := a.Renew(context.Background(), "", false, false); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.cert != iss.cert || f.key != iss.key {
		t.Fatal("device did not receive identical pair")
	}
	if f.chunks < 4 {
		t.Fatalf("expected multiple chunks, got %d", f.chunks)
	}
	if f.rebooted != 1 {
		t.Fatalf("expected one reboot, got %d", f.rebooted)
	}
	m, _ := os.ReadFile(a.Cfg.Metrics.TextfilePath)
	if !strings.Contains(string(m), `shelly_cert_push_last_run_success{device="d1"} 1`) {
		t.Fatalf("metrics: %s", m)
	}
	// Second run: cert is fresh, nothing to do.
	if err := a.Renew(context.Background(), "", false, false); err != nil || iss.calls != 1 {
		t.Fatalf("second run should be a no-op: err=%v calls=%d", err, iss.calls)
	}
	if err := a.Status(context.Background(), ""); err != nil {
		t.Fatalf("status: %v", err)
	}
}

func TestRenewDryRunChangesNothing(t *testing.T) {
	f := newFake(t)
	iss := &fakeIssuer{}
	a, out := setup(t, f, iss)
	if err := a.Renew(context.Background(), "", true, false); err != nil {
		t.Fatal(err)
	}
	if iss.calls != 0 || f.cert != "" || f.rebooted != 0 || !strings.Contains(out.String(), "dry-run") {
		t.Fatalf("dry-run wrote something: %s", out)
	}
}

func TestRenewRenewsExpiringCert(t *testing.T) {
	f := newFake(t)
	f.cert, f.key = selfSigned(t, time.Now().Add(5*24*time.Hour))
	f.startTLS()
	iss := &fakeIssuer{}
	a, _ := setup(t, f, iss)
	if err := a.Status(context.Background(), ""); err == nil {
		t.Fatal("status must flag cert below threshold")
	}
	if err := a.Renew(context.Background(), "", false, false); err != nil || iss.calls != 1 {
		t.Fatalf("err=%v calls=%d", err, iss.calls)
	}
}

func TestRemoveRestoresHTTP(t *testing.T) {
	f := newFake(t)
	f.cert, f.key = selfSigned(t, time.Now().Add(80*24*time.Hour))
	f.startTLS()
	a, out := setup(t, f, nil)
	if err := a.Remove(context.Background(), "", true); err != nil || f.cert == "" {
		t.Fatalf("dry-run must not clear: %v", err)
	}
	if err := a.Remove(context.Background(), "", false); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.cert != "" || f.key != "" {
		t.Fatal("cert/key not cleared")
	}
	if _, ok := f.tlsAddr(); ok {
		t.Fatal("TLS listener still present")
	}
}

func TestEnhancedSecurityOptIn(t *testing.T) {
	f := newFake(t)
	a, _ := setup(t, f, &fakeIssuer{})
	_ = a.Renew(context.Background(), "", false, false)
	if f.es {
		t.Fatal("enhanced_security must stay off by default")
	}
	f2 := newFake(t)
	a2, _ := setup(t, f2, &fakeIssuer{})
	a2.Cfg.Renew.EnhancedSecurity = true
	_ = a2.Renew(context.Background(), "", false, false)
	if !f2.es {
		t.Fatal("enhanced_security not enabled when opted in")
	}
}

func TestUnsupportedDevices(t *testing.T) {
	for _, c := range []struct {
		gen int
		ver string
	}{{1, "1.14.0"}, {2, "1.9.9"}} {
		f := newFake(t)
		f.gen, f.ver = c.gen, c.ver
		a, _ := setup(t, f, &fakeIssuer{})
		if err := a.Renew(context.Background(), "", false, false); err == nil || f.cert != "" {
			t.Fatalf("gen %d ver %s must be refused", c.gen, c.ver)
		}
	}
}

func TestWrongPairLeavesDeviceWithoutTLS(t *testing.T) {
	// A device that cannot build the HTTPS listener is detected by verification.
	f := newFake(t)
	bad := &badIssuer{}
	a, _ := setup(t, f, bad)
	a.RebootWait = 3 * time.Second
	if err := a.Renew(context.Background(), "", false, false); err == nil {
		t.Fatal("mismatched pair must fail verification")
	}
}

type badIssuer struct{}

func (badIssuer) Obtain(context.Context, []string) (*acme.Result, error) {
	c, _ := selfSigned(nil2t, time.Now().Add(90*24*time.Hour))
	_, k := selfSigned(nil2t, time.Now().Add(90*24*time.Hour))
	return &acme.Result{CertChainPEM: c, KeyPEM: k}, nil
}

var _ = shelly.New

func authSetup(t *testing.T, f *fakeShelly, pw string) *App {
	a, _ := setup(t, f, nil)
	pf := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pf, []byte(pw+"\n"), 0o600)
	a.Cfg.Devices[0].PasswordFile = pf
	return a
}

func TestSetAuthEnableAndVerify(t *testing.T) {
	f := newFake(t)
	a := authSetup(t, f, "s3cret")
	if err := a.SetAuth(context.Background(), "", true, false, false); err != nil || f.ha1 != "" {
		t.Fatalf("dry-run must not change anything: %v", err)
	}
	if err := a.SetAuth(context.Background(), "", false, false, false); err != nil {
		t.Fatal(err)
	}
	if f.ha1 != shelly.HA1("fake", "s3cret") {
		t.Fatal("auth not stored")
	}
	// Existing auth is protected without -force.
	if err := a.SetAuth(context.Background(), "", false, false, false); err == nil {
		t.Fatal("must refuse to replace existing auth without force")
	}
	// Status-style calls with the password still work through the digest.
	c, _ := a.NewClient(a.Cfg.Devices[0])
	if _, err := c.EnhancedSecurity(context.Background()); err != nil {
		t.Fatalf("authenticated call: %v", err)
	}
	// -disable restores anonymous access.
	if err := a.SetAuth(context.Background(), "", false, false, true); err != nil || f.ha1 != "" {
		t.Fatalf("disable failed: %v ha1=%q", err, f.ha1)
	}
}

func TestSetAuthNeedsPasswordFile(t *testing.T) {
	f := newFake(t)
	a, _ := setup(t, f, nil)
	if err := a.SetAuth(context.Background(), "", false, false, false); err == nil {
		t.Fatal("password_file must be required")
	}
}
