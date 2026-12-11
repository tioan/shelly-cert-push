package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestObtainAgainstPebble runs a real ACME DNS-01 flow against pebble. It is
// skipped unless PEBBLE_BIN and PEBBLE_CHALLTESTSRV_BIN point to the binaries
// (the Nix check sets them).
func TestObtainAgainstPebble(t *testing.T) {
	pebbleBin, chBin := os.Getenv("PEBBLE_BIN"), os.Getenv("PEBBLE_CHALLTESTSRV_BIN")
	if pebbleBin == "" || chBin == "" {
		t.Skip("PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set")
	}
	dir := t.TempDir()

	// pebble's own listener certificate (self-signed, trusted via RootCAs).
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kd, _ := x509.MarshalECPrivateKey(k)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	os.WriteFile(certFile, certPEM, 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	cfg, _ := json.Marshal(map[string]any{"pebble": map[string]any{
		"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"certificate": certFile, "privateKey": keyFile, "httpPort": 5002, "tlsPort": 5001,
		"ocspResponderURL": "", "externalAccountBindingRequired": false}})
	cfgFile := filepath.Join(dir, "pebble.json")
	os.WriteFile(cfgFile, cfg, 0o600)

	start := func(name string, args ...string) {
		c := exec.Command(name, args...)
		c.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
	}
	start(chBin, "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-dnsserver", "127.0.0.1:8053", "-management", "127.0.0.1:8055")
	start(pebbleBin, "-config", cfgFile, "-dnsserver", "127.0.0.1:8053")
	for _, addr := range []string{"127.0.0.1:14000", "127.0.0.1:8055"} {
		for i := 0; ; i++ {
			c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			if i > 50 {
				t.Fatalf("%s did not start", addr)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	// Minimal dns01proxy-compatible endpoint (httpreq protocol, basic auth).
	var presents int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "acct" || p != "secret" {
			w.WriteHeader(401)
			return
		}
		var m struct{ FQDN, Value string }
		json.NewDecoder(r.Body).Decode(&m)
		var path string
		switch r.URL.Path {
		case "/present":
			presents++
			path = "/set-txt"
		case "/cleanup":
			path = "/clear-txt"
		default:
			w.WriteHeader(404)
			return
		}
		body, _ := json.Marshal(map[string]string{"host": m.FQDN, "value": m.Value})
		resp, err := http.Post("http://127.0.0.1:8055"+path, "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != 200 {
			w.WriteHeader(502)
			return
		}
	}))
	defer proxy.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	iss := New(Options{
		Email: "test@example.test", DirectoryURL: "https://127.0.0.1:14000/dir", StateDir: filepath.Join(dir, "state"),
		Endpoint: proxy.URL, Username: "acct", Password: "secret", DisablePropagationCheck: true, RootCAs: pool,
		Resolvers: []string{"127.0.0.1:8053"}, // pebble-challtestsrv; no outside DNS in sandboxes
	})
	res, err := iss.Obtain(context.Background(), []string{"dev.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(res.CertChainPEM))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.PublicKeyAlgorithm != x509.ECDSA || fmt.Sprint(leaf.DNSNames) != "[dev.example.test]" {
		t.Fatalf("unexpected leaf: %v %v", leaf.PublicKeyAlgorithm, leaf.DNSNames)
	}
	if bytes.Count([]byte(res.CertChainPEM), []byte("BEGIN CERTIFICATE")) < 2 {
		t.Fatal("expected full chain")
	}
	if presents != 1 {
		t.Fatalf("expected one /present call, got %d", presents)
	}
	// Second run reuses the stored account.
	if _, err := iss.Obtain(context.Background(), []string{"dev.example.test"}); err != nil {
		t.Fatal(err)
	}
}
