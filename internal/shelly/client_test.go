package shelly

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func h(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }

// authServer mimics a device with authentication enabled, as seen on real
// firmware 2.2.0: 401 with a `WWW-Authenticate: Digest ... algorithm=SHA-256`
// header and an empty body. It verifies the Authorization header independently
// of the client implementation (RFC 7616).
func authServer(password string, calls *int) *httptest.Server {
	const realm, nonce = "shellyfake-1", "5TtJQ03UvUuGahxr+AM9eBsg=="
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func() {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest qop="auth", realm="%s", nonce="%s", algorithm=SHA-256`, realm, nonce))
			w.WriteHeader(http.StatusUnauthorized)
		}
		a := r.Header.Get("Authorization")
		if a == "" {
			deny()
			return
		}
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
		ha1 := h("admin:" + realm + ":" + password)
		want := h(strings.Join([]string{ha1, nonce, get("nc"), get("cnonce"), "auth", h("POST:/rpc")}, ":"))
		if get("username") != "admin" || get("realm") != realm || get("nonce") != nonce || get("qop") != "auth" ||
			get("uri") != "/rpc" || get("response") != want {
			deny()
			return
		}
		*calls++
		json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": map[string]any{"device": map[string]any{"enhanced_security": true}}})
	}))
}

func TestDigestAuth(t *testing.T) {
	var n int
	s := authServer("s3cret", &n)
	defer s.Close()
	addr := strings.TrimPrefix(s.URL, "http://")

	ok, err := New(addr, "s3cret").EnhancedSecurity(context.Background())
	if err != nil || !ok || n != 1 {
		t.Fatalf("authenticated call failed: ok=%v err=%v calls=%d", ok, err, n)
	}
	if _, err := New(addr, "wrong").EnhancedSecurity(context.Background()); err == nil {
		t.Fatal("wrong password must fail")
	}
	if _, err := New(addr, "").EnhancedSecurity(context.Background()); err == nil || !strings.Contains(err.Error(), "no password") {
		t.Fatalf("missing password must give a clear error, got %v", err)
	}
}

func TestCheckSupported(t *testing.T) {
	for _, c := range []struct {
		i  Info
		ok bool
	}{{Info{Gen: 4, Ver: "2.2.0"}, true}, {Info{Gen: 2, Ver: "1.7.0"}, false}, {Info{Gen: 1, Ver: "1.14.0"}, false}, {Info{Gen: 3, Ver: "2.0.0-beta1"}, true}} {
		if err := c.i.CheckSupported(); (err == nil) != c.ok {
			t.Errorf("%+v: err=%v", c.i, err)
		}
	}
}

// With enhanced_security on, plain HTTP answers 307 to https. The client must
// follow once, switch to https and keep working (Info and RPC).
func TestFollowsHTTPSRedirect(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/shelly" {
			json.NewEncoder(w).Encode(map[string]any{"id": "fake", "gen": 4, "ver": "2.2.0"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": map[string]any{"device": map[string]any{"enhanced_security": true}}})
	}))
	defer tlsSrv.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer plain.Close()

	c := New(strings.TrimPrefix(plain.URL, "http://"), "")
	info, err := c.Info(context.Background())
	if err != nil || info.Ver != "2.2.0" || c.Scheme != "https" {
		t.Fatalf("info: %+v err=%v scheme=%s", info, err, c.Scheme)
	}
	// A fresh client reaches RPC through the redirect as well.
	c2 := New(strings.TrimPrefix(plain.URL, "http://"), "")
	if on, err := c2.EnhancedSecurity(context.Background()); err != nil || !on {
		t.Fatalf("rpc via redirect: on=%v err=%v", on, err)
	}
}
