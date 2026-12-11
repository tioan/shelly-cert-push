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

// authServer mimics a device with authentication enabled: it answers 401 with
// a challenge in the error message and verifies the digest independently of
// the client implementation, following the vendor's documented scheme.
func authServer(password string, calls *int) *httptest.Server {
	const realm, nonce = "shellyfake-1", int64(1700000000)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Auth   *struct {
				Realm, Username, Response, Algorithm string
				Nonce, Cnonce                        int64
			}
		}
		json.NewDecoder(r.Body).Decode(&req)
		deny := func() {
			w.WriteHeader(http.StatusUnauthorized)
			msg, _ := json.Marshal(map[string]any{"auth_type": "digest", "nonce": nonce, "nc": 1, "realm": realm, "algorithm": "SHA-256"})
			json.NewEncoder(w).Encode(map[string]any{"id": 1, "error": map[string]any{"code": 401, "message": string(msg)}})
		}
		a := req.Auth
		if a == nil {
			deny()
			return
		}
		ha1 := h("admin:" + realm + ":" + password)
		want := h(fmt.Sprintf("%s:%d:1:%d:auth:%s", ha1, nonce, a.Cnonce, h("dummy_method:dummy_uri")))
		if a.Username != "admin" || a.Realm != realm || a.Nonce != nonce || a.Algorithm != "SHA-256" || a.Response != want {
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
