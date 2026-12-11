// Package shelly is a minimal RPC client for Shelly Gen2+ devices.
package shelly

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one device. Addr is host or host:port without scheme.
type Client struct {
	Addr     string
	Password string // optional, enables digest auth (user "admin")
	HTTP     *http.Client
	// Scheme is "http" or "https"; set by Detect.
	Scheme string
}

// New returns a client with a short timeout and no TLS verification: the
// device may serve a self-signed or no certificate while we manage it.
// Certificate checks are done separately in package certs.
func New(addr, password string) *Client {
	return &Client{
		Addr: addr, Password: password, Scheme: "http",
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see New doc
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// followHTTPS handles the redirect devices send for plain HTTP once
// enhanced_security is on (307 to https://<host>/). If resp is such a redirect
// the client switches to https for all further requests and reports true.
// Certificate verification stays off here (see New); what the device serves is
// checked separately in package certs.
func (c *Client) followHTTPS(resp *http.Response) bool {
	if resp.StatusCode < 300 || resp.StatusCode > 399 || c.Scheme == "https" {
		return false
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return false
	}
	c.Scheme, c.Addr = "https", u.Host
	return true
}

// Info is the subset of GET /shelly we use.
type Info struct {
	ID    string `json:"id"`
	Model string `json:"model"`
	Gen   int    `json:"gen"`
	Ver   string `json:"ver"`
	Auth  bool   `json:"auth_en"`
}

// Info reads /shelly (unauthenticated by design).
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var resp *http.Response
	for try := 0; ; try++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.Scheme+"://"+c.Addr+"/shelly", nil)
		var err error
		if resp, err = c.HTTP.Do(req); err != nil {
			return nil, err
		}
		if try == 0 && c.followHTTPS(resp) {
			resp.Body.Close()
			continue
		}
		break
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET /shelly: HTTP %d", resp.StatusCode)
	}
	var i Info
	if err := json.NewDecoder(resp.Body).Decode(&i); err != nil {
		return nil, fmt.Errorf("GET /shelly: %w", err)
	}
	return &i, nil
}

// CheckSupported verifies generation >= 2 and firmware >= 2.0.0.
func (i *Info) CheckSupported() error {
	if i.Gen < 2 {
		return fmt.Errorf("unsupported generation %d (need >= 2)", i.Gen)
	}
	v := i.Ver
	if idx := strings.IndexAny(v, "-+/ "); idx >= 0 {
		v = v[:idx]
	}
	var maj, min, pat int
	if _, err := fmt.Sscanf(v, "%d.%d.%d", &maj, &min, &pat); err != nil {
		return fmt.Errorf("cannot parse firmware version %q", i.Ver)
	}
	if maj < 2 {
		return fmt.Errorf("unsupported firmware %s (need >= 2.0.0)", i.Ver)
	}
	return nil
}

// RPCError is an error object returned by the device.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

type rpcReq struct {
	ID     int    `json:"id"`
	Src    string `json:"src,omitempty"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

type rpcResp struct {
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
}

// Call performs POST /rpc and decodes the result into out (may be nil). If the
// device answers 401 with a Digest challenge (RFC 7616, SHA-256, as sent in
// the WWW-Authenticate header by Gen2+ firmware) and a password is set, the
// request is repeated once with credentials.
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	body, _ := json.Marshal(rpcReq{ID: 1, Src: "shelly-cert-push", Method: method, Params: params})
	status, raw, challenge, err := c.post(ctx, body, "")
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized {
		if c.Password == "" {
			return fmt.Errorf("device requires authentication but no password is configured")
		}
		authz, err := c.digestHeader(challenge, http.MethodPost, "/rpc")
		if err != nil {
			return err
		}
		if status, raw, _, err = c.post(ctx, body, authz); err != nil {
			return err
		}
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", method, status)
	}
	var r rpcResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if r.Error != nil {
		return fmt.Errorf("%s: %w", method, r.Error)
	}
	if out != nil && len(r.Result) > 0 {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (c *Client) post(ctx context.Context, body []byte, authz string) (int, []byte, string, error) {
	var resp *http.Response
	for try := 0; ; try++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.Scheme+"://"+c.Addr+"/rpc", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		var err error
		if resp, err = c.HTTP.Do(req); err != nil {
			return 0, nil, "", err
		}
		if try == 0 && c.followHTTPS(resp) {
			resp.Body.Close()
			continue
		}
		break
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, resp.Header.Get("WWW-Authenticate"), nil
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// parseChallenge splits `Digest k="v", k2=v2` into a map.
func parseChallenge(h string) (map[string]string, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(h), "Digest ")
	if !ok {
		return nil, fmt.Errorf("unsupported auth challenge %q", h)
	}
	out := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimLeft(rest, ", ") {
		k, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.TrimSpace(k)
		var v string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				return nil, fmt.Errorf("malformed auth challenge")
			}
			v, rest = after[1:1+end], after[2+end:]
		} else {
			v, rest, _ = strings.Cut(after, ",")
		}
		out[strings.ToLower(k)] = v
	}
	return out, nil
}

// digestHeader answers a Digest challenge (SHA-256, qop=auth, user "admin").
func (c *Client) digestHeader(challenge, method, uri string) (string, error) {
	ch, err := parseChallenge(challenge)
	if err != nil {
		return "", err
	}
	if a := ch["algorithm"]; a != "" && !strings.EqualFold(a, "SHA-256") {
		return "", fmt.Errorf("unsupported digest algorithm %q", a)
	}
	var cn [8]byte
	if _, err := rand.Read(cn[:]); err != nil {
		return "", err
	}
	const user, nc = "admin", "00000001"
	cnonce := hex.EncodeToString(cn[:])
	ha1 := sha(user + ":" + ch["realm"] + ":" + c.Password)
	ha2 := sha(method + ":" + uri)
	resp := sha(strings.Join([]string{ha1, ch["nonce"], nc, cnonce, "auth", ha2}, ":"))
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=SHA-256, qop=auth, nc=%s, cnonce="%s", response="%s"`,
		user, ch["realm"], ch["nonce"], uri, nc, cnonce, resp), nil
}

// RestartRequired is the common response of config-changing methods.
type RestartRequired struct {
	RestartRequired bool `json:"restart_required"`
}

// PutPEM uploads a PEM blob via method (Shelly.PutHTTPServerCert/Key) in
// chunks of at most chunk bytes. Chunk and total size limits are
// undocumented, so callers should keep chunk small.
func (c *Client) PutPEM(ctx context.Context, method, pem string, chunk int) error {
	if chunk <= 0 {
		chunk = 1024
	}
	for off, first := 0, true; off < len(pem); off, first = off+chunk, false {
		end := min(off+chunk, len(pem))
		p := map[string]any{"data": pem[off:end]}
		if !first {
			p["append"] = true
		}
		if err := c.Call(ctx, method, p, nil); err != nil {
			return fmt.Errorf("chunk at offset %d: %w", off, err)
		}
	}
	return nil
}

// ClearPEM sends null to remove a stored cert or key.
func (c *Client) ClearPEM(ctx context.Context, method string) error {
	return c.Call(ctx, method, map[string]any{"data": nil}, nil)
}

// Reboot asks the device to restart.
func (c *Client) Reboot(ctx context.Context) error {
	return c.Call(ctx, "Shelly.Reboot", map[string]any{"delay_ms": 500}, nil)
}

// EnhancedSecurity reads device.enhanced_security from Sys.GetConfig.
func (c *Client) EnhancedSecurity(ctx context.Context) (bool, error) {
	var cfg struct {
		Device struct {
			ES bool `json:"enhanced_security"`
		} `json:"device"`
	}
	if err := c.Call(ctx, "Sys.GetConfig", nil, &cfg); err != nil {
		return false, err
	}
	return cfg.Device.ES, nil
}

// EnableEnhancedSecurity sets device.enhanced_security. On devices shipped
// with firmware < 2.0.0 this can only be undone by a factory reset.
func (c *Client) EnableEnhancedSecurity(ctx context.Context) (bool, error) {
	var r RestartRequired
	err := c.Call(ctx, "Sys.SetConfig", map[string]any{"config": map[string]any{"device": map[string]any{"enhanced_security": true}}}, &r)
	return r.RestartRequired, err
}

// HA1 returns the digest secret SHA-256("admin:<realm>:<password>") that
// Shelly.SetAuth stores instead of the plain password.
func HA1(realm, password string) string { return sha("admin:" + realm + ":" + password) }

// SetAuth enables authentication (ha1 != "") or disables it (ha1 == "").
func (c *Client) SetAuth(ctx context.Context, realm, ha1 string) error {
	p := map[string]any{"user": "admin", "realm": realm, "ha1": nil}
	if ha1 != "" {
		p["ha1"] = ha1
	}
	return c.Call(ctx, "Shelly.SetAuth", p, nil)
}
