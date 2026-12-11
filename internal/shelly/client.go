// Package shelly is a minimal RPC client for Shelly Gen2+ devices.
package shelly

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.Scheme+"://"+c.Addr+"/shelly", nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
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
	ID     int            `json:"id"`
	Src    string         `json:"src,omitempty"`
	Method string         `json:"method"`
	Params any            `json:"params,omitempty"`
	Auth   map[string]any `json:"auth,omitempty"`
}

type rpcResp struct {
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
	Auth   *struct {
		Realm string `json:"realm"`
		Nonce int64  `json:"nonce"`
		Algo  string `json:"algorithm"`
	} `json:"auth_req"`
}

// Call performs POST /rpc and decodes the result into out (may be nil).
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	return c.call(ctx, method, params, out, nil)
}

func (c *Client) call(ctx context.Context, method string, params, out any, auth map[string]any) error {
	body, _ := json.Marshal(rpcReq{ID: 1, Src: "shelly-cert-push", Method: method, Params: params, Auth: auth})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.Scheme+"://"+c.Addr+"/rpc", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusUnauthorized && auth == nil {
		// Shelly digest auth: the 401 body carries the challenge.
		var ch struct {
			Realm string `json:"realm"`
			Nonce int64  `json:"nonce"`
		}
		var env struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &env)
		if c.Password == "" {
			return fmt.Errorf("device requires authentication but no password is configured")
		}
		if err := json.Unmarshal([]byte(env.Error.Message), &ch); err != nil {
			return fmt.Errorf("unparseable auth challenge")
		}
		return c.call(ctx, method, params, out, c.digest(ch.Realm, ch.Nonce))
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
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

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func (c *Client) digest(realm string, nonce int64) map[string]any {
	const user, cnonce = "admin", int64(1234567)
	ha1 := sha(user + ":" + realm + ":" + c.Password)
	ha2 := sha("dummy_method:dummy_uri")
	resp := sha(fmt.Sprintf("%s:%d:1:%d:auth:%s", ha1, nonce, cnonce, ha2))
	return map[string]any{"realm": realm, "username": user, "nonce": nonce, "cnonce": cnonce, "response": resp, "algorithm": "SHA-256"}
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
