// Package app implements the status/renew/remove workflows.
package app

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/tioan/shelly-cert-push/internal/acme"
	"github.com/tioan/shelly-cert-push/internal/certs"
	"github.com/tioan/shelly-cert-push/internal/config"
	"github.com/tioan/shelly-cert-push/internal/metrics"
	"github.com/tioan/shelly-cert-push/internal/shelly"
)

// Issuer abstracts certificate issuance (replaced in tests).
type Issuer interface {
	Obtain(ctx context.Context, names []string) (*acme.Result, error)
}

// App bundles dependencies.
type App struct {
	Cfg    *config.Config
	Issuer Issuer
	Out    io.Writer
	Now    func() time.Time
	// RebootWait bounds how long we wait for a device after reboot.
	RebootWait time.Duration
	// HTTPSPort lets tests probe a non-443 listener; empty means 443.
	Probe func(ctx context.Context, d config.Device) (*certs.Served, error)
	// NewClient builds an RPC client; tests override it.
	NewClient func(d config.Device) (*shelly.Client, error)
}

// New wires production defaults.
func New(cfg *config.Config, iss Issuer, out io.Writer) *App {
	a := &App{Cfg: cfg, Issuer: iss, Out: out, Now: time.Now, RebootWait: 2 * time.Minute}
	a.Probe = func(ctx context.Context, d config.Device) (*certs.Served, error) {
		host, _, err := net.SplitHostPort(d.Address)
		if err != nil {
			host = d.Address
		}
		return certs.Probe(ctx, host, d.Hostnames[0])
	}
	a.NewClient = func(d config.Device) (*shelly.Client, error) {
		pw, err := config.ReadSecret(d.PasswordFile)
		if err != nil {
			return nil, err
		}
		return shelly.New(d.Address, pw), nil
	}
	return a
}

func (a *App) logf(f string, v ...any) { fmt.Fprintf(a.Out, f+"\n", v...) }

// DeviceStatus is the read-only view of one device.
type DeviceStatus struct {
	Name        string
	Version     string
	Model       string
	HasTLS      bool
	NotAfter    time.Time
	Fingerprint string
	Remaining   time.Duration
}

func (a *App) status(ctx context.Context, d config.Device) (*DeviceStatus, *shelly.Client, error) {
	c, err := a.NewClient(d)
	if err != nil {
		return nil, nil, err
	}
	info, err := c.Info(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("reach device: %w", err)
	}
	if err := info.CheckSupported(); err != nil {
		return nil, nil, err
	}
	st := &DeviceStatus{Name: d.Name, Version: info.Ver, Model: info.Model}
	s, err := a.Probe(ctx, d)
	switch {
	case err == nil:
		st.HasTLS, st.NotAfter, st.Fingerprint = true, s.NotAfter, s.Fingerprint
		st.Remaining = s.Remaining(a.Now())
	case errors.Is(err, certs.ErrNoTLS):
	default:
		return nil, nil, err
	}
	return st, c, nil
}

// Status prints state for all (or the selected) devices. It returns an error
// if a device is unreachable or its certificate is below the threshold.
func (a *App) Status(ctx context.Context, only string) error {
	var bad []string
	for _, d := range a.selected(only) {
		st, _, err := a.status(ctx, d)
		if err != nil {
			a.logf("%s: ERROR %v", d.Name, err)
			bad = append(bad, d.Name)
			continue
		}
		if !st.HasTLS {
			a.logf("%s: fw %s, no HTTPS listener (HTTP only)", d.Name, st.Version)
			bad = append(bad, d.Name)
			continue
		}
		a.logf("%s: fw %s, cert expires %s (%d days left), sha256 %s", d.Name, st.Version,
			st.NotAfter.UTC().Format(time.RFC3339), int(st.Remaining.Hours()/24), st.Fingerprint)
		if st.Remaining < a.Cfg.Renew.Threshold.Duration {
			bad = append(bad, d.Name)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("needs attention: %s", strings.Join(bad, ", "))
	}
	return nil
}

func (a *App) selected(only string) []config.Device {
	if only == "" {
		return a.Cfg.Devices
	}
	for _, d := range a.Cfg.Devices {
		if d.Name == only {
			return []config.Device{d}
		}
	}
	return nil
}

// Renew renews all devices below threshold (or all with force).
func (a *App) Renew(ctx context.Context, only string, dry, force bool) error {
	devs := a.selected(only)
	if len(devs) == 0 {
		return fmt.Errorf("no such device %q", only)
	}
	prev := map[string]int64{}
	if a.Cfg.Metrics.TextfilePath != "" {
		prev = metrics.Read(a.Cfg.Metrics.TextfilePath)
	}
	var samples []metrics.Sample
	var failed []string
	for _, d := range devs {
		s := metrics.Sample{Device: d.Name, LastSuccess: prev[d.Name]}
		na, ran, err := a.renewOne(ctx, d, dry, force)
		if err != nil {
			a.logf("%s: ERROR %v", d.Name, err)
			failed = append(failed, d.Name)
		} else {
			s.OK = true
			if ran && !dry {
				s.LastSuccess = a.Now().Unix()
			} else if !ran && s.LastSuccess == 0 {
				s.LastSuccess = a.Now().Unix() // verified still valid
			}
		}
		if !na.IsZero() {
			s.NotAfter = na.Unix()
		}
		samples = append(samples, s)
	}
	if a.Cfg.Metrics.TextfilePath != "" && !dry {
		if err := metrics.Write(a.Cfg.Metrics.TextfilePath, samples); err != nil {
			return err
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (a *App) renewOne(ctx context.Context, d config.Device, dry, force bool) (notAfter time.Time, renewed bool, err error) {
	st, c, err := a.status(ctx, d)
	if err != nil {
		return time.Time{}, false, err
	}
	if st.HasTLS && !force && st.Remaining >= a.Cfg.Renew.Threshold.Duration {
		a.logf("%s: certificate valid for %d more days, nothing to do", d.Name, int(st.Remaining.Hours()/24))
		return st.NotAfter, false, nil
	}
	if dry {
		a.logf("%s: [dry-run] would obtain a certificate for %s and upload it (chunk size %d)", d.Name,
			strings.Join(d.Hostnames, ","), a.Cfg.Renew.ChunkSize)
		return st.NotAfter, false, nil
	}
	a.logf("%s: requesting certificate for %s", d.Name, strings.Join(d.Hostnames, ","))
	res, err := a.Issuer.Obtain(ctx, d.Hostnames)
	if err != nil {
		return st.NotAfter, false, err
	}
	leaf, err := leafOf(res.CertChainPEM)
	if err != nil {
		return st.NotAfter, false, err
	}
	// Key first, then certificate: a mismatched pair makes the device skip HTTPS,
	// so we never leave it with only one half of the new pair for longer than needed.
	if err := c.PutPEM(ctx, "Shelly.PutHTTPServerKey", res.KeyPEM, a.Cfg.Renew.ChunkSize); err != nil {
		return st.NotAfter, false, fmt.Errorf("upload key: %w", err)
	}
	if err := c.PutPEM(ctx, "Shelly.PutHTTPServerCert", res.CertChainPEM, a.Cfg.Renew.ChunkSize); err != nil {
		return st.NotAfter, false, fmt.Errorf("upload certificate: %w", err)
	}
	if a.Cfg.Renew.EnhancedSecurity {
		if err := a.enableES(ctx, d, c); err != nil {
			return st.NotAfter, false, err
		}
	}
	a.logf("%s: uploaded, rebooting", d.Name)
	if err := c.Reboot(ctx); err != nil {
		return st.NotAfter, false, fmt.Errorf("reboot: %w", err)
	}
	if err := a.waitServed(ctx, d, func(s *certs.Served) bool { return s.Fingerprint == fp(leaf) }); err != nil {
		return st.NotAfter, false, fmt.Errorf("verify new certificate: %w (try `remove` to roll back)", err)
	}
	a.logf("%s: verified, now serving sha256 %s (expires %s)", d.Name, fp(leaf), leaf.NotAfter.UTC().Format(time.RFC3339))
	if a.Cfg.Renew.EnhancedSecurity {
		if err := a.checkRedirect(ctx, d); err != nil {
			a.logf("%s: WARNING %v", d.Name, err)
		}
	}
	return leaf.NotAfter, true, nil
}

func (a *App) enableES(ctx context.Context, d config.Device, c *shelly.Client) error {
	on, err := c.EnhancedSecurity(ctx)
	if err != nil {
		return fmt.Errorf("read enhanced_security: %w", err)
	}
	if on {
		return nil
	}
	a.logf("%s: enabling enhanced_security (cannot be undone without factory reset on devices shipped with firmware < 2.0.0)", d.Name)
	_, err = c.EnableEnhancedSecurity(ctx)
	return err
}

func (a *App) checkRedirect(ctx context.Context, d config.Device) error {
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil {
		host = d.Address
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	// The device builds the Location header from the Host header, so ask with
	// the certificate's name: a redirect to a bare IP would not match the certificate.
	req.Host = d.Hostnames[0]
	cl := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("port 80 check: %w", err)
	}
	resp.Body.Close()
	want := "https://" + d.Hostnames[0]
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, want) {
		return fmt.Errorf("port 80 does not redirect to %s (status %d, Location %q)", want, resp.StatusCode, loc)
	}
	return nil
}

// Remove deletes cert and key from the device and reboots it (the way back to plain HTTP).
func (a *App) Remove(ctx context.Context, only string, dry bool) error {
	devs := a.selected(only)
	if len(devs) == 0 {
		return fmt.Errorf("no such device %q", only)
	}
	var failed []string
	for _, d := range devs {
		if err := a.removeOne(ctx, d, dry); err != nil {
			a.logf("%s: ERROR %v", d.Name, err)
			failed = append(failed, d.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (a *App) removeOne(ctx context.Context, d config.Device, dry bool) error {
	_, c, err := a.status(ctx, d)
	if err != nil {
		return err
	}
	if dry {
		a.logf("%s: [dry-run] would clear HTTP server certificate and key and reboot", d.Name)
		return nil
	}
	if err := c.ClearPEM(ctx, "Shelly.PutHTTPServerCert"); err != nil {
		return err
	}
	if err := c.ClearPEM(ctx, "Shelly.PutHTTPServerKey"); err != nil {
		return err
	}
	if err := c.Reboot(ctx); err != nil {
		return err
	}
	deadline := a.Now().Add(a.RebootWait)
	for {
		time.Sleep(2 * time.Second)
		if _, err := c.Info(ctx); err == nil {
			// Device answers over HTTP again.
			if _, perr := a.Probe(ctx, d); errors.Is(perr, certs.ErrNoTLS) {
				a.logf("%s: removed, device serves plain HTTP only", d.Name)
				return nil
			} else if perr == nil {
				return fmt.Errorf("device still serves TLS after remove")
			}
		}
		if a.Now().After(deadline) {
			return fmt.Errorf("device did not come back after reboot")
		}
	}
}

func (a *App) waitServed(ctx context.Context, d config.Device, ok func(*certs.Served) bool) error {
	deadline := a.Now().Add(a.RebootWait)
	time.Sleep(2 * time.Second)
	var last error
	for a.Now().Before(deadline) {
		s, err := a.Probe(ctx, d)
		if err == nil && ok(s) {
			return nil
		}
		last = err
		if err == nil {
			last = fmt.Errorf("device serves fingerprint %s", s.Fingerprint)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("timeout: %v", last)
}

func leafOf(chain string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(chain))
	if blk == nil {
		return nil, errors.New("no PEM certificate in issuer result")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func fp(c *x509.Certificate) string { s := sha256.Sum256(c.Raw); return hex.EncodeToString(s[:]) }

// SetAuth enables (or with disable, removes) RPC/web authentication on a
// device. The password comes from the device's password_file. It refuses to
// touch a device that already has authentication enabled unless force is set,
// because a wrong change can lock out other clients (Home Assistant, apps)
// and only a factory reset recovers a device whose password is lost.
func (a *App) SetAuth(ctx context.Context, only string, dry, force, disable bool) error {
	devs := a.selected(only)
	if len(devs) == 0 {
		return fmt.Errorf("no such device %q", only)
	}
	var failed []string
	for _, d := range devs {
		if err := a.setAuthOne(ctx, d, dry, force, disable); err != nil {
			a.logf("%s: ERROR %v", d.Name, err)
			failed = append(failed, d.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (a *App) setAuthOne(ctx context.Context, d config.Device, dry, force, disable bool) error {
	if d.PasswordFile == "" {
		return fmt.Errorf("password_file is required for set-auth")
	}
	pw, err := config.ReadSecret(d.PasswordFile)
	if err != nil {
		return err
	}
	if pw == "" {
		return fmt.Errorf("password file is empty")
	}
	c, err := a.NewClient(d)
	if err != nil {
		return err
	}
	info, err := c.Info(ctx)
	if err != nil {
		return fmt.Errorf("reach device: %w", err)
	}
	if err := info.CheckSupported(); err != nil {
		return err
	}
	switch {
	case disable && !info.Auth:
		a.logf("%s: authentication is already disabled", d.Name)
		return nil
	case !disable && info.Auth && !force:
		return fmt.Errorf("authentication is already enabled; use -force to replace the password")
	}
	if dry {
		verb := "enable"
		if disable {
			verb = "disable"
		}
		a.logf("%s: [dry-run] would %s authentication (user admin, realm %s)", d.Name, verb, info.ID)
		return nil
	}
	ha1 := shelly.HA1(info.ID, pw)
	if disable {
		ha1 = ""
	}
	// When replacing or disabling, the current password (same file) authenticates the call.
	if err := c.SetAuth(ctx, info.ID, ha1); err != nil {
		return err
	}
	// Verify: anonymous access must now fail (or succeed after disable), the password must work.
	anon, _ := a.clientWithoutPassword(d)
	_, anonErr := anon.EnhancedSecurity(ctx)
	_, authErr := c.EnhancedSecurity(ctx)
	switch {
	case disable && anonErr != nil:
		return fmt.Errorf("disabled, but anonymous access still fails: %v", anonErr)
	case !disable && anonErr == nil:
		return fmt.Errorf("enabled, but anonymous access still works")
	case !disable && authErr != nil:
		return fmt.Errorf("enabled, but authenticated access fails: %v (device may now be locked; factory reset recovers it)", authErr)
	}
	a.logf("%s: authentication %s and verified", d.Name, map[bool]string{true: "disabled", false: "enabled"}[disable])
	return nil
}

func (a *App) clientWithoutPassword(d config.Device) (*shelly.Client, error) {
	d.PasswordFile = ""
	return a.NewClient(d)
}
