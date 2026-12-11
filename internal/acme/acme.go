// Package acme obtains certificates via lego using the httpreq DNS-01 provider.
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/httpreq"
	"github.com/go-acme/lego/v4/registration"
)

// Options configure an Issuer.
type Options struct {
	Email, DirectoryURL, StateDir string
	Endpoint, Username, Password  string
	PropagationTimeout            time.Duration
	DisablePropagationCheck       bool
	Resolvers                     []string
	RootCAs                       *x509.CertPool // optional, for private/test CAs
}

// Result is a PEM chain and its unencrypted EC key.
type Result struct{ CertChainPEM, KeyPEM string }

// Issuer requests certificates.
type Issuer struct{ o Options }

func New(o Options) *Issuer { return &Issuer{o} }

type user struct {
	Email string                 `json:"email"`
	Reg   *registration.Resource `json:"registration"`
	KeyDE []byte                 `json:"key"`
	key   crypto.PrivateKey
}

func (u *user) GetEmail() string                        { return u.Email }
func (u *user) GetRegistration() *registration.Resource { return u.Reg }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

func (i *Issuer) loadUser() (*user, error) {
	path := filepath.Join(i.o.StateDir, "account.json")
	var u user
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &u); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		k, err := x509.ParseECPrivateKey(u.KeyDE)
		if err != nil {
			return nil, err
		}
		u.key = k
		return &u, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	return &user{Email: i.o.Email, KeyDE: der, key: k}, nil
}

func (i *Issuer) saveUser(u *user) error {
	if err := os.MkdirAll(i.o.StateDir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(u)
	return os.WriteFile(filepath.Join(i.o.StateDir, "account.json"), b, 0o600)
}

// Obtain issues an EC P-256 certificate (full chain) for the given names.
func (i *Issuer) Obtain(ctx context.Context, names []string) (*Result, error) {
	if i.o.StateDir == "" {
		return nil, fmt.Errorf("acme account_dir (or STATE_DIRECTORY) is required")
	}
	u, err := i.loadUser()
	if err != nil {
		return nil, err
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = i.o.DirectoryURL
	cfg.Certificate.KeyType = certcrypto.EC256
	if i.o.RootCAs != nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: i.o.RootCAs}}}
	}
	cl, err := lego.NewClient(cfg)
	if err != nil {
		return nil, err
	}

	ep, err := url.Parse(i.o.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("endpoint: %w", err)
	}
	pc := httpreq.NewDefaultConfig()
	pc.Endpoint, pc.Username, pc.Password = ep, i.o.Username, i.o.Password
	if i.o.PropagationTimeout > 0 {
		pc.PropagationTimeout = i.o.PropagationTimeout
	}
	prov, err := httpreq.NewDNSProviderConfig(pc)
	if err != nil {
		return nil, err
	}
	opts := []dns01.ChallengeOption{}
	if i.o.DisablePropagationCheck {
		opts = append(opts, dns01.DisableCompletePropagationRequirement())
	}
	if len(i.o.Resolvers) > 0 {
		opts = append(opts, dns01.AddRecursiveNameservers(i.o.Resolvers))
	}
	if err := cl.Challenge.SetDNS01Provider(prov, opts...); err != nil {
		return nil, err
	}

	if u.Reg == nil {
		reg, err := cl.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("ACME registration: %w", err)
		}
		u.Reg = reg
		if err := i.saveUser(u); err != nil {
			return nil, err
		}
	}
	res, err := cl.Certificate.Obtain(certificate.ObtainRequest{Domains: names, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("obtain: %w", err)
	}
	return &Result{CertChainPEM: string(res.Certificate), KeyPEM: string(res.PrivateKey)}, nil
}
