// Package config loads and validates the TOML configuration.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Config struct {
	ACME    ACME     `toml:"acme"`
	Renew   Renew    `toml:"renew"`
	Metrics Metrics  `toml:"metrics"`
	Devices []Device `toml:"device"`
}

type ACME struct {
	Email                   string   `toml:"email"`
	DirectoryURL            string   `toml:"directory_url"` // default: Let's Encrypt production
	AccountDir              string   `toml:"account_dir"`   // persistent state (account key); default $STATE_DIRECTORY
	Endpoint                string   `toml:"endpoint"`      // dns01proxy / httpreq base URL
	Username                string   `toml:"username"`      // httpreq basic auth user
	PasswordFile            string   `toml:"password_file"` // file with the password; or CREDENTIALS_DIRECTORY/httpreq-password
	Propagation             Duration `toml:"propagation_timeout"`
	DisablePropagationCheck bool     `toml:"disable_propagation_check"`
	CABundle                string   `toml:"ca_bundle"` // extra CA file for the ACME directory (tests, private CAs)
	DNSResolvers            []string `toml:"dns_resolvers"`
}

type Renew struct {
	Threshold        Duration `toml:"threshold"`         // default 720h (30 days)
	ChunkSize        int      `toml:"chunk_size"`        // bytes per upload chunk, default 1024
	EnhancedSecurity bool     `toml:"enhanced_security"` // opt-in, see README: irreversible on some devices
}

type Metrics struct {
	TextfilePath string `toml:"textfile_path"`
}

type Device struct {
	Name         string   `toml:"name"`
	Address      string   `toml:"address"`       // host or IP used for RPC
	Hostnames    []string `toml:"hostnames"`     // DNS names for the certificate (first is CN/SNI)
	PasswordFile string   `toml:"password_file"` // optional device auth password
}

// Duration wraps time.Duration for TOML strings like "720h".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

func Load(path string) (*Config, error) {
	var c Config
	if _, err := toml.DecodeFile(path, &c); err != nil {
		return nil, err
	}
	// Expand $CREDENTIALS_DIRECTORY and friends in file paths.
	c.ACME.PasswordFile = os.ExpandEnv(c.ACME.PasswordFile)
	c.ACME.AccountDir = os.ExpandEnv(c.ACME.AccountDir)
	c.ACME.CABundle = os.ExpandEnv(c.ACME.CABundle)
	c.Metrics.TextfilePath = os.ExpandEnv(c.Metrics.TextfilePath)
	for i := range c.Devices {
		c.Devices[i].PasswordFile = os.ExpandEnv(c.Devices[i].PasswordFile)
	}
	if c.ACME.DirectoryURL == "" {
		c.ACME.DirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
	}
	if c.Renew.Threshold.Duration == 0 {
		c.Renew.Threshold.Duration = 30 * 24 * time.Hour
	}
	// deSEC and similar providers can need more than lego's 60 s default until
	// every authoritative server serves the TXT record (seen in practice).
	if c.ACME.Propagation.Duration == 0 {
		c.ACME.Propagation.Duration = 5 * time.Minute
	}
	if c.Renew.ChunkSize == 0 {
		c.Renew.ChunkSize = 1024
	}
	if c.ACME.AccountDir == "" {
		c.ACME.AccountDir = os.Getenv("STATE_DIRECTORY")
	}
	if c.ACME.PasswordFile == "" {
		if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
			c.ACME.PasswordFile = filepath.Join(d, "httpreq-password")
		}
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	if len(c.Devices) == 0 {
		return fmt.Errorf("no [[device]] configured")
	}
	seen := map[string]bool{}
	for i, d := range c.Devices {
		if d.Name == "" || d.Address == "" {
			return fmt.Errorf("device #%d: name and address are required", i+1)
		}
		if seen[d.Name] {
			return fmt.Errorf("duplicate device name %q", d.Name)
		}
		seen[d.Name] = true
		if len(d.Hostnames) == 0 {
			return fmt.Errorf("device %q: at least one hostname is required", d.Name)
		}
	}
	return nil
}

// ReadSecret reads a one-line secret file; empty path yields "".
func ReadSecret(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
