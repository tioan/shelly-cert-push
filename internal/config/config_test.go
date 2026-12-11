package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDefaultsAndExpansion(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/creds")
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte(`
[acme]
email = "a@example.test"
endpoint = "https://dns.example.test/"
username = "u"
[[device]]
name = "one"
address = "192.0.2.10"
hostnames = ["one.example.test"]
password_file = "$CREDENTIALS_DIRECTORY/one"
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Renew.Threshold.Duration != 30*24*time.Hour || c.Renew.ChunkSize != 1024 || c.ACME.Propagation.Duration != 5*time.Minute || c.Renew.EnhancedSecurity {
		t.Fatalf("bad defaults: %+v", c.Renew)
	}
	if c.Devices[0].PasswordFile != "/run/creds/one" || c.ACME.PasswordFile != "/run/creds/httpreq-password" {
		t.Fatalf("expansion: %+v %s", c.Devices[0], c.ACME.PasswordFile)
	}
}

func TestValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[[device]]\nname=\"x\"\naddress=\"y\"\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("device without hostnames must be rejected")
	}
}
