// Command shelly-cert-push obtains ACME certificates via DNS-01 (httpreq) and
// pushes them to Shelly Gen2+ devices.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/tioan/shelly-cert-push/internal/acme"
	"github.com/tioan/shelly-cert-push/internal/app"
	"github.com/tioan/shelly-cert-push/internal/config"
)

const usage = `usage: shelly-cert-push <status|renew|remove|set-auth> -config FILE [-device NAME] [-dry-run] [-force]

  status   read-only: firmware, certificate expiry and fingerprint per device
  renew    obtain and push a certificate to devices below the renewal threshold
  remove   delete certificate and key from the device and reboot (back to HTTP)
  set-auth enable device authentication (user admin) with the password from the device password_file;
           refuses if already enabled unless -force; -disable removes it
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config file (TOML)")
	device := fs.String("device", "", "limit to one device by name")
	dry := fs.Bool("dry-run", false, "show what would be done, change nothing (renew, remove)")
	force := fs.Bool("force", false, "renew even if not due (renew); replace existing auth (set-auth)")
	disable := fs.Bool("disable", false, "remove authentication instead of enabling it (set-auth)")
	_ = fs.Parse(os.Args[2:])
	if *cfgPath == "" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var iss app.Issuer
	if cmd == "renew" && !*dry {
		pw, err := config.ReadSecret(cfg.ACME.PasswordFile)
		if err != nil {
			fatal(err)
		}
		iss = acme.New(acme.Options{
			Email: cfg.ACME.Email, DirectoryURL: cfg.ACME.DirectoryURL, StateDir: cfg.ACME.AccountDir,
			Endpoint: cfg.ACME.Endpoint, Username: cfg.ACME.Username, Password: pw,
			PropagationTimeout: cfg.ACME.Propagation.Duration, DisablePropagationCheck: cfg.ACME.DisablePropagationCheck,
			Resolvers: cfg.ACME.DNSResolvers, RootCAs: loadCA(cfg.ACME.CABundle),
		})
	}
	a := app.New(cfg, iss, os.Stdout)
	a.RebootWait = 3 * time.Minute
	switch cmd {
	case "status":
		err = a.Status(ctx, *device)
	case "renew":
		err = a.Renew(ctx, *device, *dry, *force)
	case "remove":
		err = a.Remove(ctx, *device, *dry)
	case "set-auth":
		err = a.SetAuth(ctx, *device, *dry, *force, *disable)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fatal(err)
	}
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "error:", err); os.Exit(1) }

func loadCA(path string) *x509.CertPool {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		fatal(fmt.Errorf("%s: no certificates found", path))
	}
	return p
}
