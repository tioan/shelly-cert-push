// Package certs inspects the certificate a device currently serves.
package certs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"time"
)

// Served describes the leaf certificate served on port 443.
type Served struct {
	NotAfter    time.Time
	Fingerprint string // hex SHA-256 of the leaf DER
	Subject     string
	DNSNames    []string
}

// ErrNoTLS is returned when nothing answers TLS on the device.
var ErrNoTLS = errors.New("no TLS listener")

// Probe connects to host:443 and returns the leaf certificate. It does not
// verify the chain; we only want to know what is served.
func Probe(ctx context.Context, host string, serverName string) (*Served, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    &tls.Config{InsecureSkipVerify: true, ServerName: serverName}, //nolint:gosec // inspection only
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, errors.Join(ErrNoTLS, err)
	}
	defer conn.Close()
	pc := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(pc) == 0 {
		return nil, ErrNoTLS
	}
	return Describe(pc[0]), nil
}

// Describe summarises a certificate.
func Describe(c *x509.Certificate) *Served {
	sum := sha256.Sum256(c.Raw)
	return &Served{NotAfter: c.NotAfter, Fingerprint: hex.EncodeToString(sum[:]), Subject: c.Subject.String(), DNSNames: c.DNSNames}
}

// Remaining returns the time left until expiry.
func (s *Served) Remaining(now time.Time) time.Duration { return s.NotAfter.Sub(now) }
