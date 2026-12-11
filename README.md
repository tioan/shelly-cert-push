# shelly-cert-push

Small tool to get a real HTTPS certificate onto Shelly Gen2+ devices. As a
side job it can also switch on their password authentication (`set-auth`).

The devices have no ACME client, so `shelly-cert-push` obtains a certificate
through an existing ACME DNS-01 helper and uploads it over their RPC API,
renewing only when needed.

Status: **early (0.1)**. Unit tests run against a fake device and a fake ACME
server (pebble), and the NixOS module has a VM test. `status`, `renew` and
`remove` have been used on a real Shelly Power Strip 4 Gen4 (firmware 2.2.0)
with Let's Encrypt, including renewal through the NixOS timer, and `set-auth`
(enable, verify, disable) has been run on the same device. `enhanced_security`
has been enabled once on the same device; see "Caveats".

## How it works

1. Read `GET /shelly` from each device (needs `gen >= 2`, firmware `>= 2.0.0`).
2. Probe port 443 for the currently served certificate. If more than the
   renewal threshold (default 30 days) remains, do nothing.
3. Obtain an EC P-256 certificate with the full chain via
   [lego](https://github.com/go-acme/lego) as a library and its `httpreq`
   DNS-01 provider. This works with
   [dns01proxy](https://github.com/liujed/dns01proxy) or any endpoint that
   speaks the httpreq protocol (`POST <endpoint>/present` and `/cleanup`
   with JSON `{"fqdn": "...", "value": "..."}`, HTTP basic auth).
4. Upload the key (`Shelly.PutHTTPServerKey`), then the certificate
   (`Shelly.PutHTTPServerCert`), in small chunks (`append`).
5. Reboot the device and verify over HTTPS that the new certificate (by
   SHA-256 fingerprint) is served.

## Commands

```
shelly-cert-push status -config FILE [-device NAME]
shelly-cert-push renew  -config FILE [-device NAME] [-dry-run] [-force]
shelly-cert-push remove -config FILE [-device NAME] [-dry-run]
shelly-cert-push set-auth -config FILE [-device NAME] [-dry-run] [-force] [-disable]
```

- `status` is read-only: firmware, expiry, fingerprint. Exit code is non-zero
  if a device is unreachable, serves no HTTPS, or is below the threshold.
- `renew` as described above. `-force` renews even if not due.
- `remove` sends `null` to certificate and key and reboots: the way back to
  plain HTTP. Try it on one device before relying on this tool.
- `set-auth` enables authentication (user `admin`) with the password from the
  device's `password_file`; only the SHA-256 digest secret is sent, never the
  plain password. It refuses if authentication is already enabled unless
  `-force`, verifies afterwards that anonymous access fails and the password
  works, and `-disable` removes authentication again. Never run by the timer.
  Lost passwords can only be recovered by a factory reset, and other clients
  (e.g. Home Assistant) need the new password.
- Authentication is standard HTTP Digest (RFC 7616, SHA-256) with the
  challenge in the `WWW-Authenticate` header, as sent by Gen2+ firmware 2.2.0.
- `-dry-run` changes nothing and never contacts the CA.

See [`examples/config.toml`](examples/config.toml) for all options.
Metrics (`metrics.textfile_path`) are written in Prometheus textfile format:
`shelly_cert_push_not_after_timestamp_seconds`,
`shelly_cert_push_last_success_timestamp_seconds`,
`shelly_cert_push_last_run_success`, each labelled with `device`.

## Caveats

- **`enhanced_security`**: with `renew.enhanced_security = true` the tool sets
  `device.enhanced_security`, which makes port 80 redirect to HTTPS. On devices
  shipped with firmware older than 2.0.0 the vendor documents that this can
  only be reverted by a factory reset. It is off by default; leave it off
  unless you are sure.
- With `enhanced_security` on (firmware 2.2.0, tested), port 80 answers
  `307` with `Location: https://<Host header>/`: the redirect follows the name
  the client used, so a client that reaches the device by IP is sent to
  `https://<ip>/`, which does not match the certificate. Use the certificate's
  name. The tool itself follows this redirect (it switches to https for RPC
  and `/shelly`; certificate checks of the RPC connection are off, what the
  device serves is checked separately). Home Assistant's Shelly integration stayed connected through the change
  in this one test.
- A certificate/key pair that does not match makes the device silently skip the
  HTTPS listener and keep serving HTTP. The tool detects this by verifying the
  fingerprint after reboot and fails; `remove` restores a clean state.
- Upload chunk limits, supported TLS versions and cipher suites are not
  documented by the vendor. The default chunk size is conservative (1024 bytes).
  On the tested device the full chain uploaded fine in 1024-byte chunks and the
  HTTPS listener offered TLS 1.2 only (ECDHE-ECDSA-AES128-GCM-SHA256).
- Propagation of the DNS-01 TXT record can take a few minutes with some
  providers; `acme.propagation_timeout` defaults to 5 minutes.
- The ACME account is stored per `account_dir`; use a separate directory for a
  different CA (for example staging versus production).
- Whether every renewal needs a reboot is inferred, so the tool always reboots.
- The private key must be unencrypted PEM; the device stores it in plain form.
  Use a dedicated ACME account and limit what the DNS proxy account may publish.

## Nix

```nix
{
  inputs.shelly-cert-push.url = "github:tioan/shelly-cert-push";
  # in a NixOS configuration:
  imports = [ inputs.shelly-cert-push.nixosModules.default ];
  services.shelly-cert-push = {
    enable = true;
    httpreqPasswordFile = "/run/secrets/httpreq-password";  # loaded via LoadCredential
    settings = {
      acme = { email = "ops@example.test"; endpoint = "https://dns01proxy.example.test/"; username = "shelly"; };
      device = [{ name = "strip-1"; address = "192.0.2.10"; hostnames = [ "strip-1.home.example.test" ]; }];
    };
  };
}
```

The module runs a hardened one-shot service from a systemd timer (`interval`,
default daily). Further secrets (for example device passwords) go in
`extraCredentials` and are referenced as `$CREDENTIALS_DIRECTORY/<name>`.
The ACME account lives in the unit's state directory (`$STATE_DIRECTORY`, i.e.
`/var/lib/private/shelly-cert-push`); `metrics.textfile_path` may point there too.

## Development

```
nix develop        # go, gopls, pebble
go test ./...      # unit tests with a fake Shelly; pebble test skips without env
nix flake check    # also runs the ACME flow against pebble and evaluates the module
                   # on Linux it additionally boots a VM test of the NixOS module (checks.<system>.vm)
```

Layout:

| Path | Contents |
| --- | --- |
| `cmd/shelly-cert-push` | CLI entry point |
| `internal/app` | status / renew / remove workflows (tests use a fake Shelly) |
| `internal/shelly` | RPC client (digest auth, chunked PEM upload, config calls) |
| `internal/certs` | probe the certificate a device serves |
| `internal/acme` | lego wrapper, account storage (pebble test) |
| `internal/config` | TOML config, defaults, validation |
| `internal/metrics` | textfile-format metrics |
| `nix/module.nix` | optional NixOS module |

## License

MIT
