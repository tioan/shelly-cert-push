# Changelog

## v0.1.5 – 2026-12-11

Same code as v0.1.4; the tag was re-signed so GitHub verifies it.

## v0.1.4 – 2026-12-11

Devices with `enhanced_security`.

- Follows the https redirect that devices send when `enhanced_security` is enabled.

## v0.1.3 – 2026-12-11

- The port 80 redirect is checked with the certificate name as `Host`.
- README documents the `enhanced_security` behaviour seen on a real device.

## v0.1.2 – 2026-12-11

- Fixes device authentication: uses the HTTP Digest header challenge (RFC 7616) as real firmware sends it.

## v0.1.1 – 2026-12-11

- README: real-device status, flake URL and caveats from the first device test.

## v0.1.0 – 2026-12-11

Initial release: get a real HTTPS certificate onto Shelly Gen2+ devices through an ACME DNS-01 helper.

- Subcommands `status`, `renew` and `remove` (lego `httpreq`), and `set-auth` to enable or disable device authentication with verification.
- Nix flake with a hardened NixOS module and a VM test; ACME propagation timeout defaults to 5 minutes (needed with deSEC).
