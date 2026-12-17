# Security policy

## Report privately

Use **Security → Report a vulnerability** on the upstream GitHub repository. If private reporting is unavailable, ask a maintainer for a private channel without disclosing details. Do not put vulnerability details in public issues, pull requests, discussions or CI logs. Maintainers should enable GitHub private vulnerability reporting before accepting reports.

Include the affected tag or commit, platform, authentication mode, impact, expected behavior and a minimal reproduction using a disposable vault you control. Remove personal hostnames, device labels, real files and credentials. Never send a real password, QR image, vault header, bearer token, Access assertion, data directory or signing key. Use the public test vectors where useful.

Maintainers will triage privately, agree on a disclosure timeline with the reporter and publish remediation and credit where appropriate. Please allow time for a fix before public disclosure. Security fixes target the latest stable version and current development branch; older versions and forks have no guaranteed backports.

## Boundaries and incident response

November has not received an independent cryptographic audit. A storage compromise exposes metadata and enables offline password guessing, denial of service and rollback. A compromised Web origin can replace the client and capture keys. The server does not provide per-user isolation. See the [protocol threat model](docs/SPEC.md#trust-boundary).

- **Leaked device token:** revoke the device by ID from a trusted Web session. Review backups and changes. A token permits destructive writes even without the master key.
- **Leaked QR, unwrapped key or compromised client:** isolate the origin and devices, revoke credentials and assess what was copied. A password change only rewraps the same master key. Migrate trusted content to a fresh vault with a new key from a clean client. Revocation cannot recall offline copies.
- **Unexpected empty vault after an upgrade:** stop writes, check the data path and [restore a complete consistent backup](docs/SELF_HOSTING.md#backup-and-restore). Do not initialize over missing or inconsistent data.
