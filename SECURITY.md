# Security Policy

## Supported Versions

Security updates are provided for the latest `main` branch and current release.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities confidentially via GitHub Private Vulnerability Reporting:

- **[Report a security vulnerability](https://github.com/antonatosn/rasp-sms-backend/security/advisories/new)**

Please include reproduction steps, affected endpoints/components, and potential impact. You can expect an acknowledgment within 72 hours.

## Verifying Release Artifacts

Every tagged release publishes `SHA256SUMS.txt`, an SPDX SBOM (`.spdx.json`), and signed GitHub SLSA Build Provenance attestations:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
gh attestation verify rasp-sms-backend_v1.0.0.tar.gz -R antonatosn/rasp-sms-backend
```
