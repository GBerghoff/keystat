# Security Policy

## Supported Versions

Security fixes are released on the latest `0.x` minor/patch release of `keystat`.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Use GitHub's private vulnerability reporting on the [Security tab](https://github.com/GBerghoff/keystat/security/advisories/new) ("Report a vulnerability") with reproduction steps and affected versions.

## Threat Model, Read-Only Mode, and Credentials

- **Client-side `[RO]` is an accidental-mutation guardrail, not an authorization boundary.** `keystat` defaults to read-only mode (`[RO]`) in both the TUI and CLI, blocking mutating Valkey/Redis commands as well as production-stalling commands (`KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, and `FCALL_RO`) with exit code `5` unless `--allow-write` is passed. Because any process with shell access can pass `--allow-write` or read ambient credentials, always pair `keystat` (and coding agents invoking it) with a **read-only Valkey/Redis ACL user** in production.
- **Replica-preferred, RTT-paced scanning.** Prefix and keyspace scans prefer replicas when available and pace `SCAN` iterations by measured round-trip time to avoid stalling single-threaded primaries under production load. Even with read-only access, keep scan counts and key caps bounded on large or memory-constrained instances.
- **Credential redaction, key-token masking, and terminal sanitization.** Connection URL userinfo, sensitive `CONFIG` and `ACL` parameters, passwords, and token-like values in key names (such as JWTs and email addresses) are redacted before display. Untrusted server strings and key names are sanitized to strip or escape terminal control sequences (ANSI CSI / OSC / DCS, C1 controls, and Unicode BiDi overrides) before rendering.
- **Atomic `0600` symlink-safe profile storage.** Saved profiles (`~/.config/keystat/config.yaml`) and history files are written atomically with `0600` permissions while preserving symlinks. Prefer `password_env` references or short-lived environment variables over storing inline passwords on disk.

## Verifying Release Artifacts

Release `checksums.txt` manifests are signed keylessly in GitHub Actions with [Sigstore Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) using the `.sigstore.json` bundle format, and each archive includes a Syft SBOM (`.sbom.json`):

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/GBerghoff/keystat/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

sha256sum -c --ignore-missing checksums.txt
```
