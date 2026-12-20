# Security Policy

## Supported Versions

Security fixes are released on the latest `0.x` minor/patch release of `keystat`.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Use GitHub's private vulnerability reporting on the [Security tab](https://github.com/GBerghoff/keystat/security/advisories/new) ("Report a vulnerability") with reproduction steps and affected versions.

## Threat Model, Read-Only Mode, and Credentials

- **Client-side `[RO]` is an accidental-mutation guardrail, not a substitute for server ACLs.** `keystat` defaults to read-only mode (`[RO]`) in both the TUI and CLI, blocking mutating commands and high-risk blocking or amplification commands (`KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `EVALSHA_RO`, `FCALL_RO`, `PFCOUNT`, `LCS`, `DUMP`, `MEMORY MALLOC-STATS`, `MEMORY USAGE ... SAMPLES 0`, unbounded `XINFO STREAM ... FULL`, and bare `COMMAND`) with exit code `5` unless `--allow-write` is passed. Because any caller with shell access can pass `--allow-write`, and per-key O(N) read commands (such as `HGETALL` or `SMEMBERS` via `keystat cmd`) remain allowed on the client side, always pair `keystat` (and coding agents invoking it) with a **read-only Valkey/Redis ACL user** in production.
- **Replica-preferred, RTT-paced scanning.** Prefix and keyspace scans prefer replicas when available and pace `SCAN` iterations by measured round-trip time to avoid stalling single-threaded primaries under production load. Even with read-only access, keep scan counts and key caps bounded on large or memory-constrained instances.
- **Credential redaction, key-token masking, and terminal sanitization.** Connection URL userinfo, sensitive `CONFIG` and `ACL` parameters, passwords, and token-like values in key names (such as JWTs and email addresses) are redacted before display. Untrusted server strings and key names are sanitized to strip or escape terminal control sequences (ANSI CSI / OSC / DCS, C1 controls, and Unicode BiDi overrides) before rendering.
- **Atomic `0600` symlink-safe profile storage.** Saved profiles (`~/.config/keystat/config.yaml`) and history files are written atomically with `0600` permissions while preserving symlinks. Prefer `password_env` references or short-lived environment variables over storing inline passwords on disk.

## Minimum Production Read-Only ACL User

The strict metadata-only baseline below permits `doctor`, `stat`, `hotkeys` (both LFU `OBJECT FREQ` and `OBJECT IDLETIME`), `prefixes`, `nodes`, `streams`, `slowlog`, and `clients` with zero key-value reads and zero access to server secrets (verified on Redis 6.2+ and Valkey 7/8/9):

```redis
ACL SETUSER keystat_ro on ><STRONG_PASSWORD> ~* &* -@all +ping +info +select +readonly +scan +dbsize +type +pttl +memory|usage +object|freq +object|idletime +object|encoding +xlen +xinfo|stream +xinfo|groups +xinfo|consumers +xpending +slowlog|get +latency|latest +client|list +cluster|info +cluster|shards +cluster|slots +cluster|nodes +module|list +role
```

### Optional Config and ACL Audit Extension

If you also want full config and ACL checks in `doctor` and `diff`, grant `+config|get` and `+acl|list` explicitly:

```redis
ACL SETUSER keystat_ro +config|get +acl|list
```

Note that `CONFIG GET` and `ACL LIST` can expose server configuration and ACL password hashes on the wire (which `keystat` redacts client-side before display). Only grant these permissions when your security policy allows the monitoring user to audit server config and ACL definitions.

Add `+@read -@dangerous -keys` if value previews in `keystat inspect` are also desired.

## Verifying Release Artifacts

Release `checksums.txt` manifests are signed keylessly in GitHub Actions with [Sigstore Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) using the `.sigstore.json` bundle format, and each archive includes a Syft SBOM (`.sbom.json`) (requires Cosign v2.5+ or v3+ for Sigstore v0.3 bundles):

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/GBerghoff/keystat/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

sha256sum -c --ignore-missing checksums.txt
```
