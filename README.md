<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <img src="assets/banner.png" alt="keystat" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/GBerghoff/keystat/actions/workflows/ci.yml"><img src="https://github.com/GBerghoff/keystat/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pkg.go.dev/github.com/GBerghoff/keystat"><img src="https://pkg.go.dev/github.com/GBerghoff/keystat/badge.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

Terminal UI and diagnostic CLI for Valkey (7/8/9) and Redis (6/7) across standalone, Sentinel, and Cluster topologies, plus offline RDB v6-v12+ snapshot analysis. Built to inspect memory, prefixes, streams, slowlog, and drift over SSH or port-forwards without stalling single-threaded servers: `SCAN` runs paced by RTT on replicas, and a client-side guard blocks writes along with `KEYS`, `MONITOR`, and `DEBUG` unless `--allow-write` is passed.

<p align="center"><img src="assets/demo.gif" alt="keystat demo" width="860"></p>

## Install

```bash
# macOS / Linux (pass INSTALL_DIR=~/.local/bin for rootless installs)
curl -fsSL https://raw.githubusercontent.com/GBerghoff/keystat/main/install.sh | sh

# Homebrew (macOS / Linux)
brew install --cask GBerghoff/tap/keystat

# Go
go install github.com/GBerghoff/keystat/cmd/keystat@latest
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/GBerghoff/keystat/main/install.ps1 | iex
```

Release `checksums.txt` manifests are signed with Sigstore Cosign; see [`.github/SECURITY.md`](.github/SECURITY.md) for verification commands.

## Quickstart

```bash
# Launch the interactive TUI
keystat -u valkey://localhost:6379

# Compact health check (memory, fragmentation, persistence, replication, slots, config)
keystat doctor -u redis://localhost:6379 --short

# Live prefix memory/TTL profile (replica-preferred, RTT-paced)
keystat prefixes -u redis://localhost:6379

# Offline RDB snapshot analysis (zero load on live servers)
keystat rdb ./dump.rdb

# Inspect a single key with type, encoding, memory, TTL, and redacted preview
keystat inspect session:9f82c1

# Inspect stream lengths, consumer groups, pending entries, and lag
keystat streams

# Diff topology, configs, ACLs, modules, and optional key prefixes
keystat diff staging prod --prefixes

# Save a connection profile using an env var reference instead of an inline password
keystat profile add prod valkeys://cache.internal:6379 --password-env PROD_VALKEY_PASSWORD --cluster --use
```

Piped stdout automatically emits JSON (use `--text` or `-s`/`--short` for plain text, `-c`/`--compact` for single-line JSON, and `keystat --help` for all flags) with exit codes `0` (OK), `1` (warning or drift), `2` (critical or server error), `3` (connection, TLS, or RESP framing), `4` (auth/ACL), and `5` (bad request or blocked write).

## Interactive TUI

Bare `keystat` opens a 7-view terminal UI with 5-second auto-refresh polling (`p` pauses, `r` refreshes):

| View | Focus |
|---|---|
| `1` Triage | `doctor` findings with `Enter` pivot into affected views |
| `2` Prefixes | Key pattern counts, types, memory, TTL coverage, and idle percentiles (`R` 2k rescan, `F` 10k sample) |
| `3` Nodes | Standalone, Sentinel, or Cluster roles, slot ownership, memory, and RTT |
| `4` Streams | Stream lengths, consumer groups, pending counts, and lag |
| `5` Slowlog | Recent slowlog entries and latency events with redacted arguments |
| `6` Clients | Active connections sorted by output buffer usage |
| `7` Workbench | RESP command runner and bounded key inspector (`m` toggles mode, `J` highlights JSON) |

Shortcuts:

| Key | Action |
|---|---|
| `/` / `X` | Multi-token filter (`sess !temp`) / clear filter |
| `Space` / `Tab` / `z` | Toggle split inspector / switch focus / zoom full width |
| `s` / `S` | Open sort menu / reverse sort direction |
| `P` | Switch saved profile (always resets session to `[RO]`) |
| `y` | Yank menu (key/address/pattern, redacted JSON, or redacted CLI command) |
| `:` | Command palette (`:1`..`:7`, `:scan`, `:pause`, `:profile`, `:ro`, `:inspect`, `:cmd`, `:help`, `:q`) |
| `?` / `q` | Keybinding help / quit |

## Safety and redaction

- **Client-side `[RO]` guard:** Both the CLI and TUI allow only allowlisted read commands by default, blocking writes, `KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`/`FCALL_RO`, `XREAD BLOCK`, and `ACL LOG RESET` with exit code `5` unless `--allow-write` is passed. Because `[RO]` is a client-side guardrail and any caller with shell access can pass `--allow-write`, pair `keystat` with a read-only Valkey/Redis ACL user on production clusters.
- **Replica-preferred, RTT-paced scanning:** Live scans target replicas with `READONLY` when available, pipeline `TYPE`/`PTTL`/`MEMORY USAGE`/`OBJECT IDLETIME` in bounded batches, halve batch size and back off when latency spikes, and cap full scans at 5M keys.
- **Offline RDB analysis:** `keystat rdb <dump.rdb>` streams snapshots (RDB v6-v12+) from disk with zero impact on live servers.
- **Cloud auth and TLS:** Pure-stdlib AWS ElastiCache/MemoryDB SigV4 IAM token signing (`--aws-iam`, `--aws-region`, `--aws-cache-name`, `--aws-user`, `--aws-profile`) plus TLS 1.2+ with custom CA and mTLS (`--cacert`, `--cert`, `--key`, `--sni`).
- **Redaction and terminal sanitization:** Connection URL userinfo, sensitive query/config parameters, ACL password hashes (`>`/`<`/`#`), JWTs, PEM blocks, API keys, and webhook URLs are redacted before output; dynamic key segments collapse to `<uuid>`, `<ulid>`, `<int>`, `<email>`, `<jwt>`, and `<token>`; ANSI/OSC/DCS escapes, C1 controls, and BiDi overrides are stripped before rendering.
- **Profile storage:** `~/.config/keystat/config.yaml` and `history.jsonl` are written atomically with `0600` permissions while preserving symlinks. Prefer `--password-env` over inline passwords.

## AI agents

```bash
npx skills add GBerghoff/keystat
```

Pass `--text` or `--short` when reading output directly, `--json` for structured output, and never run bare `keystat` in a non-interactive shell. Skill source: [`skills/keystat/SKILL.md`](skills/keystat/SKILL.md).
