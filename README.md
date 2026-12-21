<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <img src="assets/banner.png" alt="keystat" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/GBerghoff/keystat/actions/workflows/ci.yml"><img src="https://github.com/GBerghoff/keystat/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/GBerghoff/keystat/releases/latest"><img src="https://img.shields.io/github/v/release/GBerghoff/keystat" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://github.com/GBerghoff/keystat/releases"><img src="https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey" alt="Platform"></a>
</p>

Terminal UI and diagnostic CLI for Valkey (7/8/9) and Redis (6/7/8) across standalone, Sentinel, and Cluster deployments, plus offline RDB snapshot analysis. Inspects keyspace memory prefixes, largest keys, TTL cliffs, hot keys, live hit-rate deltas, streams, slowlog, and config drift without stalling single-threaded servers.

<p align="center"><img src="assets/demo.gif" alt="keystat demo" width="860"></p>

## Install

```bash
# macOS / Linux (pass INSTALL_DIR=~/.local/bin for rootless installs)
curl -fsSL https://raw.githubusercontent.com/GBerghoff/keystat/main/install.sh | sh

# Homebrew (macOS / Linux)
brew install GBerghoff/tap/keystat

# Go
go install github.com/GBerghoff/keystat/cmd/keystat@latest
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/GBerghoff/keystat/main/install.ps1 | iex
```

Release `checksums.txt` manifests are signed with Sigstore Cosign; see [`.github/SECURITY.md`](.github/SECURITY.md) for verification commands and production `ACL SETUSER` rules.

## Quickstart

```bash
# Launch the interactive TUI (defaults to 127.0.0.1:6379 when no URL or profile is set)
keystat valkey://localhost:6379

# Compact health check
keystat doctor redis://localhost:6379 -s

# Live window throughput, cache hit-rate delta vs lifetime, and per-node PING RTT
keystat stat

# Sample hot keys and prefixes via LFU OBJECT FREQ or active IDLETIME fallback (use -u <url> to set target)
keystat hotkeys -u valkey://localhost:6379

# Sample prefix memory, TTL expiry buckets, and top largest keys (prefers replicas; use -u <url> to set target)
keystat prefixes -u valkey://localhost:6379

# Stream an offline RDB snapshot from disk, .rdb.gz, or stdin (Redis RDB v6-v12 and Valkey 9 VALKEY080)
keystat rdb ./dump.rdb
keystat rdb ./dump.rdb.gz
gzip -dc dump.rdb.gz | keystat rdb -

# Inspect a single key, stream consumer groups, or cross-environment drift (order-preserving ACL diff, INFO fallback under -NOPERM)
keystat inspect session:9f82c1
keystat streams -u valkey://localhost:6379
keystat diff staging prod --prefixes

# Save a connection profile backed by an environment variable
keystat profile add prod valkeys://cache.internal:6379 --password-env PROD_VALKEY_PASSWORD --cluster --use
```

Piped stdout automatically emits JSON (`-c`/`--compact` for single-line JSON, `-s`/`--short` for compact triage lines, `--text` for aligned terminal tables, `keystat --help` for all flags). Exit codes: `0` OK, `1` warning or drift, `2` critical or server error, `3` connection/TLS/RESP framing, `4` auth/ACL, `5` bad request or blocked write.

## Interactive TUI

Bare `keystat` opens a 7-view terminal UI with single-pass 5-second auto-refresh polling (`p` pauses, `r` refreshes) and live tick-over-tick window `ops/s` and `win-hit%` deltas:

| View | Focus |
|---|---|
| `1` Triage | `doctor` findings and live window delta KPIs with `Enter` pivot into affected views |
| `2` Prefixes | Key pattern counts, types, memory, TTL buckets, largest keys, and idle percentiles (`H` toggles Hot Keys, `R` 2k rescan, `F` 10k sample, `Enter` inspects in Workbench) |
| `3` Nodes | Standalone, Sentinel, or Cluster roles, slot ownership, memory, and RTT |
| `4` Streams | Stream lengths, consumer groups, pending counts, and lag (loaded on demand) |
| `5` Slowlog | Recent slowlog entries and latency events with redacted arguments |
| `6` Clients | Active connections sorted by output buffer usage |
| `7` Workbench | RESP command runner and bounded key inspector (`m` toggles mode, `J` highlights JSON) |

Shortcuts:

| Key | Action |
|---|---|
| `/` / `X` | Multi-token filter (`sess !temp`) / clear filter |
| `Space` / `Tab` / `z` | Toggle split inspector / switch focus / zoom full width |
| `s` / `S` | Open sort menu / reverse sort direction |
| `P` | Switch saved profile (resets session to `[RO]`) |
| `y` | Yank menu (key/address/pattern, redacted JSON, or redacted `keystat` CLI command) |
| `:` | Command palette (`:1`..`:7`, `:scan`, `:hotkeys`, `:pause`, `:profile`, `:ro`, `:inspect`, `:cmd`, `:help`, `:q`) |
| `?` / `q` | Keybinding help / quit |

## Safety and redaction

Both the CLI and TUI default to read-only mode (`[RO]`), allowing only allowlisted read commands and blocking writes plus high-risk blockers (`KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `FCALL_RO`, `PFCOUNT`, `LCS`, `DUMP`, `MEMORY MALLOC-STATS`, `MEMORY USAGE ... SAMPLES 0`, and unbounded `XINFO STREAM ... FULL`) with exit code `5` unless `--allow-write` is passed. Because `[RO]` is a client-side guardrail and per-key O(N) reads (`HGETALL`, `SMEMBERS` via `keystat cmd`) still run against the server, pair `keystat` with a read-only Valkey/Redis ACL user in production (see [`.github/SECURITY.md`](.github/SECURITY.md)).

Live `prefixes` scans prefer replicas with `READONLY` when available, while `hotkeys` scans primaries by default (`--prefer-replica` is opt-in for read-scaled replicas). Both pipeline metadata probes in RTT-paced batches, cap `--full` scans at 5M keys, and avoid `MONITOR`. Both `prefixes` and `rdb` group keys into six TTL buckets (`no-ttl`, `<5m`, `5m-1h`, `1h-24h`, `1d-7d`, `>7d`) and track the largest individual keys (`--top-keys 15` by default).

Connection URL userinfo, sensitive query/config parameters, ACL password hashes (`>`/`<`/`#`), JWTs, PEM blocks, API keys, and webhook URLs are redacted before output. Dynamic key segments collapse to `<uuid>`, `<ulid>`, `<int>`, `<email>`, `<jwt>`, and `<token>`, and ANSI/OSC/DCS escapes, C1 controls, and BiDi overrides are stripped before rendering.

## Cloud auth and profiles

AWS ElastiCache and MemoryDB IAM auth (`--aws-iam`, `--aws-region`, `--aws-cache-name`, `--aws-user`, `--aws-profile`, `--aws-service` auto-detected from endpoint) signs SigV4 tokens using Go's standard library. It reads `AWS_*` env vars, ECS container credentials, or static INI keys in `~/.aws/credentials`; for AWS SSO or assumed roles, export temporary env vars first (`eval "$(aws configure export-credentials --profile <name> --format env)"`). TLS 1.2+ with custom CA and mTLS is supported via `--cacert`, `--cert`, `--key`, and `--sni`.

Saved profiles live in `~/.config/keystat/config.yaml` (alongside `history.jsonl`), written atomically with `0600` permissions while preserving symlinks. Use `--password-env` rather than inline passwords.

## AI agents

```bash
npx skills add GBerghoff/keystat
```

Never run bare `keystat` in a non-interactive shell (it requires a TTY for the TUI and exits `5`). See [`skills/keystat/SKILL.md`](skills/keystat/SKILL.md) for subcommand guidance and output conventions.
