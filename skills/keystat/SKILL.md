---
name: keystat
description: Inspect and debug Valkey and Redis clusters, sample live throughput and PING RTT, find hot keys without MONITOR, analyze key prefixes, largest keys, TTL buckets, and offline RDB dumps, inspect keys and streams, review slowlog and clients, diff configs or keyspaces, and run read-safe commands.
license: MIT
---

# keystat

Diagnostic CLI for Valkey and Redis. Mutating commands and blocking commands (`KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `FCALL_RO`, `PFCOUNT`, `LCS`, `DUMP`) are blocked unless `--allow-write` is passed. Never invoke bare `keystat` without a subcommand in non-interactive shells (it requires a TTY for the TUI and exits `5`).

## Token-Efficient Output Modes

- **Auto-JSON when piped:** `keystat` automatically emits structured JSON whenever stdout is piped or captured (non-TTY). Do not append `--text` for programmatic reads.
- **Prefer `-c` (`--compact`):** Emits single-line minified JSON (~35% fewer tokens than indented JSON or wide ASCII tables). Use `-c` by default when collecting data for analysis.
- **Use `-s` (`--short`) for fast triage:** Emits a 1-5 line plain-text summary when you only need a quick status check.
- **Reserve `--text` for humans:** Emits aligned terminal tables intended for human reading.

## Usage Notes

- **Target instance:** Pass `-u` / `--url <url>` (required for `prefixes`, `hotkeys`, and `streams` because their positional argument is a key glob `[pattern]`; positional URLs work on `doctor`/`stat`/`nodes`/`slowlog`/`clients`), `-P` / `--profile <profile>`, `-n` / `--db <db>`, `--password-stdin`, `--aws-iam` (with `--aws-service` auto-detected for ElastiCache/MemoryDB; for AWS SSO or assumed roles, run `eval "$(aws configure export-credentials --profile <name> --format env)"` first), or env vars `KEYSTAT_URL`, `VALKEY_URL`, `REDIS_URL`, and `REDISCLI_AUTH`. Saved profiles live in `~/.config/keystat/config.yaml`.
- **JSON top-level shapes:** `streams` and `clients` return JSON arrays (`[]`); `doctor`, `stat`, `hotkeys`, `prefixes`, `rdb`, `inspect`, `nodes`, `slowlog`, and `diff` return JSON objects (`{}`).
- **Production safety:** `prefixes` prefers replicas by default while `hotkeys` scans primaries by default (pass `--prefer-replica` on `hotkeys` only when read traffic is routed to replicas); both pace `SCAN` by RTT, and `--sample` should stay conservative on busy clusters. For deep offline analysis, run `keystat rdb <file.rdb | file.rdb.gz | ->` on an RDB file, gzipped RDB, or stdin stream instead.

## Subcommands

| Command | When to Use |
|---|---|
| `keystat doctor -c` | Health checks across memory/OOM risk, fragmentation, evictions, persistence, replication lag, cluster slots, and config risks (`--exit-zero` always exits `0`) |
| `keystat stat -c` | Sample real-time `ops_per_sec`, `evicted_per_sec`, live `window_hit_rate_pct` vs stale `lifetime_hit_rate_pct`, and per-node `PING` `p50_ms`/`p95_ms`/`p99_ms`/`jitter_ms` (`--samples`, `--interval`) |
| `keystat hotkeys -u <url> [pattern] -c` | Find hot keys and prefixes without `MONITOR`: scans primaries by default via LFU `OBJECT FREQ` or active `OBJECT IDLETIME` recency (`--pattern`, `--sample`, `--top`, `--prefer-replica`; always pass `-u <url>` rather than a positional URL) |
| `keystat prefixes -u <url> [pattern] -c` | Sample keyspace prefix counts, types, memory, `key_share_margin_pct`, `ttl_buckets` (`no_ttl`, `under_5m`, `5m_to_1h`, `1h_to_24h`, `1d_to_7d`, `over_7d`), and largest individual `top_keys` (`--pattern`, `--top-keys <N>`, `0` to disable; always pass `-u <url>` rather than a positional URL) |
| `keystat rdb <file.rdb \| file.rdb.gz \| -> -c` | Analyze an offline `.rdb`, gzipped `.rdb.gz`, or `-` (stdin) RDB stream without touching a live cluster, including exact `ttl_buckets` (evaluated against RDB `ctime`) and `top_keys` (`--top-keys <N>`, `--include-expired`) |
| `keystat inspect <key> -c` | Key type, encoding, memory usage, TTL, and redacted value preview (`--fail-if-missing` exits `1` if absent) |
| `keystat nodes -c` | Cluster topology, primary/replica roles, slot ownership, memory, and health |
| `keystat streams -u <url> [pattern] -c` | Stream lengths, consumer groups, pending entries, lag, and `pending_consumers` (`name`, `pending`, `idle_ms`, `--pattern`; always pass `-u <url>` rather than a positional URL) |
| `keystat slowlog -c` | Recent slowlog entries and latency events with durations and redacted command args |
| `keystat clients -c` | Connected client list, idle times, output buffers, and last commands |
| `keystat diff <left> <right> -c` | Compare topology, configs (with `INFO` fallback under `-NOPERM`), order-preserving ACLs, and modules across profile names or URLs; marks `partial: true` / `IDENTICAL (PARTIAL)` when commands are restricted; pass `--prefixes` for sampled keyspace prefixes (`--configs-only`, `--acls-only`, `--exit-zero`) |
| `keystat cmd -c <CMD> [args...]` | Run a read-safe Valkey/Redis command (place short flags like `-c`/`-s` before `<CMD>` or `--compact` after; blocks writes, `KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `FCALL_RO`, `PFCOUNT`, `LCS`, `DUMP`) |
| `keystat profile` | List, add, inspect, or manage saved connection profiles |

Exit codes: `0` OK, `1` warning/drift, `2` critical/OOM/server error, `3` connection/TLS/RESP framing, `4` auth/ACL, `5` bad request or write blocked. Do not pass `--allow-write` without explicit user approval.
