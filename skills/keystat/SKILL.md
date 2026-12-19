---
name: keystat
description: Inspect and debug Valkey and Redis clusters, analyze key prefixes and offline RDB dumps, inspect keys and streams, review slowlog and clients, diff configs or keyspaces, and run read-safe commands.
license: MIT
---

# keystat

Read-only-by-default CLI for Valkey and Redis. Mutating commands and blocking commands (`KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`) are blocked unless `--allow-write` is passed. Never invoke bare `keystat` without a subcommand in non-interactive shells (it requires a TTY for the TUI and exits `5`).

## Usage Notes

- **Target instance:** Pass `-u` / `--url <url>`, `-P` / `--profile <profile>`, `-n` / `--db <db>`, `--password-stdin`, or `--aws-iam` (with AWS IAM profile/region options). Saved profiles live in `~/.config/keystat/config.yaml`.
- **Output modes:** Piped/non-TTY stdout defaults to JSON automatically unless `--text` or `--short` (`-s`) is passed. Pass `--json` for indented JSON or `--compact` (`-c`) for token-efficient single-line JSON.
- **JSON top-level shapes:** `streams` and `clients` return JSON arrays (`[]`); `doctor`, `prefixes`, `rdb`, `inspect`, `nodes`, `slowlog`, and `diff` return JSON objects (`{}`).
- **Production safety:** Live prefix scans prefer replicas and pace `SCAN` by RTT, but keep sample limits conservative on busy clusters. For deep offline analysis, run `keystat rdb <file>` on an RDB snapshot instead.

## Subcommands

| Command | When to Use |
|---|---|
| `keystat doctor --text` | Health checks across memory/OOM risk, fragmentation, evictions, persistence, replication lag, cluster slots, and config risks (`--exit-zero` always exits `0`) |
| `keystat prefixes --text` | Sample keyspace prefix counts, types, memory, and TTL buckets |
| `keystat rdb <file> --text` | Analyze an offline RDB dump without touching a live cluster |
| `keystat inspect <key> --text` | Key type, encoding, memory usage, TTL, and redacted value preview |
| `keystat nodes --text` | Cluster topology, primary/replica roles, slot ownership, memory, and health |
| `keystat streams --text` | Stream lengths, consumer groups, pending entries, lag, and `pending_consumers` (`name`, `pending`, `idle_ms`) |
| `keystat slowlog --text` | Recent slowlog entries with durations and redacted command args |
| `keystat clients --text` | Connected client list, idle times, output buffers, and last commands |
| `keystat diff <left> <right> --text` | Compare topology, configs, ACLs, and modules across profile names or URLs; pass `--prefixes` for sampled keyspace prefixes (`--configs-only`, `--acls-only`, `--exit-zero`) |
| `keystat cmd <CMD> [args...]` | Run a read-safe Valkey/Redis command (blocks writes, `KEYS`, `MONITOR`, `DEBUG`) |
| `keystat profile` | List, add, inspect, or manage saved connection profiles |

Exit codes: `0` OK, `1` warning/drift, `2` critical/OOM/server error, `3` connection/TLS/RESP framing, `4` auth/ACL, `5` bad request or write blocked. Do not pass `--allow-write` without explicit user approval.
