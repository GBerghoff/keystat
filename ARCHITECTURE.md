# Architecture

This document summarizes package boundaries, wire-protocol handling, safety guards, offline RDB streaming, and redaction behavior in `keystat` for contributors and security reviewers.

## 1. Package layout

| Package | Responsibility |
|---|---|
| `cmd/keystat` | Cobra CLI wiring, global flag hoisting for `cmd`, TTY/pipe output mode selection, profile commands, shell completions, and TUI launch hook. |
| `internal/resp` | Zero-dependency bounded RESP2/RESP3 encoder and decoder. |
| `internal/client` | Pooled TCP/Unix/TLS/mTLS client, Sentinel resolution, Cluster topology discovery, CRC16 slot hashing, `MOVED`/`ASK` redirect loop, AWS ElastiCache SigV4 IAM signer, `[RO]` command guard, key inspector, stream/slowlog/client collectors, and reply redaction. |
| `internal/scan` | Replica-preferring, multi-shard RTT-paced live `SCAN` profiler with memory fallback estimation and idle-time reservoir sampling. |
| `internal/rdb` | Streaming RDB v6-v12+ parser with zero-allocation value skipping, bounded LZF decoding, and Redis/Valkey allocator memory modeling. |
| `internal/doctor` | Live diagnostic collector and rule engine covering cluster state, slot migrations, shard skew, memory/OOM, fragmentation, persistence, replication lag, client buffers, slowlog/latency, missing TTLs, and unprotected `default` ACL users. |
| `internal/diff` | Environment comparison across topology, `CONFIG GET`, ACL rules, loaded modules, and optional sampled keyspace prefixes with severity grading (`breaking`, `warning`, `info`). |
| `internal/redact` | Terminal escape stripping, JSON control escaping, URL/string/config/ACL/command-arg secret redaction, and key pattern collapsing. |
| `internal/config` | YAML profile storage (`~/.config/keystat/config.yaml`), URL parsing (`valkey://`, `valkeys://`, `redis://`, `rediss://`, `unix://`, bare `host:port`), env overrides, atomic `0600` symlink-safe saves, and cross-origin credential isolation. |
| `internal/model` | Shared report structs (`PrefixReport`, prefix stats, TTL/idle summaries) decoupled from collectors and renderers. |
| `internal/render` | JSON, compact JSON, short, and table renderers plus JSON syntax highlighting. |
| `internal/ui` | Light/dark adaptive Lip Gloss v2 styles and theme helpers. |
| `internal/tui` | 7-workspace Bubble Tea v2 interactive UI, synchronized split inspector, multi-token filter, sort menu, profile switcher, yank menu, command palette, and 5s polling loop. |
| `internal/exitcode` | Semantic exit code constants (`0`-`5`) and `CodedError` wrapper. |

## 2. Wire protocol and topology discovery

### Bounded RESP2/RESP3 codec (`internal/resp`)

`internal/resp` uses only the Go standard library and handles both RESP2 and RESP3 frames (`+`, `-`, `:`, `$`, `*`, `_`, `#`, `,`, `(`, `!`, `=`, `%`, `~`, `>`, and attribute prefix `|`).

To keep untrusted or malformed servers from exhausting memory during decoding:
- `MaxBulkBytes` caps cumulative bulk/verbatim payload bytes per `ReadValue` call at 64 MiB (with scalar header lines capped at 4 KiB and simple strings/errors at 1 MiB).
- `MaxElements` caps cumulative decoded elements per `ReadValue` call across nested arrays, sets, maps, push frames, and attributes at 1,000,000 elements.
- `MaxDepth` caps nested aggregate recursion at 32 levels.
- Slice and buffer allocations start capped (`maxInitSliceCap = 1024`, `maxInitBufCap = 64 KiB`) and grow as bytes arrive rather than trusting a declared length header up front.

### Topology discovery and redirects (`internal/client`)

`DiscoverTopology` probes the primary endpoint (`PING` + `INFO`), detects standalone, Sentinel, or Cluster mode, and fans out probes to discovered nodes:
- **Cluster mode:** Runs `CLUSTER INFO`, then queries `CLUSTER SHARDS` first (selecting `tls-port` when TLS is enabled). If `CLUSTER SHARDS` is unavailable or empty, it falls back to `CLUSTER SLOTS`, then merges node IDs, link states, and slot migration/import counts from `CLUSTER NODES`. Unassigned slots are computed against the 16,384-slot space.
- **Standalone / Sentinel:** Parses attached replica endpoints from `INFO` and probes each replica with `READONLY`.
- **Slot hashing:** `HashSlot` implements CRC16-CCITT (polynomial `0x1021`) masked to `0x3fff`, extracting non-empty `{hashtag}` substrings per the cluster specification.
- **Redirects:** `Client.Do` parses `MOVED` and `ASK` RESP error frames, validates peer host/port targets (`validatePeerAddr`, rejecting unix-socket cross-endpoint redirects, link-local targets, and unpinned DNS hostname TLS redirects from IP endpoints), caps discovered topology fan-out at `maxTopologyNodes = 512`, and follows up to `maxRedirectHops = 5` redirects.

### AWS ElastiCache IAM signing (`internal/client/iam.go`)

IAM auth is implemented with Go's standard `crypto/hmac` and `crypto/sha256` packages with no AWS SDK dependency. `ResolveAWSCredentials` reads `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (plus optional `AWS_SESSION_TOKEN`) or shared INI profiles in `~/.aws/credentials` and `~/.aws/config`. `GenerateElastiCacheIAMToken` constructs a 900-second SigV4 presigned `Action=connect` request signed with `AWS4-HMAC-SHA256` for service `elasticache` and sends it via `AUTH <user> <token>`.

## 3. Production safety model

### Client-side `[RO]` command guard (`internal/client/guard.go`)

Every call through `Client.Do`, `Client.DoOnAddr`, and `Client.PipelineOnAddr` passes through `CheckCommand(args, allowWrite)` before any bytes hit the socket. When `allowWrite` is false (the default):
- Only commands in `safeSingleWordCommands` or allowed `(command, subcommand)` pairs in `safeSubcommands` (for example `CONFIG GET`, `CLIENT LIST`, `CLUSTER SHARDS`, `MEMORY USAGE`, `SLOWLOG GET`, `XINFO GROUPS`, `ACL LIST`, `SENTINEL MASTERS`) are permitted.
- `KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `EVALSHA_RO`, and `FCALL_RO` return explicit exit code `5` errors citing production stall or `KEYS` bypass risk.
- Switching profiles inside the TUI calls `Client.DisableWrite()`, resetting the session to `[RO]`.

Because `[RO]` is an accidental-mutation guardrail enforced in the client rather than a server boundary, production deployments should pair `keystat` with a read-only Valkey/Redis ACL user.

### Replica-preferred, RTT-paced scanning (`internal/scan`)

Live prefix scans divide the target sample quota proportionally across shards by estimated key count (with a per-shard floor of 50 keys, capped by available keys), running at most `maxShardWorkers = 4` shard workers concurrently:
- Targets prefer healthy replicas with `READONLY` enabled when `--prefer-replica` is true (default).
- Each `SCAN` page is deduplicated per shard and inspected via a single pipeline of `TYPE`, `PTTL`, `MEMORY USAGE <key> SAMPLES 5`, and `OBJECT IDLETIME`.
- If `MEMORY USAGE` fails or is denied by ACLs, `applyFallbackMemory` pipelines lightweight length probes (`STRLEN`, `HLEN`, `LLEN`, `SCARD`, `ZCARD`, `XLEN`) and estimates bytes using per-type overhead constants.
- `paceBatch` compares pipeline duration against the shard's baseline RTT (floored at 2 ms). When `batchDur > 2.5 * baselineRTT`, the batch size halves (down to `minBatchSize = 16`) and the worker sleeps `min(batchDur, 25ms)` before the next page.
- `--full` scans are hard-capped at `MaxFullScanKeys = 5_000_000`.
- Idle-time percentiles (p50/p95) use a deterministic 512-entry reservoir per prefix (`idleReservoir`).

## 4. Streaming RDB v6-v12+ parser (`internal/rdb`)

`Analyze` validates the 9-byte `REDISxxxx` header (minimum version 6), wraps the reader in a 64 KiB `bufio.Reader`, and streams opcodes and key/value records in a single pass:
- **Memory bound:** Values are never buffered into object graphs. The `aggregator` keeps state proportional to unique collapsed patterns (plus a 512-sample idle reservoir per prefix), keeping heap usage `O(unique patterns)` regardless of snapshot size.
- **Zero-allocation payload skipping:** `skipValue` walks value structures and discards raw byte spans in 64 KiB chunks via `io.CopyN(io.Discard, ...)`, while tracking estimated in-memory allocation size using SDS header/alignment rules (`sdsSize`) and Redis/Valkey allocator structure constants (`dictEntryBytes`, `robjBytes`, etc.).
- **Bounded allocations:** `readBoundedBytes` and LZF decoding enforce `maxLZFUncompressed = 128 MiB` and grow buffers in 64 KiB increments so truncated files declaring huge lengths fail fast without pre-allocating gigabytes.
- **Format coverage:** Handles opcodes `0xF4`..`0xFF` (including `SLOT_INFO`, `FUNCTION2`, `MODULE_AUX`, `IDLE`, `FREQ`, `AUX`, `RESIZEDB`, `EXPIRETIME`, `EXPIRETIMEMS`, `SELECTDB`, and optional trailing 8-byte CRC64 after `EOF`) and RDB value type tags 0..25 (strings, lists, sets, zsets, zset2, hashes, zipmap/ziplist/intset/listpack blobs, `Quicklist`, `Quicklist2`, `Stream Listpacks` v1-v3, `Module2`, and Redis 7.4 `HEXPIRE` types `hash_metadata` and `hash_listpack_ex`, including pre-GA tags 22 and 23). Legacy module v1 (tag 6) and pre-GA Redis 7.0 function opcode (`0xF6`) return explicit errors.

## 5. Redaction, credential isolation, and terminal sanitization

### Redaction and sanitization (`internal/redact`, `internal/client/reply_redact.go`)

- `SanitizeTerminal` strips ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C0/C1 control characters (preserving `\n` and `\t`), `DEL`, and Unicode BiDi override runes (`U+202A`-`U+202E`, `U+2066`-`U+2069`, `U+200E`, `U+200F`, `U+061C`). Invalid UTF-8 sequences are replaced with `U+FFFD`.
- `SanitizeInline` runs `SanitizeTerminal` and collapses `\r`, `\n`, and `\t` to spaces for single-line logs, errors, and table cells.
- `EscapeJSONControls` escapes `DEL`, C1 controls (`U+0080`-`U+009F`), and BiDi override runes as `\uXXXX` inside serialized JSON output.
- `RedactString` and `RedactURL` mask PEM private keys, Slack/Discord webhook tokens, URL userinfo passwords and sensitive query parameters (including `x-amz-*`), `Authorization` header values, JWTs, and common API key prefixes (`sk-`, `gh*_`, `github_pat_`, `AKIA`, `xox*-`).
- `RedactConfigValue` masks secret `CONFIG GET` parameters (`requirepass`, `masterauth`, `tls-key-file-pass`, `tls-client-key-file-pass`, and keys containing `pass`, `secret`, or `token`).
- `RedactACLRule` masks plaintext and SHA-256 password tokens (`>`, `<`, `#`) in `ACL LIST` rules.
- `RedactCommandArgs` scrubs passwords inside `AUTH`, `HELLO ... AUTH`, `CONFIG SET`, `ACL SETUSER`, and `MIGRATE ... AUTH/AUTH2` command vectors (used for slowlog and command history).
- `client.RedactReply` performs command-aware redaction on `CONFIG GET`, `ACL LIST`, `ACL GETUSER`, and `SLOWLOG GET` replies as well as recursive secret redaction across UTF-8 RESP values.
- `CollapseKeyPattern` splits keys on `:`, `/`, and `|` (preserving cluster `{...}` braces) and replaces dynamic segments with `<jwt>`, `<email>`, `<uuid>`, `<date>`, `<int>`, `<ip>`, `<ulid>`, `<hex>`, or `<token>` (Shannon entropy >= 3.6 with mixed character classes, sparing readable snake_case and kebab-case words).

### Cross-origin credential isolation and config storage (`internal/config`)

When a CLI endpoint flag or `KEYSTAT_URL`/`VALKEY_URL`/`REDIS_URL` environment variable points to a different origin than the implicit `active_profile` (and `-P`/`--profile` was not explicitly passed), `ResolveWithLookup` clears the inherited profile struct so saved credentials, TLS flags, and `--insecure` settings do not leak to another host.

`config.Save` resolves symlinks first, creates the parent directory with `0700`, writes YAML to a temporary file in the same directory, calls `Chmod(0o600)` on non-Windows platforms, and atomically renames the temp file into place.
