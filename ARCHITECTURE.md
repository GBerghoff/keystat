# Architecture

This document summarizes package boundaries, wire-protocol handling, safety guards, live telemetry collectors, offline RDB streaming, and redaction behavior in `keystat` for contributors and security reviewers.

## 1. Package layout

| Package | Responsibility |
|---|---|
| `cmd/keystat` | Cobra CLI wiring (`doctor`, `stat`, `hotkeys`, `prefixes`, `rdb`, `inspect`, `nodes`, `streams`, `slowlog`, `clients`, `diff`, `cmd`, `profile`, `completion`), positional URL normalization on zero-arg subcommands, positional URL rejection on pattern/RDB commands (`prefixes`, `hotkeys`, `streams`, `rdb`), long-flag hoisting for `cmd`, TTY/pipe output mode selection, and TUI launch hook. |
| `internal/resp` | Zero-dependency RESP2 wire client with a bounded RESP2/RESP3 reply decoder. |
| `internal/client` | Pooled TCP/Unix/TLS/mTLS client, Sentinel and Cluster topology discovery (`topology.go`), CRC16 slot hashing, `MOVED`/`ASK` redirect loop, AWS ElastiCache/MemoryDB SigV4 IAM signer (`iam.go`), `[RO]` command guard (`guard.go`), key inspector (`inspect.go`), live `stat`/`hotkeys` and stream/slowlog/client collectors (`stat.go`, `hotkeys.go`, `collectors.go`), and reply redaction (`reply_redact.go`). |
| `internal/scan` | Replica-preferring, multi-shard RTT-paced live `SCAN` profiler with memory fallback estimation, TTL bucket accounting, top largest key tracking (`--top-keys`), finite-population-corrected key-share error margins, and idle-time reservoir sampling. |
| `internal/rdb` | Streaming RDB v6-v12+ and Valkey 9.0 `VALKEY080` parser supporting `.rdb`, gzip-compressed `.rdb.gz`, and `-` (`stdin`) streams with zero-allocation value skipping, Jones CRC64 trailer verification, bounded LZF decoding, `ctime` snapshot reference clock, 64-bit `jemalloc` memory modeling, packed-encoding element counting, TTL bucket accounting, and top largest key tracking. |
| `internal/doctor` | Live diagnostic collector (`Run`) and zero-RPC snapshot evaluator (`EvaluateSnapshot`) covering cluster state, slot migrations, shard and slot-assignment skew, memory/OOM, fragmentation, persistence, replication lag, client and Pub/Sub subscriber buffers, `PSUBSCRIBE` pattern fanout, slowlog/latency, missing TTLs, and unprotected `default` ACL users. |
| `internal/diff` | Environment comparison across topology, `CONFIG GET` (with `INFO` fallback under `-NOPERM`), order-preserving ACL rules, loaded modules, and optional sampled keyspace prefixes with severity grading (`breaking`, `warning`, `info`) and `partial` reporting when commands are restricted. |
| `internal/redact` | Terminal escape stripping, JSON control escaping, URL/string/config/ACL/command-arg secret redaction, and key pattern collapsing. |
| `internal/config` | YAML profile storage (`~/.config/keystat/config.yaml`), URL parsing (`valkey://`, `valkeys://`, `redis://`, `rediss://`, `valkey-sentinel://`, `redis-sentinel://`, `unix://`, bare `host:port`), env overrides, atomic `0600` symlink-safe saves, and cross-origin credential isolation. |
| `internal/model` | Shared report structs (`PrefixReport`, `PrefixStat`, `BigKey`, `TTLBuckets`, `DBStat`) decoupled from collectors and renderers. |
| `internal/render` | JSON, compact JSON, short, and table renderers (including `stat`, `hotkeys`, TTL buckets, and top largest keys), shared formatting helpers, and JSON syntax highlighting. |
| `internal/ui` | Light/dark adaptive Lip Gloss v2 styles and theme helpers. |
| `internal/tui` | 7-workspace Bubble Tea v2 interactive UI, single-pass 5s polling with live window delta stats, `H` Hot Keys mode in `2:Prefixes`, synchronized split inspector, multi-token filter, sort menu, profile switcher, `keystat` CLI yank menu, and command palette. |
| `internal/exitcode` | Semantic exit code constants (`0`-`5`) and `CodedError` wrapper. |

## 2. Wire protocol and topology discovery

### RESP2 wire client and bounded RESP2/RESP3 reply decoder (`internal/resp`)

`internal/resp` uses only the Go standard library. Commands are written on the wire as RESP2 bulk-string arrays (without `HELLO 3` negotiation), while the reply decoder parses both RESP2 and RESP3 frames (`+`, `-`, `:`, `$`, `*`, `_`, `#`, `,`, `(`, `!`, `=`, `%`, `~`, `>`, and attribute prefix `|`).

To keep untrusted or malformed servers from exhausting memory during decoding:
- `MaxBulkBytes` caps cumulative bulk/verbatim payload bytes per `ReadValue` call at 64 MiB (with scalar header lines capped at 4 KiB and simple strings/errors at 1 MiB).
- `MaxElements` caps cumulative decoded elements per `ReadValue` call across nested arrays, sets, maps, push frames, and attributes at 1,000,000 elements.
- `MaxDepth` caps nested aggregate recursion at 32 levels.
- Slice and buffer allocations start capped (`maxInitSliceCap = 1024`, `maxInitBufCap = 64 KiB`) and grow as bytes arrive rather than trusting a declared length header up front.

### Topology discovery and redirects (`internal/client`)

`DiscoverTopology` (`topology.go`) probes the primary endpoint (`PING` + `INFO`), detects standalone, Sentinel, or Cluster mode, and fans out probes to discovered nodes:
- **Cluster mode:** Runs `CLUSTER INFO`, then queries `CLUSTER SHARDS` first (selecting `tls-port` when TLS is enabled). If `CLUSTER SHARDS` is unavailable or empty, it falls back to `CLUSTER SLOTS`, then merges node IDs, link states, and slot migration/import counts from `CLUSTER NODES`. Unassigned slots are computed against the 16,384-slot space.
- **Standalone / Sentinel:** Parses attached replica endpoints from `INFO` and probes each replica with `READONLY`.
- **Slot hashing:** `HashSlot` implements CRC16-CCITT (polynomial `0x1021`) masked to `0x3fff`, extracting non-empty `{hashtag}` substrings per the cluster specification.
- **Redirects:** `Client.Do` parses `MOVED` and `ASK` RESP error frames, validates peer host/port targets (`validatePeerAddr`, blocking unix-socket cross-endpoint redirects, invalid host/port syntax, and link-local SSRF targets), verifies each peer node's TLS certificate in `dialTransport` against that node's host/IP SAN (unless explicit `--sni` pins an override), caps discovered topology fan-out at `maxTopologyNodes = 512`, and follows up to `maxRedirectHops = 5` redirects.

### AWS ElastiCache and MemoryDB IAM signing (`internal/client/iam.go`)

IAM auth is implemented with Go's standard `crypto/hmac` and `crypto/sha256` packages with no AWS SDK dependency. `ResolveAWSCredentials` reads `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (with optional `AWS_SESSION_TOKEN`), ECS container credentials URIs, or static INI keys in `~/.aws/credentials` and `~/.aws/config`. For AWS SSO or assumed roles, export temporary environment variables first (`eval "$(aws configure export-credentials --profile <name> --format env)"`). The SigV4 signer builds a 900-second presigned `Action=connect` request signed with `AWS4-HMAC-SHA256` for service `elasticache` or `memorydb` (set via `--aws-service` or auto-detected from the endpoint hostname) and authenticates with `AUTH <user> <token>`.

## 3. Production safety model and live collectors

### Client-side `[RO]` command guard (`internal/client/guard.go`)

Every call through `Client.Do`, `Client.DoOnAddr`, and `Client.PipelineOnAddr` passes through `CheckCommand(args, allowWrite)` before any bytes hit the socket. When `allowWrite` is false (the default):
- Only commands in `safeSingleWordCommands` or allowed `(command, subcommand)` pairs in `safeSubcommands` (for example `CONFIG GET`, `CLIENT LIST`, `CLUSTER SHARDS`, `MEMORY USAGE`, `OBJECT FREQ`, `OBJECT IDLETIME`, `SLOWLOG GET`, `XINFO GROUPS`, `ACL LIST`, `SENTINEL MASTERS`) are permitted.
- `KEYS`, `MONITOR`, `DEBUG`, `EVAL_RO`, `EVALSHA_RO`, `FCALL_RO`, `PFCOUNT` (which can mutate HyperLogLog sparse/dense encoding), `LCS`, `DUMP`, `MEMORY MALLOC-STATS`, `MEMORY USAGE ... SAMPLES 0`, `XINFO STREAM ... FULL` without `COUNT`, and bare `COMMAND` return explicit exit code `5` errors citing production stall, amplification, or mutation risk.
- In the TUI, `:ro` calls `Client.DisableWrite()`, while profile switching constructs a new `[RO]` client.
- `InspectKey` enforces a 64 KiB `JSON.GET` size guard before fetching JSON document previews so oversized documents are not pulled wholesale.

Because `[RO]` is an accidental-mutation guardrail enforced in the client rather than a server boundary (and per-key O(N) reads like `HGETALL`/`SMEMBERS` via `keystat cmd` are still possible), production deployments should pair `keystat` with a read-only Valkey/Redis ACL user.

### Live window telemetry and non-blocking hot keys (`internal/client/stat.go`, `internal/client/hotkeys.go`)

- **`CollectLiveStats` (`keystat stat`):** Samples `INFO` counters and warm-connection per-node `PING` round-trip times across `--samples` ticks spaced by `--interval` (measuring on established connections so TCP/TLS handshakes do not skew RTT). Counter deltas separate primary-only `ops_per_sec` from `replica_ops_per_sec` and compute live `hits/s`, `misses/s`, `evicted/s`, `expired/s`, network KB/s, `conns/s`, and `window_hit_rate_pct` alongside `lifetime_hit_rate_pct`. Per-node latency reports `min`/`p50`/`p95`/`p99`/`max` and RFC-style inter-sample RTT jitter, omitting `p95_ms` below 20 samples and `p99_ms` below 100 samples from JSON output.
- **`ProfileHotKeys` (`keystat hotkeys`):** Avoids `MONITOR` completely. Inspects `maxmemory-policy`, scans keys across shards (targeting primaries by default; `--prefer-replica` is opt-in for read-scaled replicas), and pipelines `OBJECT FREQ` when an LFU policy is active or falls back to `OBJECT IDLETIME` active recency when LRU or `noeviction` is configured. Results aggregate both top individual keys and hot collapsed prefixes.

### Replica-preferred, RTT-paced scanning (`internal/scan`)

Live prefix scans divide the target sample quota proportionally across shards by estimated key count (with a per-shard floor of 50 keys, capped by available keys), running at most `maxShardWorkers = 4` shard workers concurrently:
- Targets prefer healthy replicas with `READONLY` enabled when `--prefer-replica` is true (default).
- Each `SCAN` page is deduplicated per shard and inspected via a single pipeline of `TYPE`, `PTTL`, `MEMORY USAGE <key> SAMPLES 5`, and `OBJECT IDLETIME`.
- If `MEMORY USAGE` fails or is denied by ACLs, `applyFallbackMemory` pipelines lightweight length probes (`STRLEN`, `HLEN`, `LLEN`, `SCARD`, `ZCARD`, `XLEN`) and estimates bytes using per-type overhead constants.
- Bidirectional RTT batch pacing compares each pipeline duration against the shard's baseline RTT (floored at 2 ms): when latency spikes (`batchDur > 2.5 * baselineRTT`), the batch size halves (down to `minBatchSize = 16`) and the worker backs off for `min(batchDur, 25ms)`; when latency recovers, the batch size steps back up toward the configured target.
- Sampled prefixes include a finite-population-corrected 95% binomial `key_share_margin_pct` indicating sampling uncertainty relative to total database keys.
- Each sampled key updates six operational TTL expiry buckets (`no_ttl`, `under_5m`, `5m_to_1h`, `1h_to_24h`, `1d_to_7d`, `over_7d`) to expose expiration cliffs, and feeds a bounded top-N heap of largest individual `BigKey` entries (`--top-keys`, default `15`, `0` to disable).
- `--full` scans are hard-capped at `MaxFullScanKeys = 5_000_000`; idle-time percentiles (p50/p95) use a deterministic 512-entry reservoir per prefix (`idleReservoir`).

## 4. Streaming RDB v6-v12+ and Valkey 9 parser (`internal/rdb`)

`Analyze` transparently detects gzip-compressed input (`.rdb.gz` files or piped gzip streams via `-` stdin), validates the 9-byte `REDISxxxx` (minimum version 6) or Valkey 9.0 `VALKEY080` header, wraps the reader in a 64 KiB `bufio.Reader`, streams opcodes and key/value records in a single pass, and verifies the trailing 8-byte Jones CRC64 checksum when present:
- **Memory bound:** Values are never buffered into object graphs. The `aggregator` keeps state proportional to unique collapsed patterns (plus a 512-sample idle reservoir per prefix, six TTL bucket counters, and a bounded `--top-keys` min-heap), keeping heap usage `O(unique patterns + top_keys)` regardless of snapshot size.
- **Zero-allocation payload skipping, element counting, and memory modeling:** `skipValue` walks value structures and discards raw byte spans through reusable scratch buffers (`discardN`), reads packed element counts from `intset`, `ziplist`, `listpack`, and `quicklist2` payloads, and models estimated in-memory allocation size with 64-bit `jemalloc` size-class rounding, `embstr` vs SDS header/alignment rules (`sdsSize`), stream `rax` radix-tree and consumer-group PEL overhead, and Redis/Valkey allocator constants (`dictEntryBytes`, `robjBytes`, etc.).
- **Bounded allocations:** `readBoundedBytes` and LZF decoding enforce `maxLZFUncompressed = 128 MiB` and grow buffers in 64 KiB increments so truncated files declaring huge lengths fail fast without pre-allocating gigabytes.
- **Format coverage and snapshot clock:** Handles opcodes `0xF3`..`0xFF` (including Valkey 9.0 `0xF3` `SLOT_IMPORT`, `SLOT_INFO`, `FUNCTION2`, `MODULE_AUX`, `IDLE`, `FREQ`, `AUX`, `RESIZEDB`, `EXPIRETIME`, `EXPIRETIMEMS`, `SELECTDB`, and Jones CRC64 verification on the 8-byte trailer after `EOF`) and RDB value type tags 0..25 (strings, lists, sets, zsets, zset2, hashes, zipmap/ziplist/intset/listpack blobs, `Quicklist`, `Quicklist2`, `Stream Listpacks` v1-v3, `Module2` with 9-char module type ID decoding such as `ReJSON-RL` and `MBbloom--`, Valkey 9.0 `RDB_TYPE_HASH_2` `0x16`, and Redis 7.4 `HEXPIRE` types `hash_metadata` and `hash_listpack_ex`, including pre-GA tags 22 and 23). When the `AUX "ctime"` field is present, TTL buckets and expired-key filtering evaluate relative to the snapshot's capture timestamp rather than wall-clock time. Legacy module v1 (tag 6) and pre-GA Redis 7.0 function opcode (`0xF6`) return explicit errors.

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

## 6. Output modes and TUI inspection (`internal/render`, `internal/tui`)

- **TTY-aware output selection (`cmd/keystat/runtime.go`):** Non-TTY stdout automatically emits structured JSON (`WriteJSON`); `-c`/`--compact` emits single-line JSON (`WriteJSONCompact`); `-s`/`--short` emits compact multi-line summaries; `--text` forces aligned terminal tables with adaptive dark/light/plain palettes.
- **Single-pass TUI polling & inspection (`internal/tui/`):** Each 5s refresh performs one `DiscoverTopology` call, fetches slowlog/latency/clients concurrently with that topology, caches `CONFIG GET`/`ACL LIST` for 60s, defers stream scans until `4:Streams` is active, evaluates `doctor.EvaluateSnapshot` with zero extra RPCs, cancels in-flight contexts on profile switch/quit, and displays live tick-over-tick window `ops/s` and `win-hit%` deltas. `2:Prefixes` supports `H` Hot Keys mode, `Enter` direct key inspection in `7:Workbench`, and a split inspector with TTL buckets and largest keys.
