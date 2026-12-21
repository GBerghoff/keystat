package client

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
)

const (
	maxXInfoFullCount = 1000
	maxRandCount      = 1000
	maxSlotKeysCount  = 1000
)

var safeSingleWordCommands = map[string]bool{
	"PING":             true,
	"ECHO":             true,
	"INFO":             true,
	"ROLE":             true,
	"DBSIZE":           true,
	"TIME":             true,
	"LASTSAVE":         true,
	"SCAN":             true,
	"TYPE":             true,
	"TTL":              true,
	"PTTL":             true,
	"EXPIRETIME":       true,
	"PEXPIRETIME":      true,
	"EXISTS":           true,
	"GET":              true,
	"MGET":             true,
	"STRLEN":           true,
	"GETRANGE":         true,
	"SUBSTR":           true,
	"BITCOUNT":         true,
	"BITPOS":           true,
	"GETBIT":           true,
	"HLEN":             true,
	"HGET":             true,
	"HMGET":            true,
	"HKEYS":            true,
	"HVALS":            true,
	"HEXISTS":          true,
	"HRANDFIELD":       true,
	"HGETALL":          true,
	"HSCAN":            true,
	"HSTRLEN":          true,
	"HTTL":             true,
	"HPTTL":            true,
	"LLEN":             true,
	"LRANGE":           true,
	"LINDEX":           true,
	"LPOS":             true,
	"SCARD":            true,
	"SISMEMBER":        true,
	"SMISMEMBER":       true,
	"SRANDMEMBER":      true,
	"SMEMBERS":         true,
	"SINTERCARD":       true,
	"SSCAN":            true,
	"ZCARD":            true,
	"ZRANGE":           true,
	"ZREVRANGE":        true,
	"ZRANGEBYSCORE":    true,
	"ZREVRANGEBYSCORE": true,
	"ZRANGEBYLEX":      true,
	"ZSCORE":           true,
	"ZMSCORE":          true,
	"ZRANK":            true,
	"ZREVRANK":         true,
	"ZCOUNT":           true,
	"ZLEXCOUNT":        true,
	"ZRANDMEMBER":      true,
	"ZSCAN":            true,
	"XLEN":             true,
	"XRANGE":           true,
	"XREVRANGE":        true,
	"XPENDING":         true,
	"GEOPOS":           true,
	"GEODIST":          true,
	"GEOHASH":          true,
	"GEOSEARCH":        true,
	"RANDOMKEY":        true,
	"FT._LIST":         true,
	"FT.INFO":          true,
	"FT.SEARCH":        true,
	"FT.AGGREGATE":     true,
	"JSON.GET":         true,
	"JSON.TYPE":        true,
	"JSON.STRLEN":      true,
	"JSON.OBJKEYS":     true,
	"JSON.OBJLEN":      true,
	"JSON.ARRLEN":      true,
}

var safeSubcommands = map[string]map[string]bool{
	"CONFIG": {
		"GET": true,
	},
	"CLIENT": {
		"LIST":    true,
		"INFO":    true,
		"ID":      true,
		"GETNAME": true,
	},
	"ACL": {
		"LIST":    true,
		"WHOAMI":  true,
		"USERS":   true,
		"GETUSER": true,
		"CAT":     true,
	},
	"CLUSTER": {
		"INFO":            true,
		"SHARDS":          true,
		"SLOTS":           true,
		"NODES":           true,
		"KEYSLOT":         true,
		"COUNTKEYSINSLOT": true,
		"GETKEYSINSLOT":   true,
		"MYID":            true,
		"MYSHARDID":       true,
		"LINKS":           true,
		"REPLICAS":        true,
		"SLAVES":          true,
	},
	"MEMORY": {
		"USAGE":  true,
		"STATS":  true,
		"DOCTOR": true,
	},
	"OBJECT": {
		"ENCODING": true,
		"IDLETIME": true,
		"FREQ":     true,
		"REFCOUNT": true,
	},
	"SLOWLOG": {
		"GET": true,
		"LEN": true,
	},
	"LATENCY": {
		"LATEST":    true,
		"HISTORY":   true,
		"DOCTOR":    true,
		"GRAPH":     true,
		"HISTOGRAM": true,
	},
	"XINFO": {
		"STREAM":    true,
		"GROUPS":    true,
		"CONSUMERS": true,
	},
	"SENTINEL": {
		"MASTERS":                 true,
		"MASTER":                  true,
		"REPLICAS":                true,
		"SLAVES":                  true,
		"SENTINELS":               true,
		"CKQUORUM":                true,
		"GET-MASTER-ADDR-BY-NAME": true,
	},
	"COMMAND": {
		"COUNT":   true,
		"INFO":    true,
		"DOCS":    true,
		"LIST":    true,
		"GETKEYS": true,
	},
	"MODULE": {
		"LIST": true,
	},
	"FUNCTION": {
		"LIST":  true,
		"STATS": true,
	},
	"SCRIPT": {
		"EXISTS": true,
	},
	"PUBSUB": {
		"CHANNELS":      true,
		"NUMSUB":        true,
		"NUMPAT":        true,
		"SHARDCHANNELS": true,
		"SHARDNUMSUB":   true,
	},
}

// CheckCommand verifies that args are safe to execute under the configured write policy.
// When allowWrite is false, only allowlisted read-only commands are permitted.
func CheckCommand(args []string, allowWrite bool) error {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return exitcode.New(exitcode.BadRequest, "empty command", nil)
	}
	if allowWrite {
		return nil
	}

	cmd := strings.ToUpper(strings.TrimSpace(args[0]))
	switch cmd {
	case "KEYS":
		return exitcode.New(
			exitcode.BadRequest,
			"KEYS is blocked in read-only mode because it stalls single-threaded Valkey/Redis; use 'keystat prefixes' or 'keystat inspect' (or pass --allow-write)",
			nil,
		)
	case "MONITOR":
		return exitcode.New(
			exitcode.BadRequest,
			"MONITOR is blocked in read-only mode because it degrades production throughput; pass --allow-write to run MONITOR",
			nil,
		)
	case "DEBUG":
		return exitcode.New(
			exitcode.BadRequest,
			"DEBUG is blocked in read-only mode; pass --allow-write to run DEBUG",
			nil,
		)
	case "EVAL_RO", "EVALSHA_RO", "FCALL_RO":
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("%s is blocked in read-only mode because Lua/Function execution can run KEYS or stall the single-threaded event loop; pass --allow-write to run %s", cmd, cmd),
			nil,
		)
	case "SELECT":
		return exitcode.New(
			exitcode.BadRequest,
			"SELECT is blocked on pooled connections; pass -n <db> or a /<db> URL path instead",
			nil,
		)
	case "PFCOUNT":
		return exitcode.New(
			exitcode.BadRequest,
			"PFCOUNT is blocked in read-only mode because Valkey/Redis tags it @write (mutating HLL headers and failing -READONLY on replicas); pass --allow-write to run PFCOUNT",
			nil,
		)
	case "LCS":
		return exitcode.New(
			exitcode.BadRequest,
			"LCS is blocked in read-only mode because O(N*M) dynamic programming can freeze or OOM single-threaded Valkey/Redis on large strings; pass --allow-write to run LCS",
			nil,
		)
	case "DUMP":
		return exitcode.New(
			exitcode.BadRequest,
			"DUMP is blocked in read-only mode because synchronous RDB serialization of large values can stall the main thread; pass --allow-write to run DUMP",
			nil,
		)
	case "SINTER", "SUNION", "SDIFF":
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("%s is blocked in read-only mode because unbounded multi-set joins can stall the event loop and spike memory; use SINTERCARD with LIMIT or pass --allow-write", cmd),
			nil,
		)
	case "XREAD":
		return checkXRead(args)
	}

	if safeSingleWordCommands[cmd] {
		return checkSafeSingleWordArgs(cmd, args)
	}
	if allowedSubs, ok := safeSubcommands[cmd]; ok {
		return checkSubcommand(cmd, args, allowedSubs)
	}

	return exitcode.New(
		exitcode.BadRequest,
		fmt.Sprintf("command %q is not in the read-only [RO] allowlist; check spelling or pass --allow-write to execute mutating/custom commands", redact.SanitizeInline(cmd)),
		nil,
	)
}

func checkSafeSingleWordArgs(cmd string, args []string) error {
	switch cmd {
	case "FT.AGGREGATE":
		for _, a := range args[1:] {
			if strings.EqualFold(strings.TrimSpace(a), "WITHCURSOR") {
				return exitcode.New(
					exitcode.BadRequest,
					"FT.AGGREGATE WITHCURSOR is blocked in read-only mode because it allocates server-side cursor state; omit WITHCURSOR or pass --allow-write",
					nil,
				)
			}
		}
	case "SRANDMEMBER", "HRANDFIELD", "ZRANDMEMBER":
		if len(args) >= 3 {
			n, err := strconv.ParseInt(strings.TrimSpace(args[2]), 10, 64)
			if err != nil || n < -maxRandCount || n > maxRandCount {
				return exitcode.New(
					exitcode.BadRequest,
					fmt.Sprintf("%s count must be between -%d and %d in read-only mode to prevent response amplification; pass --allow-write to override", cmd, maxRandCount, maxRandCount),
					nil,
				)
			}
		}
	}
	return nil
}

func checkXRead(args []string) error {
	for _, arg := range args[1:] {
		if strings.EqualFold(strings.TrimSpace(arg), "BLOCK") {
			return exitcode.New(
				exitcode.BadRequest,
				"XREAD BLOCK is blocked in read-only mode because it holds a server connection open; remove BLOCK or pass --allow-write",
				nil,
			)
		}
	}
	return nil
}

func checkSubcommand(cmd string, args []string, allowed map[string]bool) error {
	if len(args) < 2 {
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("command %q requires a read-only subcommand (or pass --allow-write)", redact.SanitizeInline(cmd)),
			nil,
		)
	}
	sub := strings.ToUpper(strings.TrimSpace(args[1]))
	if cmd == "ACL" && sub == "LOG" {
		if len(args) >= 3 && strings.EqualFold(strings.TrimSpace(args[2]), "RESET") {
			return exitcode.New(
				exitcode.BadRequest,
				"command \"ACL LOG RESET\" is blocked in read-only mode; pass --allow-write to reset the ACL log",
				nil,
			)
		}
		return nil
	}
	if allowed[sub] {
		return checkSafeSubcommandArgs(cmd, sub, args)
	}
	full := redact.SanitizeInline(cmd + " " + sub)
	return exitcode.New(
		exitcode.BadRequest,
		fmt.Sprintf("command %q is blocked in read-only mode; pass --allow-write to run mutating or administrative commands", full),
		nil,
	)
}

func checkSafeSubcommandArgs(cmd, sub string, args []string) error {
	if cmd == "MEMORY" && sub == "USAGE" {
		for i := 3; i+1 < len(args); i++ {
			if strings.EqualFold(strings.TrimSpace(args[i]), "SAMPLES") {
				if n, err := strconv.Atoi(strings.TrimSpace(args[i+1])); err == nil && n == 0 {
					return exitcode.New(
						exitcode.BadRequest,
						"MEMORY USAGE ... SAMPLES 0 is blocked in read-only mode because it walks every element of large collections synchronously; use SAMPLES 5 or pass --allow-write",
						nil,
					)
				}
			}
		}
	}
	if cmd == "XINFO" && sub == "STREAM" {
		return checkXInfoStreamArgs(args)
	}
	if cmd == "CLUSTER" && sub == "GETKEYSINSLOT" {
		return checkClusterGetKeysInSlotArgs(args)
	}
	return nil
}

func checkXInfoStreamArgs(args []string) error {
	if len(args) <= 3 {
		return nil
	}
	hasFull := false
	for i := 3; i < len(args); i++ {
		tok := strings.TrimSpace(args[i])
		if strings.EqualFold(tok, "FULL") {
			hasFull = true
			continue
		}
		if hasFull && strings.EqualFold(tok, "COUNT") {
			if i+1 >= len(args) {
				return exitcode.New(
					exitcode.BadRequest,
					fmt.Sprintf("XINFO STREAM ... FULL COUNT requires a value between 1 and %d in read-only mode (or pass --allow-write)", maxXInfoFullCount),
					nil,
				)
			}
			n, err := strconv.Atoi(strings.TrimSpace(args[i+1]))
			if err != nil || n <= 0 || n > maxXInfoFullCount {
				return exitcode.New(
					exitcode.BadRequest,
					fmt.Sprintf("XINFO STREAM ... FULL COUNT %s is blocked in read-only mode (COUNT 0 dumps the entire stream and all PELs); use COUNT 1..%d or pass --allow-write", redact.SanitizeInline(args[i+1]), maxXInfoFullCount),
					nil,
				)
			}
			i++
		}
	}
	return nil
}

func checkClusterGetKeysInSlotArgs(args []string) error {
	if len(args) < 4 {
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("CLUSTER GETKEYSINSLOT requires <slot> <count> with count between 1 and %d in read-only mode (or pass --allow-write)", maxSlotKeysCount),
			nil,
		)
	}
	n, err := strconv.Atoi(strings.TrimSpace(args[3]))
	if err != nil || n < 1 || n > maxSlotKeysCount {
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("CLUSTER GETKEYSINSLOT count must be between 1 and %d in read-only mode; pass --allow-write to override", maxSlotKeysCount),
			nil,
		)
	}
	return nil
}
