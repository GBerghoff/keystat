package client

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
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
	"SINTER":           true,
	"SINTERCARD":       true,
	"SUNION":           true,
	"SDIFF":            true,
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
	"PFCOUNT":          true,
	"XLEN":             true,
	"XRANGE":           true,
	"XREVRANGE":        true,
	"XPENDING":         true,
	"GEOPOS":           true,
	"GEODIST":          true,
	"GEOHASH":          true,
	"GEOSEARCH":        true,
	"DUMP":             true,
	"LCS":              true,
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
		"USAGE":        true,
		"STATS":        true,
		"DOCTOR":       true,
		"MALLOC-STATS": true,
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
		"DUMP":  true,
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
	case "XREAD":
		return checkXRead(args)
	}

	if safeSingleWordCommands[cmd] {
		return nil
	}
	if allowedSubs, ok := safeSubcommands[cmd]; ok {
		return checkSubcommand(cmd, args, allowedSubs)
	}

	return exitcode.New(
		exitcode.BadRequest,
		fmt.Sprintf("command %q is blocked in read-only mode; pass --allow-write to run mutating or administrative commands", redact.SanitizeInline(cmd)),
		nil,
	)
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
		if cmd == "COMMAND" {
			return nil
		}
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
		return nil
	}
	full := redact.SanitizeInline(cmd + " " + sub)
	return exitcode.New(
		exitcode.BadRequest,
		fmt.Sprintf("command %q is blocked in read-only mode; pass --allow-write to run mutating or administrative commands", full),
		nil,
	)
}
