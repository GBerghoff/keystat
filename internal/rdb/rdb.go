// Package rdb streams and analyzes Redis and Valkey RDB snapshot files (v6-v12+).
package rdb

import (
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
)

const (
	rdbMagic      = "REDIS"
	minRDBVersion = 6
)

// Options configures filtering, grouping, sorting, and time reference for RDB analysis.
type Options struct {
	Pattern string    // optional glob filter (*, ?) matched against raw key or collapsed pattern
	DB      int       // -1 for all DBs, >= 0 for specific logical DB
	TopN    int       // max prefixes returned (default 50 when <= 0)
	SortBy  string    // "mem" (default), "keys", "nottl", "idle"
	Now     time.Time // reference time for expiry checks (defaults to time.Now())
}

// AnalyzeFile opens the RDB file at path and streams its contents into a PrefixReport.
func AnalyzeFile(path string, opts Options) (*model.PrefixReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("open RDB file %q", path), err)
	}
	defer func() { _ = f.Close() }()
	return Analyze(f, path, opts)
}

// Analyze streams an RDB snapshot from r and aggregates keyspace statistics into a PrefixReport.
func Analyze(r io.Reader, targetName string, opts Options) (*model.PrefixReport, error) {
	if r == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil RDB reader", nil)
	}
	start := time.Now()
	now := opts.Now
	if now.IsZero() {
		now = start
	}

	sr := newStreamReader(r)
	ver, err := readHeader(sr)
	if err != nil {
		return nil, err
	}

	agg := newAggregator(opts, now)
	agg.rdbVersion = ver

	if err := parseStream(sr, agg); err != nil {
		return nil, err
	}
	return agg.buildReport(targetName, time.Since(start)), nil
}

func readHeader(sr *streamReader) (int, error) {
	var hdr [9]byte
	if err := sr.readFull(hdr[:], "RDB header"); err != nil {
		return 0, exitcode.New(exitcode.BadRequest, "invalid RDB file: header too short", err)
	}
	if string(hdr[:5]) != rdbMagic {
		return 0, exitcode.New(exitcode.BadRequest, "invalid RDB file: missing REDIS magic header", nil)
	}
	verStr := string(hdr[5:9])
	for i := 0; i < len(verStr); i++ {
		if verStr[i] < '0' || verStr[i] > '9' {
			return 0, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid RDB version %q", verStr), nil)
		}
	}
	ver, err := strconv.Atoi(verStr)
	if err != nil || ver < minRDBVersion {
		return 0, exitcode.New(exitcode.BadRequest, fmt.Sprintf("unsupported RDB version %d (minimum supported is %d)", ver, minRDBVersion), err)
	}
	return ver, nil
}

type parseState struct {
	currentDB  int
	hasExpire  bool
	expireAtMs int64
	hasIdle    bool
	idleSec    int64
}

func (ps *parseState) resetKeyMeta() {
	ps.hasExpire = false
	ps.expireAtMs = 0
	ps.hasIdle = false
	ps.idleSec = 0
}

func parseStream(sr *streamReader, agg *aggregator) error {
	var ps parseState
	for {
		op, err := sr.readByte("RDB opcode or value type")
		if err != nil {
			return err
		}
		if op == opEOF {
			// Consume optional trailing 8-byte CRC64 checksum without failing if omitted.
			_, _ = io.CopyN(io.Discard, sr.br, 8)
			return nil
		}
		if op >= opSlotInfo {
			if err := handleOpcode(sr, agg, &ps, op); err != nil {
				return err
			}
			continue
		}
		if err := handleKeyValue(sr, agg, &ps, op); err != nil {
			return err
		}
	}
}

func handleOpcode(sr *streamReader, agg *aggregator, ps *parseState, op byte) error {
	switch op {
	case opAux:
		k, err := sr.readKeyOrAuxString("AUX key")
		if err != nil {
			return err
		}
		v, err := sr.readKeyOrAuxString("AUX value")
		if err != nil {
			return err
		}
		agg.recordAux(k, v)
		return nil
	case opSelectDB:
		dbNum, err := sr.readPlainLength("SELECTDB index")
		if err != nil {
			return err
		}
		if dbNum > math.MaxInt32 {
			return corruptErr("SELECTDB index %d out of range", dbNum)
		}
		ps.currentDB = int(dbNum)
		ps.resetKeyMeta()
		return nil
	case opResizeDB:
		if _, err := sr.readPlainLength("RESIZEDB db_size"); err != nil {
			return err
		}
		_, err := sr.readPlainLength("RESIZEDB expires_size")
		return err
	case opExpireTime:
		sec, err := sr.readUint32LE("EXPIRETIME")
		if err != nil {
			return err
		}
		ps.hasExpire = true
		ps.expireAtMs = int64(sec) * 1000
		return nil
	case opExpireTimeMS:
		ms, err := sr.readUint64LE("EXPIRETIMEMS")
		if err != nil {
			return err
		}
		if ms > math.MaxInt64 {
			return corruptErr("EXPIRETIMEMS timestamp %d overflows int64", ms)
		}
		ps.hasExpire = true
		ps.expireAtMs = int64(ms)
		return nil
	case opFreq:
		_, err := sr.readByte("FREQ")
		return err
	case opIdle:
		idle, err := sr.readPlainLength("IDLE")
		if err != nil {
			return err
		}
		if idle > math.MaxInt64 {
			idle = math.MaxInt64
		}
		ps.hasIdle = true
		ps.idleSec = int64(idle)
		return nil
	case opModuleAux:
		_, err := sr.skipModule2Value()
		return err
	case opFunctionPreGA:
		return corruptErr("unsupported pre-GA Redis 7.0 function opcode (0xF6)")
	case opFunction2:
		_, _, err := sr.skipString("FUNCTION2 payload")
		return err
	case opSlotInfo:
		if _, err := sr.readPlainLength("SLOT_INFO slot_id"); err != nil {
			return err
		}
		if _, err := sr.readPlainLength("SLOT_INFO slot_size"); err != nil {
			return err
		}
		_, err := sr.readPlainLength("SLOT_INFO expires_slot_size")
		return err
	default:
		return corruptErr("unsupported RDB opcode 0x%02x", op)
	}
}

func handleKeyValue(sr *streamReader, agg *aggregator, ps *parseState, valueType byte) error {
	key, err := sr.readKeyOrAuxString("key")
	if err != nil {
		return err
	}
	redisType, valBytes, err := sr.skipValue(valueType)
	if err != nil {
		return err
	}
	km := keyMeta{
		db:         ps.currentDB,
		rawKey:     key,
		redisType:  redisType,
		memBytes:   keyMemoryBytes(len(key), valBytes),
		hasExpire:  ps.hasExpire,
		expireAtMs: ps.expireAtMs,
		hasIdle:    ps.hasIdle,
		idleSec:    ps.idleSec,
	}
	ps.resetKeyMeta()
	agg.recordKey(km)
	return nil
}
