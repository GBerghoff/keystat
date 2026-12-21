// Package rdb streams and analyzes Redis and Valkey RDB snapshot files (v6-v12+).
package rdb

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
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
	rdbMagic            = "REDIS"
	valkeyRDBMagic      = "VALKEY"
	minRDBVersion       = 6
	minValkeyRDBVersion = 80
)

// Options configures filtering, grouping, sorting, and time reference for RDB analysis.
type Options struct {
	Pattern        string    // optional glob filter (*, ?) matched against raw key or collapsed pattern
	DB             int       // -1 for all DBs, >= 0 for specific logical DB
	TopN           int       // max prefixes returned (default 50 when <= 0)
	TopKeysN       int       // max individual largest keys returned (default 15 when == 0; < 0 disables)
	SortBy         string    // "mem" (default), "keys", "nottl", "idle"
	IncludeExpired bool      // include keys whose RDB expiry timestamp is already in the past
	Now            time.Time // reference time for expiry checks (defaults to RDB ctime AUX or time.Now())
}

// AnalyzeFile opens the RDB file at path (or os.Stdin when path is "-") and streams its contents into a PrefixReport.
func AnalyzeFile(path string, opts Options) (*model.PrefixReport, error) {
	if path == "-" {
		return Analyze(os.Stdin, "stdin", opts)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("open RDB file %q", path), err)
	}
	defer func() { _ = f.Close() }()
	return Analyze(f, path, opts)
}

// Analyze streams an RDB snapshot (raw or gzip-compressed) from r and aggregates keyspace statistics into a PrefixReport.
func Analyze(r io.Reader, targetName string, opts Options) (*model.PrefixReport, error) {
	if r == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil RDB reader", nil)
	}
	start := time.Now()
	now := opts.Now
	if now.IsZero() {
		now = start
	}

	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, readBufSize)
	}
	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, exitcode.New(exitcode.BadRequest, "invalid gzip RDB stream", err)
		}
		defer func() { _ = gz.Close() }()
		br = bufio.NewReaderSize(gz, readBufSize)
	}

	sr := newStreamReader(br)
	ver, isValkey, err := readHeader(sr)
	if err != nil {
		return nil, err
	}
	sr.isValkeyRDB = isValkey
	sr.isValkey = isValkey

	agg := newAggregator(opts, now)
	agg.rdbVersion = ver
	if isValkey {
		agg.engine = "valkey"
	}

	if err := parseStream(sr, agg); err != nil {
		return nil, err
	}
	return agg.buildReport(targetName, time.Since(start)), nil
}

func readHeader(sr *streamReader) (int, bool, error) {
	var hdr [9]byte
	if err := sr.readFull(hdr[:], "RDB header"); err != nil {
		return 0, false, exitcode.New(exitcode.BadRequest, "invalid RDB file: header too short", err)
	}
	if string(hdr[:5]) == rdbMagic {
		ver, err := parseHeaderVersion(string(hdr[5:9]), minRDBVersion)
		if err != nil {
			return 0, false, err
		}
		return ver, false, nil
	}
	if string(hdr[:6]) == valkeyRDBMagic {
		ver, err := parseHeaderVersion(string(hdr[6:9]), minValkeyRDBVersion)
		if err != nil {
			return 0, false, err
		}
		return ver, true, nil
	}
	return 0, false, exitcode.New(exitcode.BadRequest, "invalid RDB file: missing REDIS or VALKEY magic header", nil)
}

func parseHeaderVersion(verStr string, minVer int) (int, error) {
	for i := 0; i < len(verStr); i++ {
		if verStr[i] < '0' || verStr[i] > '9' {
			return 0, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid RDB version %q", verStr), nil)
		}
	}
	ver, err := strconv.Atoi(verStr)
	if err != nil || ver < minVer {
		return 0, exitcode.New(exitcode.BadRequest, fmt.Sprintf("unsupported RDB version %d (minimum supported is %d)", ver, minVer), err)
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
			return sr.verifyEOFChecksum()
		}
		if op >= opSlotImport {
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
		if agg.engine == "valkey" {
			sr.isValkey = true
		}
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
		_, _, err := sr.skipModule2Value()
		return err
	case opFunctionPreGA:
		return corruptErr("unsupported pre-GA Redis 7.0 function opcode (0xF6)")
	case opFunction2:
		_, _, err := sr.skipString("FUNCTION2 payload")
		return err
	case opSlotImport:
		return skipSlotImport(sr)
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

func skipSlotImport(sr *streamReader) error {
	if _, _, err := sr.skipString("SLOT_IMPORT job name"); err != nil {
		return err
	}
	numRanges, err := sr.readPlainLength("SLOT_IMPORT range count")
	if err != nil {
		return err
	}
	if numRanges > maxSlotImportRanges {
		return corruptErr("SLOT_IMPORT range count %d exceeds maximum %d", numRanges, maxSlotImportRanges)
	}
	for range numRanges {
		if _, err := sr.readPlainLength("SLOT_IMPORT slot"); err != nil {
			return err
		}
		if _, err := sr.readPlainLength("SLOT_IMPORT slot"); err != nil {
			return err
		}
	}
	return nil
}

func handleKeyValue(sr *streamReader, agg *aggregator, ps *parseState, valueType byte) error {
	key, err := sr.readKeyBytes("key")
	if err != nil {
		return err
	}
	redisType, valBytes, elements, err := sr.skipValue(valueType)
	if err != nil {
		return err
	}
	km := keyMeta{
		db:         ps.currentDB,
		rawKey:     key,
		redisType:  redisType,
		memBytes:   keyMemoryBytes(len(key), ps.hasExpire, sr.isValkey, valBytes),
		elements:   elements,
		hasExpire:  ps.hasExpire,
		expireAtMs: ps.expireAtMs,
		hasIdle:    ps.hasIdle,
		idleSec:    ps.idleSec,
	}
	ps.resetKeyMeta()
	agg.recordKey(km)
	return nil
}

func (sr *streamReader) verifyEOFChecksum() error {
	var trailer [8]byte
	_, err := io.ReadFull(sr.br, trailer[:])
	if errors.Is(err, io.EOF) {
		// RDBs before v5 or stripped snapshots omit the trailing 8-byte CRC64.
		return nil
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return exitcode.New(exitcode.BadRequest, "truncated RDB CRC64 checksum trailer", io.ErrUnexpectedEOF)
	}
	if err != nil {
		return wrapReadErr("RDB CRC64 checksum", err)
	}
	expectedCRC := binary.LittleEndian.Uint64(trailer[:])
	if expectedCRC != 0 && expectedCRC != sr.crc.Sum64() {
		return exitcode.New(exitcode.BadRequest, "corrupt RDB file: CRC64 checksum mismatch", nil)
	}
	return nil
}
