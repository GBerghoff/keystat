package rdb

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

// rdbBuilder constructs synthetic Redis/Valkey RDB binary streams for testing.
type rdbBuilder struct {
	buf bytes.Buffer
}

func newRDBBuilder(version string) *rdbBuilder {
	b := &rdbBuilder{}
	b.buf.WriteString("REDIS")
	b.buf.WriteString(version)
	return b
}

func newValkeyRDBBuilder(version string) *rdbBuilder {
	b := &rdbBuilder{}
	b.buf.WriteString("VALKEY")
	b.buf.WriteString(version)
	return b
}

func (b *rdbBuilder) bytes() []byte {
	return b.buf.Bytes()
}

func (b *rdbBuilder) writeByte(v byte) {
	b.buf.WriteByte(v)
}

func (b *rdbBuilder) writeLen(n uint64) {
	switch {
	case n < 1<<6:
		b.buf.WriteByte(byte(n))
	case n < 1<<14:
		b.buf.WriteByte(len14Bit | byte((n>>8)&0x3F))
		b.buf.WriteByte(byte(n & 0xFF))
	case n <= math.MaxUint32:
		b.buf.WriteByte(len32Bit)
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], uint32(n))
		b.buf.Write(tmp[:])
	default:
		b.buf.WriteByte(len64Bit)
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], n)
		b.buf.Write(tmp[:])
	}
}

func (b *rdbBuilder) writeLen32(n uint32) {
	b.buf.WriteByte(len32Bit)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], n)
	b.buf.Write(tmp[:])
}

func (b *rdbBuilder) writeLen64(n uint64) {
	b.buf.WriteByte(len64Bit)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], n)
	b.buf.Write(tmp[:])
}

func (b *rdbBuilder) writeString(s string) {
	b.writeLen(uint64(len(s)))
	b.buf.WriteString(s)
}

func (b *rdbBuilder) writeInt8String(v int8) {
	b.buf.WriteByte(lenEncVal | encInt8)
	_ = binary.Write(&b.buf, binary.LittleEndian, v)
}

func (b *rdbBuilder) writeInt16String(v int16) {
	b.buf.WriteByte(lenEncVal | encInt16)
	_ = binary.Write(&b.buf, binary.LittleEndian, v)
}

func (b *rdbBuilder) writeInt32String(v int32) {
	b.buf.WriteByte(lenEncVal | encInt32)
	_ = binary.Write(&b.buf, binary.LittleEndian, v)
}

func unixSecUint32(t *testing.T, ts time.Time) uint32 {
	t.Helper()
	sec := ts.Unix()
	if sec >= 0 && sec <= math.MaxUint32 {
		return uint32(sec)
	}
	t.Fatalf("unix timestamp %d out of uint32 range", sec)
	return 0
}

func (b *rdbBuilder) writeLZFString(compressed []byte, uncompressedLen uint64) {
	b.buf.WriteByte(lenEncVal | encLZF)
	b.writeLen(uint64(len(compressed)))
	b.writeLen(uncompressedLen)
	b.buf.Write(compressed)
}

func (b *rdbBuilder) writeAux(k, v string) {
	b.buf.WriteByte(opAux)
	b.writeString(k)
	b.writeString(v)
}

func (b *rdbBuilder) writeSelectDB(db uint64) {
	b.buf.WriteByte(opSelectDB)
	b.writeLen(db)
}

func (b *rdbBuilder) writeResizeDB(dbSize, expSize uint64) {
	b.buf.WriteByte(opResizeDB)
	b.writeLen(dbSize)
	b.writeLen(expSize)
}

func (b *rdbBuilder) writeSlotInfo(slotID, slotSize, expSize uint64) {
	b.buf.WriteByte(opSlotInfo)
	b.writeLen(slotID)
	b.writeLen(slotSize)
	b.writeLen(expSize)
}

func (b *rdbBuilder) writeSlotImport(jobName string, ranges [][2]uint64) {
	b.buf.WriteByte(opSlotImport)
	b.writeString(jobName)
	b.writeLen(uint64(len(ranges)))
	for _, r := range ranges {
		b.writeLen(r[0])
		b.writeLen(r[1])
	}
}

func (b *rdbBuilder) writeFunction2(code string) {
	b.buf.WriteByte(opFunction2)
	b.writeString(code)
}

func (b *rdbBuilder) writeModuleAux(moduleID uint64, when uint64, strPayload string) {
	b.buf.WriteByte(opModuleAux)
	b.writeLen(moduleID)
	b.writeLen(moduleOpUInt)
	b.writeLen(when)
	b.writeLen(moduleOpString)
	b.writeString(strPayload)
	b.writeLen(moduleOpEOF)
}

func (b *rdbBuilder) writeExpireSec(sec uint32) {
	b.buf.WriteByte(opExpireTime)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], sec)
	b.buf.Write(tmp[:])
}

func (b *rdbBuilder) writeExpireMS(ms uint64) {
	b.buf.WriteByte(opExpireTimeMS)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], ms)
	b.buf.Write(tmp[:])
}

func (b *rdbBuilder) writeIdle(sec uint64) {
	b.buf.WriteByte(opIdle)
	b.writeLen(sec)
}

func (b *rdbBuilder) writeFreq(freq byte) {
	b.buf.WriteByte(opFreq)
	b.buf.WriteByte(freq)
}

func (b *rdbBuilder) writeEOF() {
	b.buf.WriteByte(opEOF)
	b.buf.Write(make([]byte, 8))
}

func (b *rdbBuilder) writeEOFWithCRC() {
	b.buf.WriteByte(opEOF)
	sum := jonesCRC64Sum(b.buf.Bytes())
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], sum)
	b.buf.Write(tmp[:])
}

func (b *rdbBuilder) writeKVString(key, val string) {
	b.buf.WriteByte(typeString)
	b.writeString(key)
	b.writeString(val)
}

// compressLZFSimple produces a valid LZF stream with literals, short back-refs,
// overlapping RLE back-refs, and extended back-refs (length >= 9).
func compressLZFSimple(data []byte) []byte {
	var out []byte
	i := 0
	for i < len(data) {
		// Look for a repeat run of the previous byte for concise valid LZF back-refs.
		if i > 0 && data[i] == data[i-1] {
			run := 1
			for i+run < len(data) && data[i+run] == data[i-1] && run < 264 {
				run++
			}
			if run >= 3 {
				if run < 9 {
					out = append(out, byte((run-2)<<5), 0)
				} else {
					out = append(out, byte(7<<5), byte(run-9), 0)
				}
				i += run
				continue
			}
		}
		// Emit literal run up to 32 bytes (stopping early if a repeat run begins).
		litStart := i
		i++
		for i < len(data) && i-litStart < 32 {
			if i+2 < len(data) && data[i] == data[i-1] && data[i+1] == data[i] && data[i+2] == data[i] {
				break
			}
			i++
		}
		lit := data[litStart:i]
		litHdr := len(lit) - 1
		if litHdr >= 0 && litHdr <= 0x1F {
			out = append(out, byte(litHdr))
		}
		out = append(out, lit...)
	}
	return out
}

func TestHeaderValidation(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "too_short", data: []byte("REDIS00")},
		{name: "wrong_magic", data: []byte("NOTRD0011\xff")},
		{name: "non_digit_version", data: []byte("REDIS00a1\xff")},
		{name: "version_5_too_old", data: []byte("REDIS0005\xff")},
		{name: "version_0", data: []byte("REDIS0000\xff")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Analyze(bytes.NewReader(tc.data), "bad.rdb", Options{DB: -1})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if code := exitcode.CodeOf(err); code != exitcode.BadRequest {
				t.Fatalf("expected BadRequest (%d), got %d: %v", exitcode.BadRequest, code, err)
			}
		})
	}

	if _, err := Analyze(nil, "nil.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil reader, got %v", err)
	}

	for _, ver := range []struct {
		str string
		num int
	}{
		{"0006", 6},
		{"0009", 9},
		{"0011", 11},
		{"0012", 12},
		{"0013", 13},
	} {
		b := newRDBBuilder(ver.str)
		b.writeEOF()
		rep, err := Analyze(bytes.NewReader(b.bytes()), "v"+ver.str+".rdb", Options{DB: -1})
		if err != nil {
			t.Fatalf("version %s failed: %v", ver.str, err)
		}
		if rep.RDBVersion != ver.num || !rep.Exact || rep.Source != "rdb" || rep.Engine != "redis" {
			t.Fatalf("unexpected report header metadata for %s: %+v", ver.str, rep)
		}
	}
}

func TestEngineDetectionAndOpcodes(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	// Valkey 8.1 RDB v12 with both redis-ver and valkey-ver, SLOT_INFO, FUNCTION2, MODULE_AUX, FREQ, IDLE.
	b := newRDBBuilder("0012")
	b.writeAux("redis-ver", "7.2.4")
	b.writeAux("valkey-ver", "8.1.0")
	b.writeAux("ctime", "1700000000")
	b.writeAux("used-mem", "4096")
	b.writeModuleAux(123456789, 1, "aux-state")
	b.writeFunction2("#!lua name=mylib\nredis.register_function('f', function() return 1 end)")
	b.writeSelectDB(0)
	b.writeResizeDB(2, 1)
	b.writeSlotInfo(1024, 2, 1)

	b.writeFreq(42)
	b.writeExpireMS(uint64(now.Add(120 * time.Second).UnixMilli()))
	b.writeIdle(300)
	b.writeKVString("sess:1001", "payload-a")

	b.writeExpireSec(unixSecUint32(t, now.Add(600*time.Second)))
	b.writeIdle(900)
	b.writeKVString("sess:1002", "payload-b")
	b.writeEOF()

	rep, err := Analyze(bufio.NewReader(bytes.NewReader(b.bytes())), "valkey.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze valkey v12 failed: %v", err)
	}
	if rep.Engine != "valkey" || rep.Version != "8.1.0" || rep.RDBVersion != 12 {
		t.Fatalf("unexpected engine/version: engine=%q version=%q rdb=%d", rep.Engine, rep.Version, rep.RDBVersion)
	}
	if rep.TotalDBKeys != 2 || rep.SampledKeys != 2 || rep.NoTTLKeys != 0 {
		t.Fatalf("unexpected totals: %+v", rep)
	}
	if len(rep.Prefixes) != 1 {
		t.Fatalf("expected 1 prefix, got %d", len(rep.Prefixes))
	}
	p := rep.Prefixes[0]
	if p.Pattern != "sess:<int>" || p.ExpiringSoonKeys != 1 || p.AvgTTLSeconds != 360 {
		t.Fatalf("unexpected prefix stats: %+v", p)
	}
	if p.IdleP50Seconds != 300 || p.IdleP95Seconds != 900 {
		t.Fatalf("unexpected idle percentiles: p50=%d p95=%d", p.IdleP50Seconds, p.IdleP95Seconds)
	}

	// Verify valkey-ver wins even if redis-ver appears AFTER valkey-ver.
	b2 := newRDBBuilder("0011")
	b2.writeAux("valkey-ver", "9.0.0")
	b2.writeAux("redis-ver", "7.2.4")
	b2.writeEOF()
	rep2, err := Analyze(bytes.NewReader(b2.bytes()), "valkey9.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze valkey9 failed: %v", err)
	}
	if rep2.Engine != "valkey" || rep2.Version != "9.0.0" {
		t.Fatalf("expected valkey 9.0.0, got %s %s", rep2.Engine, rep2.Version)
	}

	// Verify FUNCTION_PRE_GA (0xF6) returns BadRequest cleanly.
	b3 := newRDBBuilder("0010")
	b3.writeByte(opFunctionPreGA)
	b3.writeEOF()
	if _, err := Analyze(bytes.NewReader(b3.bytes()), "prega.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for FUNCTION_PRE_GA, got %v", err)
	}
}

func TestAllValueTypes(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeAux("redis-ver", "7.4.0")
	b.writeSelectDB(0)
	b.writeResizeDB(22, 0)

	// 0: String (raw + int8 + int16 + int32 + LZF)
	b.writeKVString("t:str:raw", "hello")
	b.writeByte(typeString)
	b.writeString("t:str:i8")
	b.writeInt8String(-42)
	b.writeByte(typeString)
	b.writeString("t:str:i16")
	b.writeInt16String(-12345)
	b.writeByte(typeString)
	b.writeString("t:str:i32")
	b.writeInt32String(-1000000)

	rawVal := bytes.Repeat([]byte("A"), 200)
	b.writeByte(typeString)
	b.writeString("t:str:lzf")
	b.writeLZFString(compressLZFSimple(rawVal), uint64(len(rawVal)))

	// 1: List
	b.writeByte(typeList)
	b.writeString("t:list:v1")
	b.writeLen(2)
	b.writeString("a")
	b.writeString("b")

	// 2: Set
	b.writeByte(typeSet)
	b.writeString("t:set:v1")
	b.writeLen(2)
	b.writeString("m1")
	b.writeString("m2")

	// 3: ZSet v1 (normal ASCII float, NaN=253, +Inf=254, -Inf=255)
	b.writeByte(typeZSet)
	b.writeString("t:zset:v1")
	b.writeLen(4)
	b.writeString("z1")
	b.writeByte(4)
	b.buf.WriteString("1.25")
	b.writeString("z2")
	b.writeByte(253)
	b.writeString("z3")
	b.writeByte(254)
	b.writeString("z4")
	b.writeByte(255)

	// 4: Hash
	b.writeByte(typeHash)
	b.writeString("t:hash:v1")
	b.writeLen(1)
	b.writeString("f1")
	b.writeString("v1")

	// 5: ZSet2 (8B IEEE-754 LE)
	b.writeByte(typeZSet2)
	b.writeString("t:zset:v2")
	b.writeLen(1)
	b.writeString("zm")
	var f64 [8]byte
	binary.LittleEndian.PutUint64(f64[:], math.Float64bits(3.14159))
	b.buf.Write(f64[:])

	// 7: Module2 (SINT, UINT, FLOAT, DOUBLE, STRING, EOF)
	b.writeByte(typeModule2)
	b.writeString("t:mod:v2")
	b.writeLen(99999) // moduleID
	b.writeLen(moduleOpSInt)
	b.writeLen(7)
	b.writeLen(moduleOpUInt)
	b.writeLen(42)
	b.writeLen(moduleOpFloat)
	b.buf.Write(make([]byte, 4))
	b.writeLen(moduleOpDouble)
	b.buf.Write(make([]byte, 8))
	b.writeLen(moduleOpString)
	b.writeString("mod-str")
	b.writeLen(moduleOpEOF)

	// 9..13, 16, 17, 20: Packed blob types
	packedTypes := []struct {
		typ byte
		key string
	}{
		{typeHashZipmap, "t:hash:zipmap"},
		{typeListZiplist, "t:list:ziplist"},
		{typeSetIntset, "t:set:intset"},
		{typeZSetZiplist, "t:zset:ziplist"},
		{typeHashZiplist, "t:hash:ziplist"},
		{typeHashListpack, "t:hash:listpack"},
		{typeZSetListpack, "t:zset:listpack"},
		{typeSetListpack, "t:set:listpack"},
	}
	for _, pt := range packedTypes {
		b.writeByte(pt.typ)
		b.writeString(pt.key)
		b.writeString("packed-blob-data")
	}

	// 14: List-Quicklist v1
	b.writeByte(typeListQuicklist)
	b.writeString("t:list:ql1")
	b.writeLen(2)
	b.writeString("zl1")
	b.writeString("zl2")

	// 18: List-Quicklist2 (PLAIN=1 and PACKED=2)
	b.writeByte(typeListQuicklist2)
	b.writeString("t:list:ql2")
	b.writeLen(2)
	b.writeLen(quicklistContainerPlain)
	b.writeString("plain-node")
	b.writeLen(quicklistContainerPacked)
	b.writeString("packed-node")

	// 15, 19, 21: Stream-Listpacks v1, v2, v3
	writeStream := func(typ byte, version int, key string) {
		b.writeByte(typ)
		b.writeString(key)
		// 1 listpack entry
		b.writeLen(1)
		b.writeString("0123456789abcdef") // 16-byte master ID
		b.writeString("listpack-blob")
		// metadata: length, lastIDMs, lastIDSeq
		b.writeLen(10)
		b.writeLen(1700000000000)
		b.writeLen(1)
		if version >= 2 {
			// firstIDMs, firstIDSeq, maxDeletedIDMs, maxDeletedIDSeq, entriesAdded
			b.writeLen(1700000000000)
			b.writeLen(0)
			b.writeLen(0)
			b.writeLen(0)
			b.writeLen(10)
		}
		// 1 consumer group
		b.writeLen(1)
		b.writeString("cg1")
		b.writeLen(1700000000000) // lastIDMs
		b.writeLen(1)             // lastIDSeq
		if version >= 2 {
			b.writeLen(5) // entriesRead
		}
		// 1 global PEL entry: 16B raw ID + 8B LE deliveryTime + deliveryCount len
		b.writeLen(1)
		b.buf.Write(make([]byte, 16))
		b.buf.Write(make([]byte, 8))
		b.writeLen(2)
		// 1 consumer: name + seenTime (8B) [+ activeTime (8B) in v3] + 1 PEL ID (16B)
		b.writeLen(1)
		b.writeString("consumer-a")
		b.buf.Write(make([]byte, 8))
		if version >= 3 {
			b.buf.Write(make([]byte, 8))
		}
		b.writeLen(1)
		b.buf.Write(make([]byte, 16))
	}
	writeStream(typeStreamListpacks, 1, "t:stream:v1")
	writeStream(typeStreamListpacks2, 2, "t:stream:v2")
	writeStream(typeStreamListpacks3, 3, "t:stream:v3")

	// 22 & 24: Hash-Metadata (pre-GA has no min_expire; GA has 8B LE min_expire)
	for _, hm := range []struct {
		typ          byte
		key          string
		hasMinExpire bool
	}{
		{typeHashMetadataPreGA, "t:hash:meta22", false},
		{typeHashMetadata, "t:hash:meta24", true},
	} {
		b.writeByte(hm.typ)
		b.writeString(hm.key)
		if hm.hasMinExpire {
			b.buf.Write(make([]byte, 8)) // min_expire
		}
		b.writeLen(2)
		b.writeLen(0) // no field ttl
		b.writeString("f1")
		b.writeString("v1")
		b.writeLen(5000) // ttl
		b.writeString("f2")
		b.writeString("v2")
	}

	// 23 & 25: Hash-Listpack-Ex (pre-GA has no min_expire; GA has 8B LE min_expire)
	for _, hx := range []struct {
		typ          byte
		key          string
		hasMinExpire bool
	}{
		{typeHashListpackExPreGA, "t:hash:lpex23", false},
		{typeHashListpackEx, "t:hash:lpex25", true},
	} {
		b.writeByte(hx.typ)
		b.writeString(hx.key)
		if hx.hasMinExpire {
			b.buf.Write(make([]byte, 8)) // min_expire
		}
		b.writeString("listpack-ex-blob")
	}

	b.writeEOF()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "all_types.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze all value types failed: %v", err)
	}
	if rep.Engine != "redis" || rep.Version != "7.4.0" {
		t.Fatalf("unexpected engine/version: %s %s", rep.Engine, rep.Version)
	}
	wantTypes := map[string]int{
		"string": 5,
		"list":   4,
		"set":    3,
		"zset":   4,
		"hash":   8,
		"stream": 3,
		"module": 1,
	}
	for k, want := range wantTypes {
		if got := rep.TypeCounts[k]; got != want {
			t.Errorf("TypeCounts[%q] = %d, want %d", k, got, want)
		}
	}
	if rep.TotalDBKeys != 28 || rep.SampledKeys != 28 {
		t.Fatalf("TotalDBKeys=%d SampledKeys=%d, want 28", rep.TotalDBKeys, rep.SampledKeys)
	}
	if rep.EstTotalBytes <= 0 {
		t.Fatalf("expected positive EstTotalBytes, got %d", rep.EstTotalBytes)
	}
}

func TestLengthAndStringEncodingsAndLZF(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)

	// Key encoded as int8, int16, int32, and LZF (exercises readString for all special encodings).
	b.writeByte(typeString)
	b.writeInt8String(-5)
	b.writeString("v1")

	b.writeByte(typeString)
	b.writeInt16String(-3000)
	b.writeString("v2")

	b.writeByte(typeString)
	b.writeInt32String(-100000)
	b.writeString("v3")

	// LZF key exercising literals + short back-ref + extended back-ref (length >= 9).
	lzfKey := "prefix:" + strings.Repeat("x", 40) + ":abc:" + strings.Repeat("y", 4)
	b.writeByte(typeString)
	b.writeLZFString(compressLZFSimple([]byte(lzfKey)), uint64(len(lzfKey)))
	b.writeString("v4")

	// 14-bit length key + >64KB value to exercise multi-chunk readBoundedBytes & discardN.
	longKey := "big:" + strings.Repeat("k", 70*1024)
	b.writeByte(typeString)
	if n := len(longKey); n >= 0 && n <= math.MaxInt32 {
		b.writeLen32(uint32(n))
	} else {
		t.Fatalf("longKey too large: %d", n)
	}
	b.buf.WriteString(longKey)
	b.writeLen64(uint64(80 * 1024))
	b.buf.Write(make([]byte, 80*1024))

	// 14-bit length key (length 200)
	k14 := "k14:" + strings.Repeat("a", 196)
	b.writeKVString(k14, "val14")

	b.writeEOF()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "enc.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze encodings failed: %v", err)
	}
	if rep.TotalDBKeys != 6 {
		t.Fatalf("got %d keys, want 6", rep.TotalDBKeys)
	}
}

func TestDecompressLZFEdgeCases(t *testing.T) {
	// Empty valid input.
	out, err := decompressLZF(nil, 0)
	if err != nil || len(out) != 0 {
		t.Fatalf("empty LZF failed: out=%v err=%v", out, err)
	}

	// Overlapping RLE + extended back-reference round-trip.
	src := []byte("hello!" + strings.Repeat("z", 300) + "world" + strings.Repeat("ab", 20))
	comp := compressLZFSimple(src)
	got, err := decompressLZF(comp, len(src))
	if err != nil {
		t.Fatalf("decompressLZF round-trip failed: %v", err)
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("decompressed mismatch: len %d vs %d", len(got), len(src))
	}

	// Corrupt cases.
	badCases := []struct {
		name string
		in   []byte
		ulen int
	}{
		{"negative_ulen", nil, -1},
		{"exceeds_cap", []byte{0, 'a'}, maxLZFUncompressed + 1},
		{"nonzero_in_for_zero_ulen", []byte{0}, 0},
		{"truncated_literal", []byte{5, 'a', 'b'}, 6},
		{"literal_overflow_ulen", []byte{3, 'a', 'b', 'c', 'd'}, 2},
		{"truncated_ext_ref", []byte{0, 'a', 7 << 5}, 10},
		{"truncated_ref_offset", []byte{0, 'a', 1 << 5}, 10},
		{"ref_before_start", []byte{0, 'a', 1 << 5, 5}, 10},
		{"ref_overflow_ulen", []byte{0, 'a', 2 << 5, 0}, 3},
		{"length_mismatch", []byte{0, 'a'}, 5},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decompressLZF(tc.in, tc.ulen); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// LZF bomb in RDB stream (> maxSkippedStringBytes) must be rejected without OOM.
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	b.writeByte(typeString)
	b.writeString("bomb")
	b.writeByte(lenEncVal | encLZF)
	b.writeLen(4)                           // clen
	b.writeLen(maxSkippedStringBytes + 100) // ulen exceeds 1 TiB skip cap
	b.buf.Write([]byte{0, 0, 0, 0})
	b.writeEOF()
	if _, err := Analyze(bytes.NewReader(b.bytes()), "bomb.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for LZF bomb, got %v", err)
	}
}

func TestExpiredKeysFilteringSortingAndPIISafety(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")

	// DB 0
	b.writeSelectDB(0)
	// Expired keys (ms and sec)
	b.writeExpireMS(uint64(now.Add(-5 * time.Second).UnixMilli()))
	b.writeKVString("expired:1", "gone")
	b.writeExpireSec(unixSecUint32(t, now)) // exact boundary <= nowMs is expired
	b.writeKVString("expired:2", "gone")

	// Active keys with PII/JWT/UUID/high-entropy/API key tokens
	b.writeIdle(120)
	b.writeKVString("sess:550e8400-e29b-41d4-a716-446655440000", strings.Repeat("x", 500))
	b.writeIdle(240)
	b.writeKVString("sess:660e8400-e29b-41d4-a716-446655440001", "small")

	b.writeIdle(50)
	b.writeKVString("user:alice@example.com:profile", "bio")

	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456"
	b.writeIdle(10)
	b.writeKVString("auth:"+jwt, "tok")

	b.writeKVString("static:sk-abcdef1234567890ABCD", "secret-val")

	// DB 1
	b.writeSelectDB(1)
	b.writeExpireMS(uint64(now.Add(60 * time.Second).UnixMilli()))
	b.writeIdle(5000)
	b.writeKVString("cache:item:1", "c1")
	b.writeExpireMS(uint64(now.Add(180 * time.Second).UnixMilli()))
	b.writeIdle(1000)
	b.writeKVString("cache:item:2", "c2")
	b.writeIdle(2000)
	b.writeKVString("cache:item:3", "c3")

	b.writeEOF()
	raw := b.bytes()

	t.Run("all DBs default sort mem and PII safety", func(t *testing.T) {
		rep, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, Now: now})
		if err != nil {
			t.Fatalf("Analyze failed: %v", err)
		}
		if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "skipped 2 already-expired keys") {
			t.Fatalf("expected expired warning, got %v", rep.Warnings)
		}
		if len(rep.Databases) != 2 || rep.Databases[0].DB != 0 || rep.Databases[1].DB != 1 {
			t.Fatalf("unexpected Databases: %+v", rep.Databases)
		}
		if rep.TotalDBKeys != 8 || rep.SampledKeys != 8 {
			t.Fatalf("expected 8 active keys, got total=%d sampled=%d", rep.TotalDBKeys, rep.SampledKeys)
		}
		for _, p := range rep.Prefixes {
			if strings.Contains(p.ExampleKey, "550e8400") ||
				strings.Contains(p.ExampleKey, "alice@example.com") ||
				strings.Contains(p.ExampleKey, "eyJhbGci") ||
				strings.Contains(p.ExampleKey, "sk-abcdef1234567890ABCD") {
				t.Errorf("ExampleKey leaked sensitive token: %q (pattern %q)", p.ExampleKey, p.Pattern)
			}
		}
	})

	t.Run("sort by keys with TopN cap", func(t *testing.T) {
		repKeys, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "keys", TopN: 2, Now: now})
		if err != nil {
			t.Fatalf("Analyze sort keys failed: %v", err)
		}
		if len(repKeys.Prefixes) != 2 || repKeys.Prefixes[0].Pattern != "cache:item:<int>" {
			t.Fatalf("unexpected sort=keys result: %+v", repKeys.Prefixes)
		}
	})

	t.Run("sort by nottl", func(t *testing.T) {
		repNoTTL, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "nottl", Now: now})
		if err != nil {
			t.Fatalf("Analyze sort nottl failed: %v", err)
		}
		if repNoTTL.Prefixes[0].Pattern != "sess:<uuid>" || repNoTTL.Prefixes[0].NoTTLKeys != 2 {
			t.Fatalf("unexpected sort=nottl first prefix: %+v", repNoTTL.Prefixes[0])
		}
	})

	t.Run("sort by idle", func(t *testing.T) {
		repIdle, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "idle", Now: now})
		if err != nil {
			t.Fatalf("Analyze sort idle failed: %v", err)
		}
		if repIdle.Prefixes[0].Pattern != "cache:item:<int>" || repIdle.Prefixes[0].IdleP95Seconds != 5000 || repIdle.Prefixes[0].IdleP50Seconds != 2000 {
			t.Fatalf("unexpected sort=idle first prefix: %+v", repIdle.Prefixes[0])
		}
	})

	t.Run("filter by DB index", func(t *testing.T) {
		repDB1, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: 1, Now: now})
		if err != nil {
			t.Fatalf("Analyze DB=1 failed: %v", err)
		}
		if len(repDB1.Databases) != 1 || repDB1.Databases[0].DB != 1 || repDB1.TotalDBKeys != 3 {
			t.Fatalf("unexpected DB=1 report: %+v", repDB1)
		}
	})

	t.Run("filter by glob matching raw key or collapsed pattern", func(t *testing.T) {
		repPat, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, Pattern: "sess:<u?id>", Now: now})
		if err != nil {
			t.Fatalf("Analyze Pattern failed: %v", err)
		}
		if repPat.SampledKeys != 2 || repPat.TotalDBKeys != 8 || len(repPat.Prefixes) != 1 || repPat.Pattern != "sess:<u?id>" {
			t.Fatalf("unexpected Pattern report: sampled=%d total=%d prefixes=%d pattern=%q", repPat.SampledKeys, repPat.TotalDBKeys, len(repPat.Prefixes), repPat.Pattern)
		}
	})
}

func TestIdleReservoirSamplingBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	for i := 1; i <= 1000; i++ {
		b.writeIdle(uint64(i))
		b.writeKVString("item:"+string(rune('0'+(i%10)))+":"+strings.Repeat("a", 0), "v")
	}
	// Put 700 keys under a single collapsed pattern to exceed maxIdleSamples (512).
	for i := 1; i <= 700; i++ {
		b.writeIdle(uint64(i * 10))
		b.writeKVString("bulk:"+strconvItoa(i), "v")
	}
	b.writeEOF()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "reservoir.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze reservoir failed: %v", err)
	}
	var bulkFound bool
	for _, p := range rep.Prefixes {
		if p.Pattern == "bulk:<int>" {
			bulkFound = true
			if p.IdleP50Seconds <= 0 || p.IdleP95Seconds < p.IdleP50Seconds {
				t.Fatalf("invalid reservoir percentiles: p50=%d p95=%d", p.IdleP50Seconds, p.IdleP95Seconds)
			}
		}
	}
	if !bulkFound {
		t.Fatalf("bulk:<int> prefix not found")
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestAnalyzeFile(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "dump.rdb")

	b := newRDBBuilder("0011")
	b.writeAux("redis-ver", "7.2.0")
	b.writeSelectDB(0)
	b.writeExpireMS(uint64(time.Unix(1_700_000_000, 0).Add(-1 * time.Second).UnixMilli()))
	b.writeKVString("old:1", "x")
	b.writeKVString("live:1", "hello")
	b.writeEOF()

	if err := os.WriteFile(path, b.bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	rep, err := AnalyzeFile(path, Options{DB: -1, Now: time.Unix(1_700_000_000, 0)})
	if err != nil {
		t.Fatalf("AnalyzeFile failed: %v", err)
	}
	if rep.SampledKeys != 1 || rep.Target != path {
		t.Fatalf("unexpected AnalyzeFile report: %+v", rep)
	}
	if len(rep.Warnings) != 1 || rep.Warnings[0] != "skipped 1 already-expired key" {
		t.Fatalf("unexpected singular warning: %v", rep.Warnings)
	}

	// Missing file returns BadRequest.
	_, err = AnalyzeFile(filepath.Join(tmp, "missing.rdb"), Options{DB: -1})
	if err == nil || exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for missing file, got %v", err)
	}
}

func TestCorruptAndTruncatedStreams(t *testing.T) {
	cases := []struct {
		name  string
		build func() []byte
	}{
		{
			name: "missing_eof_marker",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeSelectDB(0)
				b.writeKVString("k", "v")
				return b.bytes()
			},
		},
		{
			name: "invalid_length_prefix_0x82",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(opSelectDB)
				b.writeByte(0x82)
				return b.bytes()
			},
		},
		{
			name: "encoded_where_plain_length_expected",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(opSelectDB)
				b.writeByte(lenEncVal | encInt8)
				b.writeByte(1)
				return b.bytes()
			},
		},
		{
			name: "unknown_string_encoding",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeString)
				b.writeByte(lenEncVal | 9)
				return b.bytes()
			},
		},
		{
			name: "unknown_value_string_encoding",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeString)
				b.writeString("k")
				b.writeByte(lenEncVal | 9)
				return b.bytes()
			},
		},
		{
			name: "unsupported_module_v1",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeModule)
				b.writeString("mod1")
				return b.bytes()
			},
		},
		{
			name: "unknown_module2_opcode",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeModule2)
				b.writeString("mod2")
				b.writeLen(1)
				b.writeLen(99)
				return b.bytes()
			},
		},
		{
			name: "unknown_value_type",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(8) // gap in RDB type table
				b.writeString("bad")
				return b.bytes()
			},
		},
		{
			name: "invalid_quicklist2_container",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeListQuicklist2)
				b.writeString("ql2")
				b.writeLen(1)
				b.writeLen(99)
				b.writeString("node")
				return b.bytes()
			},
		},
		{
			name: "truncated_value_payload",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(typeString)
				b.writeString("k")
				b.writeLen(100)
				b.buf.WriteString("short")
				return b.bytes()
			},
		},
		{
			name: "selectdb_out_of_range",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeByte(opSelectDB)
				b.writeLen64(math.MaxInt32 + 1)
				return b.bytes()
			},
		},
		{
			name: "expiretimems_overflow",
			build: func() []byte {
				b := newRDBBuilder("0011")
				b.writeExpireMS(math.MaxInt64 + 1)
				return b.bytes()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Analyze(bytes.NewReader(tc.build()), tc.name+".rdb", Options{DB: -1})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if code := exitcode.CodeOf(err); code != exitcode.BadRequest {
				t.Fatalf("expected BadRequest for %s, got %d: %v", tc.name, code, err)
			}
		})
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "anything:here", true},
		{"sess:*", "sess:123", true},
		{"sess:*", "user:123", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a*b*c", "axxxbyyyc", true},
		{"a*b*c", "axxxbyyy", false},
		{"exact", "exact", true},
		{"exact", "exact2", false},
		{"a***", "a", true},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.pat, tc.s); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pat, tc.s, got, tc.want)
		}
	}
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

func TestReadErrorPropagation(t *testing.T) {
	sentinel := errors.New("disk I/O failure")
	_, err := Analyze(errReader{err: sentinel}, "ioerr.rdb", Options{DB: -1})
	if err == nil || !errors.Is(err, sentinel) {
		t.Fatalf("expected wrapped sentinel error, got %v", err)
	}
}

func TestEveryPrefixTruncationReturnsBadRequest(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeAux("valkey-ver", "8.1.0")
	b.writeModuleAux(10, 1, "aux")
	b.writeFunction2("#!lua name=fn\n")
	b.writeSelectDB(0)
	b.writeResizeDB(10, 2)
	b.writeSlotInfo(1, 10, 2)
	b.writeFreq(5)
	b.writeIdle(math.MaxUint64) // tests clamping to math.MaxInt64
	b.writeExpireSec(unixSecUint32(t, now.Add(100*time.Second)))
	b.writeKVString("s:raw", "v")
	b.writeExpireMS(uint64(now.Add(100 * time.Second).UnixMilli()))
	b.writeByte(typeString)
	lzfKey := "lzf:" + strings.Repeat("a", 20)
	b.writeLZFString(compressLZFSimple([]byte(lzfKey)), uint64(len(lzfKey)))
	b.writeLZFString(compressLZFSimple([]byte(lzfKey)), uint64(len(lzfKey)))
	b.writeByte(typeString)
	b.writeInt8String(1)
	b.writeInt16String(2)
	b.writeByte(typeString)
	b.writeInt32String(3)
	b.writeInt32String(4)

	// List, Set, ZSet v1, ZSet2, Hash, Packed, Quicklist1, Quicklist2, Module2, Stream v3, HashMeta, HashLPEx
	b.writeByte(typeList)
	b.writeString("l1")
	b.writeLen(1)
	b.writeString("e")

	b.writeByte(typeSet)
	b.writeString("set1")
	b.writeLen(1)
	b.writeString("m")

	b.writeByte(typeZSet)
	b.writeString("z1")
	b.writeLen(1)
	b.writeString("m")
	b.writeByte(3)
	b.buf.WriteString("1.5")

	b.writeByte(typeZSet2)
	b.writeString("z2")
	b.writeLen(1)
	b.writeString("m")
	b.buf.Write(make([]byte, 8))

	b.writeByte(typeHash)
	b.writeString("h1")
	b.writeLen(1)
	b.writeString("f")
	b.writeString("v")

	b.writeByte(typeHashListpack)
	b.writeString("hlp")
	b.writeString("blob")

	b.writeByte(typeListQuicklist)
	b.writeString("ql1")
	b.writeLen(1)
	b.writeString("zl")

	b.writeByte(typeListQuicklist2)
	b.writeString("ql2")
	b.writeLen(1)
	b.writeLen(quicklistContainerPacked)
	b.writeString("lp")

	b.writeByte(typeModule2)
	b.writeString("mod2")
	b.writeLen(7)
	b.writeLen(moduleOpSInt)
	b.writeLen(1)
	b.writeLen(moduleOpFloat)
	b.buf.Write(make([]byte, 4))
	b.writeLen(moduleOpDouble)
	b.buf.Write(make([]byte, 8))
	b.writeLen(moduleOpString)
	b.writeString("s")
	b.writeLen(moduleOpEOF)

	b.writeByte(typeStreamListpacks3)
	b.writeString("st3")
	b.writeLen(1)
	b.writeString("0123456789abcdef")
	b.writeString("lp")
	for range 8 {
		b.writeLen(1)
	}
	b.writeLen(1) // 1 cgroup
	b.writeString("cg")
	b.writeLen(1)
	b.writeLen(1)
	b.writeLen(1)
	b.writeLen(1) // 1 global PEL
	b.buf.Write(make([]byte, 24))
	b.writeLen(1)
	b.writeLen(1) // 1 consumer
	b.writeString("c1")
	b.buf.Write(make([]byte, 16))
	b.writeLen(1)
	b.buf.Write(make([]byte, 16))

	b.writeByte(typeHashMetadata)
	b.writeString("hm")
	b.buf.Write(make([]byte, 8))
	b.writeLen(1)
	b.writeLen(100)
	b.writeString("f")
	b.writeString("v")

	b.writeByte(typeHashListpackEx)
	b.writeString("hlx")
	b.buf.Write(make([]byte, 8))
	b.writeString("lp")

	eofPos := b.buf.Len()
	b.writeEOF()
	full := b.bytes()

	// Full stream must succeed.
	if _, err := Analyze(bytes.NewReader(full), "full.rdb", Options{DB: -1, Now: now}); err != nil {
		t.Fatalf("full stream failed: %v", err)
	}

	// Truncating anywhere before the EOF marker must fail cleanly with BadRequest.
	for cut := 0; cut < eofPos; cut++ {
		_, err := Analyze(bytes.NewReader(full[:cut]), "trunc.rdb", Options{DB: -1, Now: now})
		if err == nil {
			t.Fatalf("expected error at truncation offset %d/%d", cut, eofPos)
		}
		if code := exitcode.CodeOf(err); code != exitcode.BadRequest {
			t.Fatalf("offset %d: expected BadRequest, got %d (%v)", cut, code, err)
		}
	}
}

func TestTieBreakersAndBoundaryEncodings(t *testing.T) {
	// LZF bomb on key (readEncodedString) and corrupt LZF key payload.
	b := newRDBBuilder("0011")
	b.writeByte(typeString)
	b.writeByte(lenEncVal | encLZF)
	b.writeLen(2)
	b.writeLen(maxLZFUncompressed + 1)
	b.buf.Write([]byte{0, 'a'})
	if _, err := Analyze(bytes.NewReader(b.bytes()), "keybomb.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for key LZF bomb, got %v", err)
	}

	// Oversized key length (> maxLZFUncompressed) rejected without allocating.
	b2 := newRDBBuilder("0011")
	b2.writeByte(typeString)
	b2.writeLen64(maxLZFUncompressed + 1)
	if _, err := Analyze(bytes.NewReader(b2.bytes()), "bigkey.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for oversized key, got %v", err)
	}

	// Overflowing value string length (> math.MaxInt64) rejected in skipString.
	b3 := newRDBBuilder("0011")
	b3.writeByte(typeString)
	b3.writeString("k")
	b3.writeLen64(math.MaxInt64 + 1)
	if _, err := Analyze(bytes.NewReader(b3.bytes()), "overflowval.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for overflowing value length, got %v", err)
	}

	// Corrupt LZF payload inside key.
	b4 := newRDBBuilder("0011")
	b4.writeByte(typeString)
	b4.writeLZFString([]byte{5, 'a'}, 6)
	if _, err := Analyze(bytes.NewReader(b4.bytes()), "badlzfkey.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for corrupt LZF key, got %v", err)
	}

	// Sort tie-breakers across all 4 modes.
	now := time.Unix(1_700_000_000, 0).UTC()
	bs := newRDBBuilder("0011")
	bs.writeSelectDB(0)
	bs.writeIdle(100)
	bs.writeKVString("beta:a", "12345")
	bs.writeIdle(100)
	bs.writeKVString("alfa:a", "12345")
	bs.writeEOF()
	for _, mode := range []string{"mem", "keys", "nottl", "idle"} {
		rep, err := Analyze(bytes.NewReader(bs.bytes()), "tie.rdb", Options{DB: -1, SortBy: mode, Now: now})
		if err != nil {
			t.Fatalf("sort tie %s failed: %v", mode, err)
		}
		if len(rep.Prefixes) != 2 || rep.Prefixes[0].Pattern != "alfa:a" {
			t.Fatalf("sort tie %s: got %+v", mode, rep.Prefixes)
		}
	}

	// sdsSize boundary coverage.
	if sdsSize(-5) != 8 || sdsSize(1<<32) <= 1<<32 {
		t.Fatalf("unexpected sdsSize boundary values")
	}
}

func TestRDBKeyCapAndExampleKeyTruncation(t *testing.T) {
	// Raw key > maxRDBKeyBytes (1 MiB) rejected without allocating.
	bRaw := newRDBBuilder("0011")
	bRaw.writeByte(typeString)
	bRaw.writeLen32(maxRDBKeyBytes + 1)
	if _, err := Analyze(bytes.NewReader(bRaw.bytes()), "bigrawkey.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for >1MiB raw key, got %v", err)
	}

	// LZF key > maxRDBKeyBytes (e.g. 2 MiB) rejected even though < maxLZFUncompressed (128 MiB).
	bLZF := newRDBBuilder("0011")
	bLZF.writeByte(typeString)
	bLZF.writeByte(lenEncVal | encLZF)
	bLZF.writeLen(2)
	bLZF.writeLen(2 << 20)
	bLZF.buf.Write([]byte{0, 'a'})
	if _, err := Analyze(bytes.NewReader(bLZF.bytes()), "biglzfkey.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for 2MiB LZF key, got %v", err)
	}

	// AUX string > maxRDBKeyBytes rejected.
	bAux := newRDBBuilder("0011")
	bAux.writeByte(opAux)
	bAux.writeString("redis-ver")
	bAux.writeLen32(maxRDBKeyBytes + 1)
	if _, err := Analyze(bytes.NewReader(bAux.bytes()), "bigaux.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for >1MiB AUX value, got %v", err)
	}

	// ExampleKey capped at 512 bytes on valid UTF-8 boundary.
	longKey := "longprefix:" + strings.Repeat("k", 2000)
	bLong := newRDBBuilder("0011")
	bLong.writeSelectDB(0)
	bLong.writeKVString(longKey, "v")
	bLong.writeEOF()
	rep, err := Analyze(bytes.NewReader(bLong.bytes()), "longkey.rdb", Options{DB: -1})
	if err != nil {
		t.Fatalf("Analyze long key error: %v", err)
	}
	if len(rep.Prefixes) != 1 || len(rep.Prefixes[0].ExampleKey) > maxExampleKeyBytes {
		t.Fatalf("ExampleKey length = %d, want <= %d", len(rep.Prefixes[0].ExampleKey), maxExampleKeyBytes)
	}

	// Multi-byte UTF-8 boundary truncation check.
	utf8Key := strings.Repeat("é", 300) // 600 bytes
	trunc := truncateExampleKey(utf8Key)
	if len(trunc) > maxExampleKeyBytes || len(trunc)%2 != 0 {
		t.Fatalf("truncateExampleKey split multi-byte rune: len=%d", len(trunc))
	}
}

func TestValkey9HeaderAndHash2(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	// Invalid Valkey headers rejected with BadRequest.
	for _, bad := range [][]byte{
		[]byte("VALKEY079\xff"),
		[]byte("VALKEY08a\xff"),
		[]byte("VALKEY00\xff"),
	} {
		if _, err := Analyze(bytes.NewReader(bad), "badvalkey.rdb", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for %q, got %v", string(bad), err)
		}
	}

	// Valid VALKEY080 header with Valkey 9.0 RDB_TYPE_HASH_2 (0x16): no leading min_expire,
	// wire format is [count][ field, value, expire_at_ms(8B LE) ... ].
	b := newValkeyRDBBuilder("080")
	b.writeAux("valkey-ver", "9.0.0")
	b.writeSelectDB(0)
	b.writeByte(typeHashMetadataPreGA) // 0x16 -> RDB_TYPE_HASH_2 under VALKEYxxx
	b.writeString("session:hash2:42")
	b.writeLen(2)
	// Field 1: no TTL (0xFFFFFFFFFFFFFFFF)
	b.writeString("user")
	b.writeString("alice")
	var noTTL [8]byte
	binary.LittleEndian.PutUint64(noTTL[:], math.MaxUint64)
	b.buf.Write(noTTL[:])
	// Field 2: expires at now+60s
	b.writeString("csrf")
	b.writeString("tok123")
	var expMs [8]byte
	binary.LittleEndian.PutUint64(expMs[:], uint64(now.Add(60*time.Second).UnixMilli()))
	b.buf.Write(expMs[:])
	b.writeKVString("after:hash2", "ok")
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "valkey9.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze VALKEY080 with HASH_2 failed: %v", err)
	}
	if rep.Engine != "valkey" || rep.Version != "9.0.0" || rep.RDBVersion != 80 {
		t.Fatalf("unexpected Valkey 9 metadata: engine=%q version=%q rdb=%d", rep.Engine, rep.Version, rep.RDBVersion)
	}
	if rep.TotalDBKeys != 2 || rep.TypeCounts["hash"] != 1 || rep.TypeCounts["string"] != 1 {
		t.Fatalf("unexpected key/type counts: total=%d types=%+v", rep.TotalDBKeys, rep.TypeCounts)
	}

	// VALKEY080 without AUX still defaults engine to "valkey".
	bNoAux := newValkeyRDBBuilder("080")
	bNoAux.writeEOFWithCRC()
	repNoAux, err := Analyze(bytes.NewReader(bNoAux.bytes()), "valkey9_noaux.rdb", Options{DB: -1, Now: now})
	if err != nil || repNoAux.Engine != "valkey" || repNoAux.RDBVersion != 80 {
		t.Fatalf("VALKEY080 without AUX failed: rep=%+v err=%v", repNoAux, err)
	}
}

func TestCRC64ValidAndCorrupt(t *testing.T) {
	// Official Redis/Valkey Jones CRC64 test vector from src/crc64.c.
	const wantCheck uint64 = 0xe9c6d914c4b8d9ca
	if got := jonesCRC64Sum([]byte("123456789")); got != wantCheck {
		t.Fatalf("jonesCRC64Sum(\"123456789\") = 0x%016x, want 0x%016x", got, wantCheck)
	}

	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeAux("redis-ver", "7.2.4")
	b.writeSelectDB(0)
	b.writeKVString("alpha:1", strings.Repeat("v", 128))
	b.writeKVString("beta:2", "small")
	b.writeEOFWithCRC()
	validData := b.bytes()

	t.Run("valid CRC64 passes", func(t *testing.T) {
		rep, err := Analyze(bytes.NewReader(validData), "valid.rdb", Options{DB: -1, Now: now})
		if err != nil || rep.TotalDBKeys != 2 {
			t.Fatalf("valid CRC64 RDB failed: rep=%+v err=%v", rep, err)
		}
	})

	t.Run("body bit flip triggers CRC64 mismatch", func(t *testing.T) {
		corruptBody := append([]byte(nil), validData...)
		corruptBody[len(corruptBody)-12] ^= 0x01
		_, err := Analyze(bytes.NewReader(corruptBody), "corrupt.rdb", Options{DB: -1, Now: now})
		if err == nil || exitcode.CodeOf(err) != exitcode.BadRequest || !strings.Contains(err.Error(), "CRC64 checksum mismatch") {
			t.Fatalf("expected CRC64 checksum mismatch BadRequest, got %v", err)
		}
	})

	t.Run("corrupted trailing CRC64 triggers mismatch", func(t *testing.T) {
		corruptCRC := append([]byte(nil), validData...)
		corruptCRC[len(corruptCRC)-1] ^= 0x80
		_, err := Analyze(bytes.NewReader(corruptCRC), "badcrc.rdb", Options{DB: -1, Now: now})
		if err == nil || exitcode.CodeOf(err) != exitcode.BadRequest || !strings.Contains(err.Error(), "CRC64 checksum mismatch") {
			t.Fatalf("expected CRC64 mismatch on bad trailer, got %v", err)
		}
	})

	t.Run("truncated CRC trailer fails with BadRequest", func(t *testing.T) {
		truncTrailer := validData[:len(validData)-4]
		if _, err := Analyze(bytes.NewReader(truncTrailer), "trunccrc.rdb", Options{DB: -1, Now: now}); exitcode.CodeOf(err) != exitcode.BadRequest {
			t.Fatalf("expected BadRequest on truncated CRC trailer, got %v", err)
		}
	})

	t.Run("stripped CRC trailer succeeds", func(t *testing.T) {
		noTrailer := validData[:len(validData)-8]
		if repNoCRC, err := Analyze(bytes.NewReader(noTrailer), "nocrc.rdb", Options{DB: -1, Now: now}); err != nil || repNoCRC.TotalDBKeys != 2 {
			t.Fatalf("expected stripped trailer RDB to succeed, got rep=%+v err=%v", repNoCRC, err)
		}
	})
}

func TestIncludeExpiredOption(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	b.writeExpireMS(uint64(now.Add(-30 * time.Second).UnixMilli()))
	b.writeIdle(120)
	b.writeKVString("stale:1", "old-a")
	b.writeExpireMS(uint64(now.Add(-10 * time.Second).UnixMilli()))
	b.writeIdle(300)
	b.writeKVString("stale:2", "old-b")
	b.writeExpireMS(uint64(now.Add(120 * time.Second).UnixMilli()))
	b.writeIdle(10)
	b.writeKVString("live:1", "fresh")
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "expired.rdb", Options{
		DB:             -1,
		IncludeExpired: true,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("Analyze IncludeExpired failed: %v", err)
	}
	if rep.TotalDBKeys != 3 || rep.SampledKeys != 3 || rep.NoTTLKeys != 0 {
		t.Fatalf("expected 3 keys with 0 no-TTL, got total=%d sampled=%d nottl=%d", rep.TotalDBKeys, rep.SampledKeys, rep.NoTTLKeys)
	}
	if len(rep.Warnings) != 1 || rep.Warnings[0] != "included 2 already-expired keys" {
		t.Fatalf("expected included-expired warning, got %v", rep.Warnings)
	}
	var staleFound bool
	for _, p := range rep.Prefixes {
		if p.Pattern == "stale:<int>" {
			staleFound = true
			if p.EstKeys != 2 || p.IdleP50Seconds != 120 || p.IdleP95Seconds != 300 {
				t.Fatalf("unexpected stale prefix stats: %+v", p)
			}
		}
	}
	if !staleFound {
		t.Fatal("stale:<int> prefix not found when IncludeExpired=true")
	}
}

func TestJemallocCalibrationAndStreamSizing(t *testing.T) {
	cases := []struct {
		in   int64
		want int64
	}{
		{0, 0},
		{1, 8},
		{8, 8},
		{23, 24},
		{24, 24},
		{64, 64},
		{65, 80},
		{128, 128},
		{129, 160},
		{4096, 4096},
		{4097, 5120},
		{8193, 10240},
		{65537, 81920},
	}
	for _, tc := range cases {
		if got := jemallocSize(tc.in); got != tc.want {
			t.Errorf("jemallocSize(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	// Small embstr string: "foo" -> "bar" (no TTL): dictEntry(24) + sds(8) + embstr(24) = 56B.
	b.writeKVString("foo", "bar")
	// Int-encoded string: "num" -> 42 (no TTL): dictEntry(24) + sds(8) + robj(16) = 48B.
	b.writeByte(typeString)
	b.writeString("num")
	b.writeInt8String(42)
	// Raw string (>44B): "raw" -> 100B (with TTL): dictEntry(32) + sds(8) + robj(16) + sds(100->112) = 168B.
	b.writeExpireMS(uint64(now.Add(60 * time.Second).UnixMilli()))
	b.writeKVString("raw", strings.Repeat("x", 100))
	// Stream with 1 listpack + 1 cgroup + 1 PEL + 1 consumer + 1 cpel.
	b.writeByte(typeStreamListpacks3)
	b.writeString("events:stream")
	b.writeLen(1)
	b.writeString("0123456789abcdef")
	b.writeString(strings.Repeat("p", 200))
	for range 8 {
		b.writeLen(1)
	}
	b.writeLen(1)
	b.writeString("workers")
	b.writeLen(1)
	b.writeLen(1)
	b.writeLen(1)
	b.writeLen(1)
	b.buf.Write(make([]byte, 24))
	b.writeLen(1)
	b.writeLen(1)
	b.writeString("c1")
	b.buf.Write(make([]byte, 16))
	b.writeLen(1)
	b.buf.Write(make([]byte, 16))
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "mem.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze mem failed: %v", err)
	}
	byPat := make(map[string]int64, len(rep.Prefixes))
	for _, p := range rep.Prefixes {
		byPat[p.Pattern] = p.EstBytes
	}
	if byPat["foo"] != 56 {
		t.Errorf("embstr foo = %dB, want 56B", byPat["foo"])
	}
	if byPat["num"] != 48 {
		t.Errorf("int num = %dB, want 48B", byPat["num"])
	}
	if byPat["raw"] != 168 {
		t.Errorf("raw string with TTL = %dB, want 168B", byPat["raw"])
	}
	if byPat["events:stream"] < 1200 {
		t.Errorf("stream memory estimate too low: %dB, want >= 1200B", byPat["events:stream"])
	}
}

func TestTTLBucketsAndTopKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeSelectDB(0)

	// NoTTL keys (including two equal-size keys for tie-breaker check and a secret key)
	b.writeKVString("tie:beta", strings.Repeat("a", 500))
	b.writeKVString("tie:alpha", strings.Repeat("b", 500))
	b.writeKVString("secret:sk_live_1234567890abcdef", strings.Repeat("s", 6000))

	// Under5m: 2m (120s)
	b.writeExpireMS(uint64(now.Add(2 * time.Minute).UnixMilli()))
	b.writeByte(typeHash)
	b.writeString("big:hash:1")
	b.writeLen(4)
	for i := range 4 {
		b.writeString(fmt.Sprintf("field_%d", i))
		b.writeString(strings.Repeat("v", 2000))
	}

	// Under1h: exact 5m boundary + 30m
	b.writeExpireMS(uint64(now.Add(5 * time.Minute).UnixMilli()))
	b.writeKVString("ttl:5m", "x")
	b.writeExpireMS(uint64(now.Add(30 * time.Minute).UnixMilli()))
	b.writeByte(typeList)
	b.writeString("big:list:1")
	b.writeLen(3)
	b.writeString("e1")
	b.writeString("e2")
	b.writeString("e3")

	// Under24h: exact 1h boundary
	b.writeExpireMS(uint64(now.Add(1 * time.Hour).UnixMilli()))
	b.writeKVString("ttl:1h", "x")

	// Under7d: exact 24h boundary (in DB 1)
	b.writeSelectDB(1)
	b.writeExpireMS(uint64(now.Add(24 * time.Hour).UnixMilli()))
	b.writeByte(typeStreamListpacks3)
	b.writeString("big:stream:1")
	b.writeLen(1)
	b.writeString("0123456789abcdef")
	b.writeString(strings.Repeat("p", 300))
	b.writeLen(42) // stream length = 42 elements
	for range 7 {
		b.writeLen(1)
	}
	b.writeLen(0) // 0 cgroups

	// Over7d: exact 7d boundary + 30d
	b.writeExpireMS(uint64(now.Add(7 * 24 * time.Hour).UnixMilli()))
	b.writeKVString("ttl:7d", "x")
	b.writeExpireMS(uint64(now.Add(30 * 24 * time.Hour).UnixMilli()))
	b.writeKVString("ttl:30d", "x")

	b.writeEOFWithCRC()
	raw := b.bytes()

	rep, err := Analyze(bytes.NewReader(raw), "buckets.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	got := rep.TTLBuckets
	if got.NoTTL != 3 || got.Under5m != 1 || got.Under1h != 2 || got.Under24h != 1 || got.Under7d != 1 || got.Over7d != 2 {
		t.Fatalf("unexpected TTLBuckets: %+v", got)
	}
	if got.Total() != rep.SampledKeys || got.NoTTL != rep.NoTTLKeys {
		t.Fatalf("TTLBuckets total=%d (sampled=%d) noTTL=%d (rep=%d)", got.Total(), rep.SampledKeys, got.NoTTL, rep.NoTTLKeys)
	}

	if len(rep.TopKeys) != 10 {
		t.Fatalf("expected 10 TopKeys (all keys < default 15), got %d", len(rep.TopKeys))
	}
	// Largest key is big:hash:1 (4 fields * ~2000B > 8000B)
	if rep.TopKeys[0].Key != "big:hash:1" || rep.TopKeys[0].Type != "hash" || rep.TopKeys[0].Elements != 4 || rep.TopKeys[0].PTTLMs != 120_000 || rep.TopKeys[0].DB != 0 {
		t.Fatalf("unexpected TopKeys[0]: %+v", rep.TopKeys[0])
	}
	// Second largest is secret key (~6000B) and MUST be redacted
	if strings.Contains(rep.TopKeys[1].Key, "sk_live_") || !strings.Contains(rep.TopKeys[1].Key, "[REDACTED]") || rep.TopKeys[1].PTTLMs != -1 {
		t.Fatalf("TopKeys[1] leaked secret or wrong PTTL: %+v", rep.TopKeys[1])
	}
	// Verify descending EstBytes and ascending Key tie-break
	sawAlphaIdx, sawBetaIdx, sawStreamIdx := -1, -1, -1
	for i, bk := range rep.TopKeys {
		if i > 0 {
			prev := rep.TopKeys[i-1]
			if bk.EstBytes > prev.EstBytes || (bk.EstBytes == prev.EstBytes && bk.Key < prev.Key) {
				t.Fatalf("TopKeys out of order at %d: prev=%+v cur=%+v", i, prev, bk)
			}
		}
		switch bk.Key {
		case "tie:alpha":
			sawAlphaIdx = i
		case "tie:beta":
			sawBetaIdx = i
		case "big:stream:1":
			sawStreamIdx = i
			if bk.DB != 1 || bk.Elements != 42 || bk.PTTLMs != int64(24*time.Hour/time.Millisecond) {
				t.Fatalf("unexpected stream BigKey: %+v", bk)
			}
		}
	}
	if sawAlphaIdx < 0 || sawBetaIdx < 0 || sawAlphaIdx > sawBetaIdx || sawStreamIdx < 0 {
		t.Fatalf("tie-breaker or stream BigKey missing: alpha=%d beta=%d stream=%d", sawAlphaIdx, sawBetaIdx, sawStreamIdx)
	}

	// TopKeysN = 3 limits output to top 3
	repTop3, err := Analyze(bytes.NewReader(raw), "top3.rdb", Options{DB: -1, TopKeysN: 3, Now: now})
	if err != nil {
		t.Fatalf("Analyze TopKeysN=3 failed: %v", err)
	}
	if len(repTop3.TopKeys) != 3 || repTop3.TopKeys[0].Key != "big:hash:1" {
		t.Fatalf("unexpected TopKeysN=3: %+v", repTop3.TopKeys)
	}

	// TopKeysN = -1 disables TopKeys
	repOff, err := Analyze(bytes.NewReader(raw), "off.rdb", Options{DB: -1, TopKeysN: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze TopKeysN=-1 failed: %v", err)
	}
	if len(repOff.TopKeys) != 0 {
		t.Fatalf("expected empty TopKeys when TopKeysN=-1, got %d", len(repOff.TopKeys))
	}
}

func TestAuxCtimeExpiryClockAndExplicitNowOverride(t *testing.T) {
	// Snapshot taken in 2023 (far in the past relative to wall-clock time.Now()).
	snapshotTime := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeAux("redis-ver", "7.2.4")
	b.writeAux("ctime", fmt.Sprintf("%d", snapshotTime.Unix()))
	b.writeSelectDB(0)
	// Key expiring 5 minutes AFTER ctime (alive at snapshot time, expired at wall-clock time).
	b.writeExpireMS(uint64(snapshotTime.Add(5 * time.Minute).UnixMilli()))
	b.writeKVString("session:active", "val")
	// Key already expired 10 seconds BEFORE ctime.
	b.writeExpireMS(uint64(snapshotTime.Add(-10 * time.Second).UnixMilli()))
	b.writeKVString("session:stale", "val")
	b.writeEOFWithCRC()
	raw := b.bytes()

	// Default (opts.Now zero) uses AUX "ctime": session:active stays alive, session:stale is skipped.
	repDefault, err := Analyze(bytes.NewReader(raw), "archived.rdb", Options{DB: -1})
	if err != nil {
		t.Fatalf("Analyze with ctime failed: %v", err)
	}
	if repDefault.TotalDBKeys != 1 || repDefault.SampledKeys != 1 {
		t.Fatalf("expected 1 active key under ctime clock, got total=%d sampled=%d", repDefault.TotalDBKeys, repDefault.SampledKeys)
	}
	if !repDefault.GeneratedAt.Equal(snapshotTime) {
		t.Fatalf("GeneratedAt = %v, want %v", repDefault.GeneratedAt, snapshotTime)
	}
	if repDefault.TTLBuckets.Under1h != 1 {
		t.Fatalf("expected session:active (5m TTL) in Under1h bucket, got %+v", repDefault.TTLBuckets)
	}

	// Explicit opts.Now overrides AUX "ctime": 10 minutes after snapshotTime expires both keys.
	explicitNow := snapshotTime.Add(10 * time.Minute)
	repExplicit, err := Analyze(bytes.NewReader(raw), "archived.rdb", Options{DB: -1, Now: explicitNow})
	if err != nil {
		t.Fatalf("Analyze with explicit Now failed: %v", err)
	}
	if repExplicit.TotalDBKeys != 0 || repExplicit.SampledKeys != 0 {
		t.Fatalf("expected 0 active keys with explicit future Now, got total=%d sampled=%d", repExplicit.TotalDBKeys, repExplicit.SampledKeys)
	}
	if !repExplicit.GeneratedAt.Equal(explicitNow) {
		t.Fatalf("GeneratedAt = %v, want %v", repExplicit.GeneratedAt, explicitNow)
	}
}

func TestRedis74HashExpiryPreGAAndGA(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeAux("redis-ver", "7.4.0")
	b.writeSelectDB(0)

	// Type 22 (pre-GA HashMetadata): NO leading 8-byte min_expire.
	b.writeByte(typeHashMetadataPreGA)
	b.writeString("hash:prega:meta")
	b.writeLen(1)
	b.writeLen(3000)
	b.writeString("f1")
	b.writeString("v1")

	// Type 23 (pre-GA HashListpackEx): NO leading 8-byte min_expire.
	b.writeByte(typeHashListpackExPreGA)
	b.writeString("hash:prega:lpex")
	b.writeString("prega-listpack-ex")

	// Type 24 (GA HashMetadata): HAS leading 8-byte min_expire.
	b.writeByte(typeHashMetadata)
	b.writeString("hash:ga:meta")
	var minExp [8]byte
	binary.LittleEndian.PutUint64(minExp[:], uint64(now.Add(60*time.Second).UnixMilli()))
	b.buf.Write(minExp[:])
	b.writeLen(2)
	b.writeLen(0)
	b.writeString("a")
	b.writeString("1")
	b.writeLen(60000)
	b.writeString("b")
	b.writeString("2")

	// Type 25 (GA HashListpackEx): HAS leading 8-byte min_expire.
	b.writeByte(typeHashListpackEx)
	b.writeString("hash:ga:lpex")
	b.buf.Write(minExp[:])
	b.writeString("ga-listpack-ex")

	// Trailing sentinel key proves stream stayed aligned after all 4 hash expiry types.
	b.writeKVString("sentinel:ok", "aligned")
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "redis74_hash_ex.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze Redis 7.4 pre-GA/GA hash expiry failed: %v", err)
	}
	if rep.TotalDBKeys != 5 || rep.TypeCounts["hash"] != 4 || rep.TypeCounts["string"] != 1 {
		t.Fatalf("unexpected counts: total=%d types=%+v", rep.TotalDBKeys, rep.TypeCounts)
	}
}

func TestLargeLZFValueSkippedWithoutAllocation(t *testing.T) {
	const bigUncompressed uint64 = 200 << 20 // 200 MiB (> 128 MiB decompression cap)
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	b.writeByte(typeString)
	b.writeString("big:lzf:blob")
	b.writeLZFString([]byte{0, 'x', 0, 'y'}, bigUncompressed)
	b.writeKVString("after:big", "ok")
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "biglzf.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze 200MiB LZF value failed: %v", err)
	}
	if rep.TotalDBKeys != 2 || len(rep.TopKeys) < 1 {
		t.Fatalf("unexpected report: total=%d topKeys=%+v", rep.TotalDBKeys, rep.TopKeys)
	}
	if rep.TopKeys[0].Key != "big:lzf:blob" || rep.TopKeys[0].EstBytes < int64(bigUncompressed) {
		t.Fatalf("unexpected big LZF sizing: %+v", rep.TopKeys[0])
	}
}

func encodeModuleTypeID(t *testing.T, name string, encver uint64) uint64 {
	t.Helper()
	var id uint64
	const charsetLen = uint64(len(moduleTypeNameCharset))
	for i := range 9 {
		var code uint64
		found := false
		for k := range charsetLen {
			if moduleTypeNameCharset[k] == name[i] {
				code = k
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("invalid module charset char %q in %q", name[i], name)
		}
		id = (id << 6) | code
	}
	return (id << 10) | (encver & 0x3FF)
}

func TestDecodeModuleTypeNameAndPackedBlobSizing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		encver uint64
	}{
		{"ReJSON-RL", 3},
		{"MBbloom--", 1},
		{"TSDB-TYPE", 0},
		{"ft_invidx", 5},
	} {
		id := encodeModuleTypeID(t, tc.name, tc.encver)
		if got := decodeModuleTypeName(id); got != tc.name {
			t.Errorf("decodeModuleTypeName(encode(%q)) = %q", tc.name, got)
		}
	}

	// Verify packed blob sizing does not double-count an extra header on top of rawLen.
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeSelectDB(0)
	b.writeByte(typeHashListpack)
	b.writeString("hlp")
	b.writeString(strings.Repeat("b", 64))
	b.writeByte(typeModule2)
	b.writeString("doc:1001")
	b.writeLen(encodeModuleTypeID(t, "ReJSON-RL", 3))
	b.writeLen(moduleOpString)
	b.writeString(`{"ok":true}`)
	b.writeLen(moduleOpEOF)
	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "packed.rdb", Options{DB: -1, Now: now, TopKeysN: 5})
	if err != nil {
		t.Fatalf("Analyze packed blob failed: %v", err)
	}
	if rep.TypeCounts["ReJSON-RL"] != 1 {
		t.Fatalf("expected TypeCounts[ReJSON-RL]=1, got %+v", rep.TypeCounts)
	}
	var hlpBytes int64
	for _, tk := range rep.TopKeys {
		if tk.Key == "hlp" {
			hlpBytes = tk.EstBytes
		}
	}
	if hlpBytes != 112 {
		t.Fatalf("expected hlp EstBytes=112, got %d (TopKeys=%+v)", hlpBytes, rep.TopKeys)
	}
	// Reset rep.EstTotalBytes assertion to focus on hlp key via single-key check:
	bSingle := newRDBBuilder("0012")
	bSingle.writeSelectDB(0)
	bSingle.writeByte(typeHashListpack)
	bSingle.writeString("hlp")
	bSingle.writeString(strings.Repeat("b", 64))
	bSingle.writeEOFWithCRC()
	rep, err = Analyze(bytes.NewReader(bSingle.bytes()), "packed.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze single packed blob failed: %v", err)
	}

	// Verify LZF-compressed listpack hash still decodes exact element count (12 entries / 2 = 6 hash fields).
	bLZF := newRDBBuilder("0012")
	bLZF.writeSelectDB(0)
	bLZF.writeByte(typeHashListpack)
	bLZF.writeString("lzf:hash")
	// 6-byte listpack header (totBytes=70, numElems=12 => 6 fields) encoded as LZF literal run (ctrl=5 => 6 literals) + RLE repetition.
	var lpHdr [6]byte
	binary.LittleEndian.PutUint32(lpHdr[0:4], 70)
	binary.LittleEndian.PutUint16(lpHdr[4:6], 12)
	lzfComp := append([]byte{5}, lpHdr[:]...)
	// Add 1 literal 'x' (ctrl=0, 'x') + back-ref of 63 'x' bytes (ctrl=7<<5, ext=54 => len=7+54+2=63, off=0 => ref=op-1).
	lzfComp = append(lzfComp, 0, 'x', 7<<5, 54, 0)
	bLZF.writeLZFString(lzfComp, 70)
	bLZF.writeEOFWithCRC()

	repLZF, err := Analyze(bytes.NewReader(bLZF.bytes()), "lzf-packed.rdb", Options{DB: -1, Now: now, TopKeysN: 5})
	if err != nil {
		t.Fatalf("Analyze LZF packed listpack failed: %v", err)
	}
	if len(repLZF.TopKeys) != 1 || repLZF.TopKeys[0].Elements != 6 {
		t.Fatalf("expected LZF packed hash Elements=6, got %+v", repLZF.TopKeys)
	}
	// dictEntry(24) + sds("hlp"=3 -> 8) + robj(16) + jemallocSize(64) = 112B.
	wantBytes := jemallocSize(dictEntryBytes) + sdsSize(3) + robjBytes + jemallocSize(64)
	if rep.EstTotalBytes != wantBytes {
		t.Fatalf("packed blob EstTotalBytes = %d, want %d", rep.EstTotalBytes, wantBytes)
	}
}

func makeIntsetBlob(encoding, length uint32, bodyBytes uint32) string {
	buf := make([]byte, 8+bodyBytes)
	binary.LittleEndian.PutUint32(buf[0:4], encoding)
	binary.LittleEndian.PutUint32(buf[4:8], length)
	return string(buf)
}

func makeZiplistBlob(zllen uint16, bodyBytes uint32) string {
	total := 10 + bodyBytes
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], total)
	binary.LittleEndian.PutUint32(buf[4:8], 10)
	binary.LittleEndian.PutUint16(buf[8:10], zllen)
	return string(buf)
}

func makeListpackBlob(numElems uint16, bodyBytes uint32) string {
	total := 6 + bodyBytes
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], total)
	binary.LittleEndian.PutUint16(buf[4:6], numElems)
	return string(buf)
}

func TestValkey9SlotImportOpcode(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	t.Run("valid VALKEY080 stream with SLOT_IMPORT before keys", func(t *testing.T) {
		b := newValkeyRDBBuilder("080")
		b.writeAux("valkey-ver", "9.0.0")
		b.writeSlotImport("migrate-job-01", [][2]uint64{{0, 1023}, {4096, 8191}})
		b.writeSelectDB(0)
		b.writeKVString("slot:key:1", "alpha")
		b.writeKVString("slot:key:2", "beta")
		b.writeEOFWithCRC()

		rep, err := Analyze(bytes.NewReader(b.bytes()), "valkey9_slot_import.rdb", Options{DB: -1, Now: now})
		if err != nil {
			t.Fatalf("Analyze VALKEY080 with SLOT_IMPORT failed: %v", err)
		}
		if rep.Engine != "valkey" || rep.Version != "9.0.0" || rep.RDBVersion != 80 {
			t.Fatalf("unexpected Valkey metadata: engine=%q version=%q rdb=%d", rep.Engine, rep.Version, rep.RDBVersion)
		}
		if rep.TotalDBKeys != 2 || rep.SampledKeys != 2 {
			t.Fatalf("expected 2 keys after SLOT_IMPORT, got total=%d sampled=%d", rep.TotalDBKeys, rep.SampledKeys)
		}
	})

	t.Run("SLOT_IMPORT range count above cap fails with BadRequest", func(t *testing.T) {
		b := newValkeyRDBBuilder("081")
		b.writeByte(opSlotImport)
		b.writeString("bad-job")
		b.writeLen(maxSlotImportRanges + 1)
		if _, err := Analyze(bytes.NewReader(b.bytes()), "bad_slot_import.rdb", Options{DB: -1, Now: now}); exitcode.CodeOf(err) != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for excessive SLOT_IMPORT ranges, got %v", err)
		}
	})
}

func TestPackedCollectionElementCounts(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeAux("valkey-ver", "9.0.0")
	b.writeSelectDB(0)

	// Intset with 42 members.
	b.writeByte(typeSetIntset)
	b.writeString("packed:intset")
	b.writeString(makeIntsetBlob(2, 42, 84))

	// Hash listpack with 20 raw entries -> 10 field/value pairs.
	b.writeByte(typeHashListpack)
	b.writeString("packed:hash_lp")
	b.writeString(makeListpackBlob(20, 64))

	// Set listpack with 17 members.
	b.writeByte(typeSetListpack)
	b.writeString("packed:set_lp")
	b.writeString(makeListpackBlob(17, 64))

	// ZSet listpack with 14 raw entries -> 7 member/score pairs.
	b.writeByte(typeZSetListpack)
	b.writeString("packed:zset_lp")
	b.writeString(makeListpackBlob(14, 64))

	// Hash listpack ex with 15 raw entries -> 5 field/value/ttl triplets.
	b.writeByte(typeHashListpackEx)
	b.writeString("packed:hash_lpex")
	b.buf.Write(make([]byte, 8))
	b.writeString(makeListpackBlob(15, 64))

	// Hash ziplist with 12 raw entries -> 6 pairs.
	b.writeByte(typeHashZiplist)
	b.writeString("packed:hash_zl")
	b.writeString(makeZiplistBlob(12, 40))

	// List ziplist with 9 entries.
	b.writeByte(typeListZiplist)
	b.writeString("packed:list_zl")
	b.writeString(makeZiplistBlob(9, 40))

	// ZSet ziplist with 8 raw entries -> 4 pairs.
	b.writeByte(typeZSetZiplist)
	b.writeString("packed:zset_zl")
	b.writeString(makeZiplistBlob(8, 40))

	// Quicklist v1 with 2 uncompressed ziplist nodes (5 + 7 = 12) + 1 LZF ziplist node (99) = 111.
	b.writeByte(typeListQuicklist)
	b.writeString("packed:ql1")
	b.writeLen(3)
	b.writeString(makeZiplistBlob(5, 30))
	b.writeString(makeZiplistBlob(7, 30))
	lzfRaw := []byte(makeZiplistBlob(99, 64))
	b.writeLZFString(compressLZFSimple(lzfRaw), uint64(len(lzfRaw)))

	// Quicklist2 with 1 plain node (1) + 2 packed listpack nodes (11 + 8) + 1 LZF packed node (50) = 70.
	b.writeByte(typeListQuicklist2)
	b.writeString("packed:ql2")
	b.writeLen(4)
	b.writeLen(quicklistContainerPlain)
	b.writeString("single-large-element")
	b.writeLen(quicklistContainerPacked)
	b.writeString(makeListpackBlob(11, 32))
	b.writeLen(quicklistContainerPacked)
	b.writeString(makeListpackBlob(8, 32))
	b.writeLen(quicklistContainerPacked)
	lzfLP := []byte(makeListpackBlob(50, 64))
	b.writeLZFString(compressLZFSimple(lzfLP), uint64(len(lzfLP)))

	// Overflow sentinel 0xFFFF in listpack header leaves Elements = 0.
	b.writeByte(typeSetListpack)
	b.writeString("packed:overflow_lp")
	b.writeString(makeListpackBlob(0xFFFF, 64))

	b.writeEOFWithCRC()

	rep, err := Analyze(bytes.NewReader(b.bytes()), "packed_counts.rdb", Options{DB: -1, TopKeysN: 20, Now: now})
	if err != nil {
		t.Fatalf("Analyze packed counts failed: %v", err)
	}
	elemsByKey := make(map[string]int64, len(rep.TopKeys))
	for _, bk := range rep.TopKeys {
		elemsByKey[bk.Key] = bk.Elements
	}

	want := map[string]int64{
		"packed:intset":      42,
		"packed:hash_lp":     10,
		"packed:set_lp":      17,
		"packed:zset_lp":     7,
		"packed:hash_lpex":   5,
		"packed:hash_zl":     6,
		"packed:list_zl":     9,
		"packed:zset_zl":     4,
		"packed:ql1":         111,
		"packed:ql2":         70,
		"packed:overflow_lp": 0,
	}
	for k, w := range want {
		if got := elemsByKey[k]; got != w {
			t.Errorf("TopKeys[%q].Elements = %d, want %d", k, got, w)
		}
	}
}

func BenchmarkAnalyze50k(b *testing.B) {
	const numKeys = 50_000
	baseTime := time.Now().Add(time.Hour)
	rb := newRDBBuilder("0012")
	rb.writeAux("valkey-ver", "8.1.0")
	rb.writeSelectDB(0)
	rb.writeResizeDB(numKeys, numKeys/2)

	valSmall := "payload-value-0123456789abcdef"
	valMed := strings.Repeat("x", 128)
	for i := range numKeys {
		if i%2 == 0 {
			ttl := time.Duration((i%600)+10) * time.Second
			rb.writeExpireMS(uint64(baseTime.Add(ttl).UnixMilli()))
		}
		switch i % 5 {
		case 0:
			rb.writeKVString(fmt.Sprintf("sess:v2:%08x-e29b-41d4-a716-%012x", i, i), valSmall)
		case 1:
			rb.writeKVString(fmt.Sprintf("ratelimit:10.0.%d.%d:%d", (i>>8)&0xff, i&0xff, 1700000000+i), valSmall)
		case 2:
			rb.writeKVString(fmt.Sprintf("orders:%d:summary", i), valMed)
		case 3:
			rb.writeByte(typeHash)
			rb.writeString(fmt.Sprintf("user:%d:meta", i))
			rb.writeLen(2)
			rb.writeString("role")
			rb.writeString("member")
			rb.writeString("tier")
			rb.writeString("pro")
		case 4:
			rb.writeKVString(fmt.Sprintf("config:feature:flag_%d", i%20), valSmall)
		}
	}
	rb.writeEOFWithCRC()
	data := rb.bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := Analyze(bytes.NewReader(data), "bench.rdb", Options{})
		if err != nil {
			b.Fatalf("Analyze failed: %v", err)
		}
		if rep.SampledKeys != numKeys {
			b.Fatalf("SampledKeys=%d want %d", rep.SampledKeys, numKeys)
		}
	}
	if sec := b.Elapsed().Seconds(); sec > 0 {
		b.ReportMetric(float64(numKeys*b.N)/sec, "keys/s")
	}
}

func makeIncompressibleBytes(n int) []byte {
	out := make([]byte, n)
	for i := range n {
		out[i] = byte(33 + (i*17+3)%90)
	}
	return out
}

func makeLZFListpackWithClen(numElems uint16, bodyLen int) (compressed []byte, ulen uint64) {
	raw := make([]byte, 6+bodyLen)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(len(raw)&0x7fffffff))
	binary.LittleEndian.PutUint16(raw[4:6], numElems)
	copy(raw[6:], makeIncompressibleBytes(bodyLen))
	return compressLZFSimple(raw), uint64(len(raw))
}

func makeLZFIntsetWithClen(length uint32, bodyLen int) (compressed []byte, ulen uint64) {
	raw := make([]byte, 8+bodyLen)
	binary.LittleEndian.PutUint32(raw[0:4], 4)
	binary.LittleEndian.PutUint32(raw[4:8], length)
	copy(raw[8:], makeIncompressibleBytes(bodyLen))
	return compressLZFSimple(raw), uint64(len(raw))
}

func TestLZFPackedCollectionsWithLargeCompressedHeaders(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	// Short malformed LZF packed-string stream must fail cleanly without panicking.
	if _, err := Analyze(bytes.NewReader([]byte("REDIS0010\x10\x00\xc300")), "short-lzf.rdb", Options{DB: -1, Now: now}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for malformed short LZF packed blob, got %v", err)
	}

	for _, bodyLen := range []int{24, 96} {
		t.Run(fmt.Sprintf("body_%d", bodyLen), func(t *testing.T) {
			b := newRDBBuilder("0012")
			b.writeSelectDB(0)

			// HashListpack (0x10)
			hlpComp, hlpUlen := makeLZFListpackWithClen(14, bodyLen)
			if len(hlpComp) <= 16 {
				t.Fatalf("expected compressed len > 16, got %d", len(hlpComp))
			}
			b.writeByte(typeHashListpack)
			b.writeString("lzf:hlp")
			b.writeLZFString(hlpComp, hlpUlen)

			// ZSetListpack (0x11)
			zlpComp, zlpUlen := makeLZFListpackWithClen(10, bodyLen)
			b.writeByte(typeZSetListpack)
			b.writeString("lzf:zlp")
			b.writeLZFString(zlpComp, zlpUlen)

			// ZSet2 (0x05) with LZF-compressed member string
			zMember := makeIncompressibleBytes(bodyLen + 8)
			zMemberComp := compressLZFSimple(zMember)
			b.writeByte(typeZSet2)
			b.writeString("lzf:zset2")
			b.writeLen(1)
			b.writeLZFString(zMemberComp, uint64(len(zMember)))
			var score [8]byte
			binary.LittleEndian.PutUint64(score[:], math.Float64bits(4.2))
			b.buf.Write(score[:])

			// SetIntset (0x0b)
			isComp, isUlen := makeLZFIntsetWithClen(19, bodyLen)
			b.writeByte(typeSetIntset)
			b.writeString("lzf:intset")
			b.writeLZFString(isComp, isUlen)

			// ListQuicklist2 (0x12) with LZF-compressed packed listpack node
			qlComp, qlUlen := makeLZFListpackWithClen(11, bodyLen)
			b.writeByte(typeListQuicklist2)
			b.writeString("lzf:ql2")
			b.writeLen(1)
			b.writeLen(quicklistContainerPacked)
			b.writeLZFString(qlComp, qlUlen)

			b.writeEOFWithCRC()

			rep, err := Analyze(bytes.NewReader(b.bytes()), "lzf-packed.rdb", Options{DB: -1, TopKeysN: 10, Now: now})
			if err != nil {
				t.Fatalf("Analyze failed for bodyLen=%d: %v", bodyLen, err)
			}
			if rep.TotalDBKeys != 5 {
				t.Fatalf("TotalDBKeys = %d, want 5", rep.TotalDBKeys)
			}
			elems := make(map[string]int64, len(rep.TopKeys))
			for _, tk := range rep.TopKeys {
				elems[tk.Key] = tk.Elements
			}
			if elems["lzf:hlp"] != 7 || elems["lzf:zlp"] != 5 || elems["lzf:zset2"] != 1 || elems["lzf:intset"] != 19 || elems["lzf:ql2"] != 11 {
				t.Fatalf("unexpected LZF element counts for bodyLen=%d: %+v", bodyLen, elems)
			}
		})
	}

	// ValkeyHash2 (0x16) with LZF-compressed field and value strings (clen > 16 and > 64).
	for _, bodyLen := range []int{24, 96} {
		bv := newValkeyRDBBuilder("080")
		bv.writeAux("valkey-ver", "9.0.0")
		bv.writeSelectDB(0)
		bv.writeByte(typeHashMetadataPreGA)
		bv.writeString("lzf:valkey_hash2")
		bv.writeLen(1)
		fRaw := makeIncompressibleBytes(bodyLen)
		vRaw := makeIncompressibleBytes(bodyLen + 16)
		bv.writeLZFString(compressLZFSimple(fRaw), uint64(len(fRaw)))
		bv.writeLZFString(compressLZFSimple(vRaw), uint64(len(vRaw)))
		var noTTL [8]byte
		binary.LittleEndian.PutUint64(noTTL[:], math.MaxUint64)
		bv.buf.Write(noTTL[:])
		bv.writeEOFWithCRC()

		rep, err := Analyze(bytes.NewReader(bv.bytes()), "valkey-lzf.rdb", Options{DB: -1, Now: now})
		if err != nil {
			t.Fatalf("Analyze ValkeyHash2 LZF bodyLen=%d failed: %v", bodyLen, err)
		}
		if rep.TotalDBKeys != 1 || rep.TypeCounts["hash"] != 1 {
			t.Fatalf("unexpected ValkeyHash2 LZF report: %+v", rep)
		}
	}
}

func TestSlicingBy8CRC64MatchesBytewise(t *testing.T) {
	bytewise := func(data []byte) uint64 {
		var c jonesCRC64
		for _, b := range data {
			c.writeByte(b)
		}
		return c.Sum64()
	}

	buf := make([]byte, 260)
	for i := range buf {
		buf[i] = byte((i*31 + 17) & 0xff)
	}
	for n := 0; n <= 257; n++ {
		sub := buf[:n]
		got := jonesCRC64Sum(sub)
		want := bytewise(sub)
		if got != want {
			t.Fatalf("len=%d: slicing-by-8=0x%016x != bytewise=0x%016x", n, got, want)
		}
	}
	// Verify streaming chunked writes across odd chunk sizes match one-shot CRC64.
	var streamed jonesCRC64
	chunks := []int{1, 3, 7, 8, 9, 15, 16, 17, 33, 64, 87}
	off := 0
	for _, sz := range chunks {
		if off+sz > len(buf) {
			sz = len(buf) - off
		}
		_, _ = streamed.Write(buf[off : off+sz])
		off += sz
	}
	_, _ = streamed.Write(buf[off:])
	if streamed.Sum64() != bytewise(buf) {
		t.Fatalf("streamed CRC64 0x%016x != bytewise 0x%016x", streamed.Sum64(), bytewise(buf))
	}
}

func TestMemoryCalibrationValkeyHash2Quicklist2AndStreams(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	// Valkey 9 Hash2: non-expiring fields avoid expiry overhead; expiring fields incur it.
	bv := newValkeyRDBBuilder("080")
	bv.writeAux("valkey-ver", "9.0.0")
	bv.writeSelectDB(0)

	const numFields = 50
	writeValkeyHash := func(key string, expireAt uint64) {
		bv.writeByte(typeHashMetadataPreGA)
		bv.writeString(key)
		bv.writeLen(numFields)
		var expBuf [8]byte
		binary.LittleEndian.PutUint64(expBuf[:], expireAt)
		for i := range numFields {
			bv.writeString(fmt.Sprintf("field_%04d", i))
			bv.writeString(fmt.Sprintf("value_%04d", i))
			bv.buf.Write(expBuf[:])
		}
	}
	writeValkeyHash("vh:noexp", math.MaxUint64)
	writeValkeyHash("vh:withexp", uint64(now.Add(10*time.Minute).UnixMilli()))
	bv.writeEOFWithCRC()

	repV, err := Analyze(bytes.NewReader(bv.bytes()), "valkey9-cal.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze Valkey 9 hash2 failed: %v", err)
	}
	vBytes := make(map[string]int64, len(repV.Prefixes))
	for _, p := range repV.Prefixes {
		vBytes[p.Pattern] = p.EstBytes
	}
	if vBytes["vh:noexp"] <= 0 || vBytes["vh:noexp"] >= vBytes["vh:withexp"] {
		t.Fatalf("expected non-expiring Valkey hash2 (%dB) < expiring (%dB)", vBytes["vh:noexp"], vBytes["vh:withexp"])
	}
	// Non-expiring 50-field hash (10B field + 10B val) should be ~1.8-2.2 KiB, well under old ~4.4 KiB overestimate.
	if vBytes["vh:noexp"] > 2500 {
		t.Fatalf("non-expiring Valkey hash2 overestimated at %dB", vBytes["vh:noexp"])
	}

	// Redis 7.4 HashMetadata, single-node vs multi-node Quicklist2, and Stream 4096B slab floor.
	br := newRDBBuilder("0012")
	br.writeAux("redis-ver", "7.4.0")
	br.writeSelectDB(0)

	// HashMetadata: 10 fields with ttl=0 vs 10 fields with ttl=60000
	writeRedisHashMeta := func(key string, ttl uint64) {
		br.writeByte(typeHashMetadata)
		br.writeString(key)
		br.buf.Write(make([]byte, 8))
		br.writeLen(10)
		for i := range 10 {
			br.writeLen(ttl)
			br.writeString(fmt.Sprintf("f%d", i))
			br.writeString(fmt.Sprintf("v%d", i))
		}
	}
	writeRedisHashMeta("rhm:noexp", 0)
	writeRedisHashMeta("rhm:exp", 60000)

	// Single-node packed quicklist2 avoids +88B quicklist wrapper overhead.
	br.writeByte(typeListQuicklist2)
	br.writeString("ql2:single")
	br.writeLen(1)
	br.writeLen(quicklistContainerPacked)
	br.writeString(makeListpackBlob(3, 58)) // total 64B

	// Two-node packed quicklist2 includes quicklist + node headers.
	br.writeByte(typeListQuicklist2)
	br.writeString("ql2:multi")
	br.writeLen(2)
	br.writeLen(quicklistContainerPacked)
	br.writeString(makeListpackBlob(3, 58)) // 64B
	br.writeLen(quicklistContainerPacked)
	br.writeString(makeListpackBlob(3, 58)) // 64B

	// Stream with a small 150B serialized listpack gets the 4096B jemalloc slab floor.
	br.writeByte(typeStreamListpacks3)
	br.writeString("st:slab")
	br.writeLen(1)
	br.writeString("0123456789abcdef")
	br.writeString(strings.Repeat("x", 150))
	for range 8 {
		br.writeLen(1)
	}
	br.writeLen(0)
	br.writeEOFWithCRC()

	repR, err := Analyze(bytes.NewReader(br.bytes()), "redis74-cal.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze Redis 7.4 calibration failed: %v", err)
	}
	rBytes := make(map[string]int64, len(repR.Prefixes))
	for _, p := range repR.Prefixes {
		rBytes[p.Pattern] = p.EstBytes
	}
	if diff := rBytes["rhm:exp"] - rBytes["rhm:noexp"]; diff != 10*(hashExEntryBytes-hashEntryBytes) {
		t.Fatalf("expected 10-field Redis hash metadata expiry delta = %dB, got %dB", 10*(hashExEntryBytes-hashEntryBytes), diff)
	}
	wantSingleQL2 := jemallocSize(dictEntryBytes) + sdsSize(int64(len("ql2:single"))) + robjBytes + jemallocSize(64)
	if rBytes["ql2:single"] != wantSingleQL2 {
		t.Fatalf("single-node quicklist2 = %dB, want %dB (no +88B wrapper)", rBytes["ql2:single"], wantSingleQL2)
	}
	wantMultiQL2 := jemallocSize(dictEntryBytes) + sdsSize(int64(len("ql2:multi"))) + robjBytes + quicklistStructBytes + 2*(quicklistNodeBytes+jemallocSize(64))
	if rBytes["ql2:multi"] != wantMultiQL2 {
		t.Fatalf("multi-node quicklist2 = %dB, want %dB", rBytes["ql2:multi"], wantMultiQL2)
	}
	if rBytes["st:slab"] < 4096 {
		t.Fatalf("stream with non-empty listpack = %dB, want >= 4096B slab floor", rBytes["st:slab"])
	}
}

func TestAnalyzeGzipAndStdin(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	b := newRDBBuilder("0012")
	b.writeAux("valkey-ver", "8.1.0")
	b.writeSelectDB(0)
	b.writeKVString("item:1", "small")
	b.writeKVString("item:2", strings.Repeat("z", 512))
	b.writeEOFWithCRC()
	raw := b.bytes()

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	gzBytes := gzBuf.Bytes()

	repRaw, err := Analyze(bytes.NewReader(raw), "dump.rdb", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze raw failed: %v", err)
	}

	// Stream gzip via Analyze
	repGz, err := Analyze(bytes.NewReader(gzBytes), "dump.rdb.gz", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("Analyze gzip stream failed: %v", err)
	}
	if repGz.TotalDBKeys != repRaw.TotalDBKeys || repGz.EstTotalBytes != repRaw.EstTotalBytes {
		t.Fatalf("gzip report mismatch: got total=%d bytes=%d, want total=%d bytes=%d",
			repGz.TotalDBKeys, repGz.EstTotalBytes, repRaw.TotalDBKeys, repRaw.EstTotalBytes)
	}

	// Verify MinKeyBytes <= Avg <= MaxKeyBytes on item:<int>
	if len(repRaw.Prefixes) != 1 {
		t.Fatalf("expected 1 prefix, got %d", len(repRaw.Prefixes))
	}
	p := repRaw.Prefixes[0]
	avg := p.EstBytes / p.EstKeys
	if p.MinKeyBytes <= 0 || p.MinKeyBytes >= p.MaxKeyBytes || p.MinKeyBytes > avg || avg > p.MaxKeyBytes {
		t.Fatalf("invalid MinKeyBytes/Avg/MaxKeyBytes: min=%d avg=%d max=%d", p.MinKeyBytes, avg, p.MaxKeyBytes)
	}

	// File .rdb.gz via AnalyzeFile
	gzPath := filepath.Join(t.TempDir(), "dump.rdb.gz")
	if err := os.WriteFile(gzPath, gzBytes, 0o600); err != nil {
		t.Fatalf("write .rdb.gz: %v", err)
	}
	repFileGz, err := AnalyzeFile(gzPath, Options{DB: -1, Now: now})
	if err != nil || repFileGz.TotalDBKeys != 2 || repFileGz.Target != gzPath {
		t.Fatalf("AnalyzeFile .rdb.gz failed: rep=%+v err=%v", repFileGz, err)
	}

	// Corrupt gzip payload returns BadRequest.
	if _, err := Analyze(bytes.NewReader([]byte{0x1f, 0x8b, 0xff, 0xff}), "bad.rdb.gz", Options{DB: -1}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for corrupt gzip stream, got %v", err)
	}

	// Stdin "-" reads gzipped RDB stream and sets Target="stdin".
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	origStdin := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = pr.Close()
	})
	go func() {
		_, _ = pw.Write(gzBytes)
		_ = pw.Close()
	}()
	repStdin, err := AnalyzeFile("-", Options{DB: -1, Now: now})
	if err != nil {
		t.Fatalf("AnalyzeFile stdin failed: %v", err)
	}
	if repStdin.Target != "stdin" || repStdin.TotalDBKeys != 2 || repStdin.EstTotalBytes != repRaw.EstTotalBytes {
		t.Fatalf("unexpected stdin report: %+v", repStdin)
	}
}
