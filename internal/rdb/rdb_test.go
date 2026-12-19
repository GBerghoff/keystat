package rdb

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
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

	// 22 & 24: Hash-Metadata (pre-GA & GA)
	for _, hm := range []struct {
		typ byte
		key string
	}{
		{typeHashMetadataPreGA, "t:hash:meta22"},
		{typeHashMetadata, "t:hash:meta24"},
	} {
		b.writeByte(hm.typ)
		b.writeString(hm.key)
		b.buf.Write(make([]byte, 8)) // min_expire
		b.writeLen(2)
		b.writeLen(0) // no field ttl
		b.writeString("f1")
		b.writeString("v1")
		b.writeLen(5000) // ttl
		b.writeString("f2")
		b.writeString("v2")
	}

	// 23 & 25: Hash-Listpack-Ex (pre-GA & GA)
	for _, hx := range []struct {
		typ byte
		key string
	}{
		{typeHashListpackExPreGA, "t:hash:lpex23"},
		{typeHashListpackEx, "t:hash:lpex25"},
	} {
		b.writeByte(hx.typ)
		b.writeString(hx.key)
		b.buf.Write(make([]byte, 8)) // min_expire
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

	// LZF bomb in RDB stream (> 128 MiB uncompressed cap) must be rejected without OOM.
	b := newRDBBuilder("0011")
	b.writeSelectDB(0)
	b.writeByte(typeString)
	b.writeString("bomb")
	b.writeByte(lenEncVal | encLZF)
	b.writeLen(4)                        // clen
	b.writeLen(maxLZFUncompressed + 100) // ulen exceeds 128 MiB cap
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

	// 1. All DBs, default sort ("mem")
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
	// Verify PII safety on all ExampleKey entries.
	for _, p := range rep.Prefixes {
		if strings.Contains(p.ExampleKey, "550e8400") ||
			strings.Contains(p.ExampleKey, "alice@example.com") ||
			strings.Contains(p.ExampleKey, "eyJhbGci") ||
			strings.Contains(p.ExampleKey, "sk-abcdef1234567890ABCD") {
			t.Errorf("ExampleKey leaked sensitive token: %q (pattern %q)", p.ExampleKey, p.Pattern)
		}
	}

	// 2. SortBy "keys" + TopN = 2
	repKeys, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "keys", TopN: 2, Now: now})
	if err != nil {
		t.Fatalf("Analyze sort keys failed: %v", err)
	}
	if len(repKeys.Prefixes) != 2 || repKeys.Prefixes[0].Pattern != "cache:item:<int>" {
		t.Fatalf("unexpected sort=keys result: %+v", repKeys.Prefixes)
	}

	// 3. SortBy "nottl"
	repNoTTL, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "nottl", Now: now})
	if err != nil {
		t.Fatalf("Analyze sort nottl failed: %v", err)
	}
	if repNoTTL.Prefixes[0].Pattern != "sess:<uuid>" || repNoTTL.Prefixes[0].NoTTLKeys != 2 {
		t.Fatalf("unexpected sort=nottl first prefix: %+v", repNoTTL.Prefixes[0])
	}

	// 4. SortBy "idle"
	repIdle, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, SortBy: "idle", Now: now})
	if err != nil {
		t.Fatalf("Analyze sort idle failed: %v", err)
	}
	if repIdle.Prefixes[0].Pattern != "cache:item:<int>" || repIdle.Prefixes[0].IdleP95Seconds != 5000 || repIdle.Prefixes[0].IdleP50Seconds != 2000 {
		t.Fatalf("unexpected sort=idle first prefix: %+v", repIdle.Prefixes[0])
	}

	// 5. Filter by DB = 1
	repDB1, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: 1, Now: now})
	if err != nil {
		t.Fatalf("Analyze DB=1 failed: %v", err)
	}
	if len(repDB1.Databases) != 1 || repDB1.Databases[0].DB != 1 || repDB1.TotalDBKeys != 3 {
		t.Fatalf("unexpected DB=1 report: %+v", repDB1)
	}

	// 6. Filter by Pattern glob (* and ?) matching raw key OR collapsed pattern
	repPat, err := Analyze(bytes.NewReader(raw), "prod.rdb", Options{DB: -1, Pattern: "sess:<u?id>", Now: now})
	if err != nil {
		t.Fatalf("Analyze Pattern failed: %v", err)
	}
	if repPat.SampledKeys != 2 || repPat.TotalDBKeys != 8 || len(repPat.Prefixes) != 1 {
		t.Fatalf("unexpected Pattern report: sampled=%d total=%d prefixes=%d", repPat.SampledKeys, repPat.TotalDBKeys, len(repPat.Prefixes))
	}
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

func TestExtraEdgeCasesAndTieBreakers(t *testing.T) {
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
	// nearestRank empty slice.
	if nearestRank(nil, 0.5) != 0 {
		t.Fatalf("expected 0 for empty nearestRank")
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
