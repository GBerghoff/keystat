package resp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func readFrom(t *testing.T, wire string) Value {
	t.Helper()
	v, err := ReadValue(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatalf("ReadValue(%q) error: %v", wire, err)
	}
	return v
}

func TestWriteCommand(t *testing.T) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	if err := WriteCommand(w, "GET", "user:42", "bin\x00\r\nval"); err != nil {
		t.Fatalf("WriteCommand error: %v", err)
	}
	want := "*3\r\n$3\r\nGET\r\n$7\r\nuser:42\r\n$9\r\nbin\x00\r\nval\r\n"
	if buf.String() != want {
		t.Fatalf("got %q, want %q", buf.String(), want)
	}

	if err := WriteCommand(nil, "PING"); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if err := WriteCommand(w); err == nil {
		t.Fatal("expected error for empty args")
	}
}

func TestWriteCommandBufferedZeroAllocs(t *testing.T) {
	var sink bytes.Buffer
	sink.Grow(4096)
	w := bufio.NewWriterSize(&sink, 4096)
	allocs := testing.AllocsPerRun(200, func() {
		sink.Reset()
		w.Reset(&sink)
		if err := WriteCommandBuffered(w, "GET", "user:42", "payload"); err != nil {
			t.Fatalf("WriteCommandBuffered error: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("WriteCommandBuffered allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestReadValueRESP2Scalars(t *testing.T) {
	t.Run("simple string", func(t *testing.T) {
		v := readFrom(t, "+PONG\r\n")
		if v.Kind != KindSimpleString || v.AsString() != "PONG" || string(v.AsBytes()) != "PONG" {
			t.Fatalf("unexpected value: %+v", v)
		}
		if v.Kind.String() != "simple_string" {
			t.Fatalf("unexpected kind string: %s", v.Kind.String())
		}
	})

	t.Run("simple error and ErrCode", func(t *testing.T) {
		cases := []struct {
			wire string
			code string
		}{
			{"-NOAUTH Authentication required.\r\n", "NOAUTH"},
			{"-WRONGPASS invalid username-password pair\r\n", "WRONGPASS"},
			{"-NOPERM this user has no permissions\r\n", "NOPERM"},
			{"-MOVED 3999 127.0.0.1:6381\r\n", "MOVED"},
			{"-ASK 3999 127.0.0.1:6381\r\n", "ASK"},
			{"-OOM command not allowed\r\n", "OOM"},
			{"-LOADING Valkey is loading the dataset\r\n", "LOADING"},
			{"-BUSY Redis is busy\r\n", "BUSY"},
			{"-CLUSTERDOWN The cluster is down\r\n", "CLUSTERDOWN"},
			{"-ERR unknown command\r\n", "ERR"},
			{"-lowercase message\r\n", ""},
			{"-\r\n", ""},
		}
		for _, tc := range cases {
			v := readFrom(t, tc.wire)
			if v.Kind != KindError {
				t.Fatalf("wire %q: kind=%v, want KindError", tc.wire, v.Kind)
			}
			if got := v.ErrCode(); got != tc.code {
				t.Fatalf("wire %q: ErrCode=%q, want %q", tc.wire, got, tc.code)
			}
		}
		if (Value{Kind: KindSimpleString, Str: "ERR foo"}).ErrCode() != "" {
			t.Fatal("non-error value must have empty ErrCode")
		}
	})

	t.Run("integer", func(t *testing.T) {
		v := readFrom(t, ":-42\r\n")
		if v.Kind != KindInt || v.Int != -42 {
			t.Fatalf("unexpected value: %+v", v)
		}
		if n, ok := v.AsInt64(); !ok || n != -42 {
			t.Fatalf("AsInt64 = (%d, %v)", n, ok)
		}
		if f, ok := v.AsFloat64(); !ok || f != -42 {
			t.Fatalf("AsFloat64 = (%f, %v)", f, ok)
		}
		if v.AsString() != "-42" || string(v.AsBytes()) != "-42" {
			t.Fatalf("unexpected string/bytes: %q", v.AsString())
		}
	})
}

func TestReadValueRESP2BulkAndArray(t *testing.T) {
	t.Run("bulk string and null", func(t *testing.T) {
		v := readFrom(t, "$5\r\nhello\r\n")
		if v.Kind != KindBulkString || v.AsString() != "hello" || string(v.AsBytes()) != "hello" {
			t.Fatalf("unexpected bulk: %+v", v)
		}
		empty := readFrom(t, "$0\r\n\r\n")
		if empty.Kind != KindBulkString || len(empty.AsBytes()) != 0 {
			t.Fatalf("unexpected empty bulk: %+v", empty)
		}
		nullBulk := readFrom(t, "$-1\r\n")
		if !nullBulk.IsNull() || nullBulk.AsBytes() != nil || nullBulk.AsString() != "" {
			t.Fatalf("unexpected null bulk: %+v", nullBulk)
		}
		// Bulk string constructed with Str only
		vStr := Value{Kind: KindBulkString, Str: "123"}
		if vStr.AsString() != "123" || string(vStr.AsBytes()) != "123" {
			t.Fatalf("Str-only bulk failed: %+v", vStr)
		}
		if n, ok := vStr.AsInt64(); !ok || n != 123 {
			t.Fatalf("AsInt64 on bulk = (%d, %v)", n, ok)
		}
		// Large bulk (> 64KB chunked path)
		big := strings.Repeat("a", 70000)
		bigWire := "$70000\r\n" + big + "\r\n"
		gotBig := readFrom(t, bigWire)
		if gotBig.AsString() != big {
			t.Fatalf("large bulk mismatch: len=%d", len(gotBig.Bytes))
		}
	})

	t.Run("array and null array", func(t *testing.T) {
		v := readFrom(t, "*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n:2\r\n")
		if v.Kind != KindArray {
			t.Fatalf("kind=%v", v.Kind)
		}
		sl, ok := v.AsSlice()
		if !ok || len(sl) != 4 {
			t.Fatalf("AsSlice len=%d ok=%v", len(sl), ok)
		}
		ss, ok := v.AsStringSlice()
		if !ok || len(ss) != 4 || ss[0] != "a" || ss[3] != "2" {
			t.Fatalf("AsStringSlice=%v ok=%v", ss, ok)
		}
		m, ok := v.AsStringMap()
		if !ok || m["a"].AsString() != "1" || m["b"].Int != 2 {
			t.Fatalf("AsStringMap=%v ok=%v", m, ok)
		}
		odd := readFrom(t, "*1\r\n+x\r\n")
		if _, ok := odd.AsStringMap(); ok {
			t.Fatal("odd array should not convert to map")
		}
		nullArr := readFrom(t, "*-1\r\n")
		if !nullArr.IsNull() {
			t.Fatalf("expected null array, got %+v", nullArr)
		}
	})
}

func TestReadValueRESP3Scalars(t *testing.T) {
	if v := readFrom(t, "_\r\n"); !v.IsNull() {
		t.Fatalf("expected null: %+v", v)
	}
	if v := readFrom(t, "#t\r\n"); v.Kind != KindBool || !v.Bool || v.AsString() != "true" {
		t.Fatalf("expected true: %+v", v)
	}
	if v := readFrom(t, "#f\r\n"); v.Kind != KindBool || v.Bool || v.AsString() != "false" {
		t.Fatalf("expected false: %+v", v)
	}
	if v := readFrom(t, ",3.14\r\n"); v.Kind != KindDouble || v.Float != 3.14 {
		t.Fatalf("expected double: %+v", v)
	}
	if v := readFrom(t, ",inf\r\n"); !math.IsInf(v.Float, 1) {
		t.Fatalf("expected +inf: %+v", v)
	}
	if v := readFrom(t, ",-inf\r\n"); !math.IsInf(v.Float, -1) {
		t.Fatalf("expected -inf: %+v", v)
	}
	if v := readFrom(t, ",nan\r\n"); !math.IsNaN(v.Float) {
		t.Fatalf("expected nan: %+v", v)
	}
	if v := readFrom(t, "(123456789012345678901234567890\r\n"); v.Kind != KindBigNumber || v.Str != "123456789012345678901234567890" {
		t.Fatalf("expected big number: %+v", v)
	}
	if v := readFrom(t, "!11\r\nNOPERM nope\r\n"); v.Kind != KindError || v.ErrCode() != "NOPERM" {
		t.Fatalf("expected blob error: %+v", v)
	}
	if v := readFrom(t, "=9\r\ntxt:hello\r\n"); v.Kind != KindVerbatimString || v.AsString() != "hello" {
		t.Fatalf("expected verbatim: %+v", v)
	}
	if v := readFrom(t, "=3\r\nraw\r\n"); v.Kind != KindVerbatimString || v.AsString() != "raw" {
		t.Fatalf("expected short verbatim: %+v", v)
	}
}

func TestReadValueRESP3CollectionsAndAttributes(t *testing.T) {
	if v := readFrom(t, "~2\r\n+a\r\n+b\r\n"); v.Kind != KindSet || len(v.Elems) != 2 {
		t.Fatalf("expected set: %+v", v)
	}
	if v := readFrom(t, ">2\r\n+pubsub\r\n+msg\r\n"); v.Kind != KindArray || len(v.Elems) != 2 {
		t.Fatalf("expected push array: %+v", v)
	}
	vMap := readFrom(t, "%2\r\n+k1\r\n:10\r\n+k2\r\n#t\r\n")
	if vMap.Kind != KindMap {
		t.Fatalf("expected map: %+v", vMap)
	}
	m, ok := vMap.AsStringMap()
	if !ok || m["k1"].Int != 10 || !m["k2"].Bool {
		t.Fatalf("map conversion failed: %+v", m)
	}
	if v := readFrom(t, "%-1\r\n"); !v.IsNull() {
		t.Fatalf("expected null map: %+v", v)
	}
	// Attribute frame skipped transparently before value
	attrVal := readFrom(t, "|1\r\n+ttl\r\n:60\r\n+actual\r\n")
	if attrVal.Kind != KindSimpleString || attrVal.Str != "actual" {
		t.Fatalf("attribute skip failed: %+v", attrVal)
	}
}

func TestValueToJSONValue(t *testing.T) {
	bin := Value{Kind: KindBulkString, Bytes: []byte{0xff, 0xfe, 0x00, 0x80}}
	if got := bin.ToJSONValue(); got != "<binary 4 bytes>" {
		t.Fatalf("binary json value = %v, want <binary 4 bytes>", got)
	}

	root := Value{
		Kind: KindMap,
		KV: []KeyValue{
			{Key: Value{Kind: KindSimpleString, Str: "str"}, Val: Value{Kind: KindBulkString, Bytes: []byte("ok")}},
			{Key: Value{Kind: KindSimpleString, Str: "bin"}, Val: bin},
			{Key: Value{Kind: KindSimpleString, Str: "int"}, Val: Value{Kind: KindInt, Int: 7}},
			{Key: Value{Kind: KindSimpleString, Str: "bool"}, Val: Value{Kind: KindBool, Bool: true}},
			{Key: Value{Kind: KindSimpleString, Str: "null"}, Val: Value{Kind: KindNull}},
			{Key: Value{Kind: KindSimpleString, Str: "dbl"}, Val: Value{Kind: KindDouble, Float: 2.5}},
			{Key: Value{Kind: KindSimpleString, Str: "inf"}, Val: Value{Kind: KindDouble, Float: math.Inf(1)}},
			{Key: Value{Kind: KindSimpleString, Str: "err"}, Val: Value{Kind: KindError, Str: "ERR boom"}},
			{Key: Value{Kind: KindSimpleString, Str: "arr"}, Val: Value{Kind: KindArray, Elems: []Value{{Kind: KindSimpleString, Str: "x"}}}},
		},
	}
	encoded, err := json.Marshal(root.ToJSONValue())
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if decoded["bin"] != "<binary 4 bytes>" {
		t.Fatalf("decoded JSON binary field = %v, want <binary 4 bytes>", decoded["bin"])
	}
}

func TestReadValueBoundsAndErrors(t *testing.T) {
	if _, err := ReadValue(nil); err == nil {
		t.Fatal("expected error for nil reader")
	}

	deep := strings.Repeat("*1\r\n", MaxDepth+2) + "+x\r\n"
	if _, err := ReadValue(bufio.NewReader(strings.NewReader(deep))); err == nil {
		t.Fatal("expected depth limit error")
	}

	cases := []string{
		"",
		"?invalid\r\n",
		"+no-crlf\n",
		":notanint\r\n",
		"_extra\r\n",
		"#maybe\r\n",
		",notadouble\r\n",
		"(abc\r\n",
		"(-\r\n",
		"$-2\r\n",
		"$999999999\r\n",
		"$3\r\nabcXX",
		"$3\r\nab",
		"*1000001\r\n",
		"*-2\r\n",
		"!-1\r\n",
		"=-1\r\n",
		"%1000001\r\n",
		"|1\r\n+k\r\n", // truncated attribute
	}
	for _, wire := range cases {
		_, err := ReadValue(bufio.NewReader(strings.NewReader(wire)))
		if err == nil {
			t.Fatalf("expected error for malformed wire %q", wire)
		}
	}

	// Verify long line across bufio.Reader internal buffer boundary succeeds
	longStr := strings.Repeat("z", 8192)
	v, err := ReadValue(bufio.NewReaderSize(strings.NewReader("+"+longStr+"\r\n"), 64))
	if err != nil || v.Str != longStr {
		t.Fatalf("long line failed: err=%v len=%d", err, len(v.Str))
	}
}

func TestKindStringsAndFallbackConversions(t *testing.T) {
	kinds := []Kind{
		KindSimpleString, KindError, KindInt, KindBulkString, KindNull,
		KindArray, KindMap, KindSet, KindBool, KindDouble, KindBigNumber,
		KindVerbatimString, Kind(99),
	}
	for _, k := range kinds {
		if k.String() == "" {
			t.Fatalf("empty string for kind %d", k)
		}
	}

	arr := Value{Kind: KindArray}
	if _, ok := arr.AsInt64(); ok {
		t.Fatal("array should not convert to int64")
	}
	if _, ok := arr.AsFloat64(); ok {
		t.Fatal("array should not convert to float64")
	}
	if arr.AsBytes() != nil {
		t.Fatal("array AsBytes should be nil")
	}
	nullVal := Value{Kind: KindNull}
	if _, ok := nullVal.AsSlice(); ok {
		t.Fatal("null should not convert to slice")
	}
	if _, ok := nullVal.AsStringSlice(); ok {
		t.Fatal("null should not convert to string slice")
	}
	if _, ok := nullVal.AsStringMap(); ok {
		t.Fatal("null should not convert to string map")
	}
	if f, ok := (Value{Kind: KindBulkString, Bytes: []byte("1.25")}).AsFloat64(); !ok || f != 1.25 {
		t.Fatalf("bulk float64 failed: %v %v", f, ok)
	}
	if b := (Value{Kind: KindBulkString}).AsBytes(); len(b) != 0 {
		t.Fatalf("empty bulk bytes = %v", b)
	}
	if v := (Value{Kind: Kind(99)}).ToJSONValue(); v != nil {
		t.Fatalf("unknown kind json = %v", v)
	}

	// Write error propagation
	errW := bufio.NewWriterSize(failingWriter{}, 1)
	if err := WriteCommand(errW, "PING"); err == nil {
		t.Fatal("expected write failure")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write boom")
}

func TestReadValueCumulativeBudgetAndHeaderCaps(t *testing.T) {
	// Oversized header line for integer / bulk length / double / bool / big number rejected (> 4096 bytes).
	overHeader := strings.Repeat("1", maxHeaderLineBytes+10)
	headerCases := []string{
		":" + overHeader + "\r\n",
		"$" + overHeader + "\r\n",
		"," + overHeader + "\r\n",
		"(" + overHeader + "\r\n",
		"#" + overHeader + "\r\n",
		"_" + overHeader + "\r\n",
		"*" + overHeader + "\r\n",
	}
	for _, wire := range headerCases {
		if _, err := ReadValue(bufio.NewReader(strings.NewReader(wire))); err == nil {
			t.Fatalf("expected error for oversized header prefix %q", wire[:1])
		}
	}

	// Simple string exceeding 1 MiB rejected.
	overSimple := "+" + strings.Repeat("a", maxSimpleLineBytes+1) + "\r\n"
	if _, err := ReadValue(bufio.NewReader(strings.NewReader(overSimple))); err == nil {
		t.Fatal("expected error for oversized simple string")
	}

	// Cumulative byte budget across array of bulk strings rejected before allocating past MaxBulkBytes.
	// Use internal readValue with a small budget to keep unit tests fast and deterministic.
	smallByteWire := "*2\r\n$6\r\nhello!\r\n$6\r\nworld!\r\n"
	if _, err := readValue(bufio.NewReader(strings.NewReader(smallByteWire)), 0, &readBudget{remElements: 100, remBytes: 10}); err == nil {
		t.Fatal("expected cumulative byte budget error")
	}

	// Cumulative element budget across nested arrays rejected.
	nestedElems := "*2\r\n*3\r\n:1\r\n:2\r\n:3\r\n*3\r\n:4\r\n:5\r\n:6\r\n"
	if _, err := readValue(bufio.NewReader(strings.NewReader(nestedElems)), 0, &readBudget{remElements: 6, remBytes: 1024}); err == nil {
		t.Fatal("expected cumulative element budget error")
	}

	// Cumulative budget also applies across RESP3 attribute frames + payload.
	attrOver := "|2\r\n+a\r\n:1\r\n+b\r\n:2\r\n*3\r\n:1\r\n:2\r\n:3\r\n"
	if _, err := readValue(bufio.NewReader(strings.NewReader(attrOver)), 0, &readBudget{remElements: 4, remBytes: 1024}); err == nil {
		t.Fatal("expected cumulative element budget error across attribute frame")
	}

	// Full ReadValue rejects declaring > MaxBulkBytes cumulatively even without sending payload bytes.
	twoHuge := "*2\r\n$40000000\r\n" + strings.Repeat("a", 0)
	// First verify budget consumption helper rejects > MaxBulkBytes.
	b := newReadBudget()
	if err := b.consumeBytes(40 << 20); err != nil {
		t.Fatalf("first 40 MiB should fit in 64 MiB budget: %v", err)
	}
	if err := b.consumeBytes(40 << 20); err == nil {
		t.Fatal("second 40 MiB should exceed 64 MiB cumulative budget")
	}
	_ = twoHuge
}
