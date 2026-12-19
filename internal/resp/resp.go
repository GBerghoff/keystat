// Package resp implements a bounded RESP2 and RESP3 wire encoder and decoder.
package resp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxBulkBytes caps the maximum size of a single RESP bulk, blob, or verbatim payload.
	MaxBulkBytes = 64 << 20
	// MaxElements caps the maximum number of elements in a RESP array, set, map, or push frame.
	MaxElements = 1_000_000
	// MaxDepth caps nested RESP aggregate recursion depth.
	MaxDepth = 32

	maxInitSliceCap    = 1024
	maxInitBufCap      = 64 << 10
	maxHeaderLineBytes = 4096
	maxSimpleLineBytes = 1 << 20
)

type readBudget struct {
	remElements int
	remBytes    int64
}

func newReadBudget() *readBudget {
	return &readBudget{
		remElements: MaxElements,
		remBytes:    MaxBulkBytes,
	}
}

func (b *readBudget) consumeElement() error {
	if b.remElements <= 0 {
		return fmt.Errorf("resp: cumulative elements exceed limit %d", MaxElements)
	}
	b.remElements--
	return nil
}

func (b *readBudget) consumeBytes(n int64) error {
	if n < 0 {
		return nil
	}
	if n > b.remBytes {
		return fmt.Errorf("resp: cumulative payload bytes exceed limit %d", MaxBulkBytes)
	}
	b.remBytes -= n
	return nil
}

// Kind identifies the RESP2 or RESP3 wire type of a Value.
type Kind uint8

const (
	// KindSimpleString represents a RESP simple string (+).
	KindSimpleString Kind = iota
	// KindError represents a RESP simple error (-) or RESP3 blob error (!).
	KindError
	// KindInt represents a RESP 64-bit signed integer (:).
	KindInt
	// KindBulkString represents a RESP bulk string ($).
	KindBulkString
	// KindNull represents a RESP2 null bulk/array (-1) or RESP3 null (_).
	KindNull
	// KindArray represents a RESP array (*) or push (>).
	KindArray
	// KindMap represents a RESP3 map (%).
	KindMap
	// KindSet represents a RESP3 set (~).
	KindSet
	// KindBool represents a RESP3 boolean (#).
	KindBool
	// KindDouble represents a RESP3 floating-point double (,).
	KindDouble
	// KindBigNumber represents a RESP3 arbitrary-precision integer (().
	KindBigNumber
	// KindVerbatimString represents a RESP3 verbatim string (=).
	KindVerbatimString
)

// String returns a human-readable name for k.
func (k Kind) String() string {
	switch k {
	case KindSimpleString:
		return "simple_string"
	case KindError:
		return "error"
	case KindInt:
		return "int"
	case KindBulkString:
		return "bulk_string"
	case KindNull:
		return "null"
	case KindArray:
		return "array"
	case KindMap:
		return "map"
	case KindSet:
		return "set"
	case KindBool:
		return "bool"
	case KindDouble:
		return "double"
	case KindBigNumber:
		return "big_number"
	case KindVerbatimString:
		return "verbatim_string"
	default:
		return fmt.Sprintf("unknown(%d)", k)
	}
}

// KeyValue represents a single entry in a RESP3 map.
type KeyValue struct {
	Key Value
	Val Value
}

// Value holds a decoded RESP2 or RESP3 value.
type Value struct {
	Kind  Kind
	Str   string
	Bytes []byte
	Int   int64
	Float float64
	Bool  bool
	Elems []Value
	KV    []KeyValue
}

// IsNull reports whether v is a RESP null value.
func (v Value) IsNull() bool {
	return v.Kind == KindNull
}

// AsString returns v formatted as a string.
func (v Value) AsString() string {
	switch v.Kind {
	case KindSimpleString, KindError, KindBigNumber, KindVerbatimString:
		return v.Str
	case KindBulkString:
		if v.Bytes != nil {
			return string(v.Bytes)
		}
		return v.Str
	case KindInt:
		return strconv.FormatInt(v.Int, 10)
	case KindDouble:
		return strconv.FormatFloat(v.Float, 'g', -1, 64)
	case KindBool:
		return strconv.FormatBool(v.Bool)
	default:
		return ""
	}
}

// AsBytes returns the raw byte representation of v, or nil for null/aggregate values.
func (v Value) AsBytes() []byte {
	switch v.Kind {
	case KindNull:
		return nil
	case KindBulkString:
		if v.Bytes != nil {
			return v.Bytes
		}
		if v.Str != "" {
			return []byte(v.Str)
		}
		return []byte{}
	case KindSimpleString, KindError, KindBigNumber, KindVerbatimString:
		return []byte(v.Str)
	case KindInt, KindDouble, KindBool:
		return []byte(v.AsString())
	default:
		return nil
	}
}

// AsInt64 converts integer or numeric string values into int64.
func (v Value) AsInt64() (int64, bool) {
	switch v.Kind {
	case KindInt:
		return v.Int, true
	case KindBulkString, KindSimpleString, KindBigNumber:
		n, err := strconv.ParseInt(strings.TrimSpace(v.AsString()), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// AsFloat64 converts numeric values into float64.
func (v Value) AsFloat64() (float64, bool) {
	switch v.Kind {
	case KindDouble:
		return v.Float, true
	case KindInt:
		return float64(v.Int), true
	case KindBulkString, KindSimpleString, KindBigNumber:
		f, err := strconv.ParseFloat(strings.TrimSpace(v.AsString()), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// AsSlice returns the elements of a RESP array or set.
func (v Value) AsSlice() ([]Value, bool) {
	if v.Kind == KindArray || v.Kind == KindSet {
		return v.Elems, true
	}
	return nil, false
}

// AsStringSlice converts a RESP array or set into a slice of strings.
func (v Value) AsStringSlice() ([]string, bool) {
	elems, ok := v.AsSlice()
	if !ok {
		return nil, false
	}
	out := make([]string, len(elems))
	for i, e := range elems {
		out[i] = e.AsString()
	}
	return out, true
}

// AsStringMap converts a RESP3 map or an even-length RESP2 key/value array into a string-keyed map.
func (v Value) AsStringMap() (map[string]Value, bool) {
	switch v.Kind {
	case KindMap:
		out := make(map[string]Value, len(v.KV))
		for _, kv := range v.KV {
			out[kv.Key.AsString()] = kv.Val
		}
		return out, true
	case KindArray:
		if len(v.Elems)%2 != 0 {
			return nil, false
		}
		out := make(map[string]Value, len(v.Elems)/2)
		for i := 0; i < len(v.Elems); i += 2 {
			out[v.Elems[i].AsString()] = v.Elems[i+1]
		}
		return out, true
	default:
		return nil, false
	}
}

// ErrCode extracts the leading uppercase RESP error code token (such as NOAUTH, WRONGPASS,
// NOPERM, MOVED, ASK, OOM, LOADING, BUSY, CLUSTERDOWN, or ERR).
func (v Value) ErrCode() string {
	if v.Kind != KindError {
		return ""
	}
	s := strings.TrimSpace(v.Str)
	if s == "" {
		return ""
	}
	tok := s
	if idx := strings.IndexAny(s, " \t\r\n"); idx > 0 {
		tok = s[:idx]
	}
	if !isUpperErrorToken(tok) {
		return ""
	}
	return tok
}

func isUpperErrorToken(tok string) bool {
	if tok == "" {
		return false
	}
	hasLetter := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasLetter = true
		case (c >= '0' && c <= '9') || c == '_' || c == '-':
		default:
			return false
		}
	}
	return hasLetter
}

// ToJSONValue converts v into a JSON-encodable Go value, formatting non-UTF8 bulk strings
// as "<binary N bytes>".
func (v Value) ToJSONValue() any {
	switch v.Kind {
	case KindNull:
		return nil
	case KindSimpleString, KindBigNumber, KindVerbatimString:
		return v.Str
	case KindError:
		return map[string]any{"error": v.Str}
	case KindInt:
		return v.Int
	case KindBool:
		return v.Bool
	case KindDouble:
		if math.IsNaN(v.Float) || math.IsInf(v.Float, 0) {
			return strconv.FormatFloat(v.Float, 'g', -1, 64)
		}
		return v.Float
	case KindBulkString:
		b := v.AsBytes()
		if !utf8.Valid(b) {
			return fmt.Sprintf("<binary %d bytes>", len(b))
		}
		return string(b)
	case KindArray, KindSet:
		out := make([]any, len(v.Elems))
		for i, e := range v.Elems {
			out[i] = e.ToJSONValue()
		}
		return out
	case KindMap:
		out := make(map[string]any, len(v.KV))
		for _, kv := range v.KV {
			out[kv.Key.AsString()] = kv.Val.ToJSONValue()
		}
		return out
	default:
		return nil
	}
}

// WriteCommand encodes a RESP command array onto w and flushes it.
func WriteCommand(w *bufio.Writer, args ...string) error {
	if err := WriteCommandBuffered(w, args...); err != nil {
		return err
	}
	return w.Flush()
}

// WriteCommandBuffered encodes a RESP command array onto w without flushing,
// allowing callers to pipeline multiple commands before a single flush.
func WriteCommandBuffered(w *bufio.Writer, args ...string) error {
	if w == nil {
		return errors.New("resp: nil writer")
	}
	if len(args) == 0 {
		return errors.New("resp: empty command")
	}
	var scratch [32]byte
	if err := writeHeader(w, '*', len(args), scratch[:0]); err != nil {
		return err
	}
	for _, arg := range args {
		if err := writeHeader(w, '$', len(arg), scratch[:0]); err != nil {
			return err
		}
		if _, err := w.WriteString(arg); err != nil {
			return err
		}
		if _, err := w.WriteString("\r\n"); err != nil {
			return err
		}
	}
	return nil
}

func writeHeader(w *bufio.Writer, prefix byte, n int, buf []byte) error {
	buf = append(buf, prefix)
	buf = strconv.AppendInt(buf, int64(n), 10)
	buf = append(buf, '\r', '\n')
	_, err := w.Write(buf)
	return err
}

// ReadValue decodes a single bounded RESP2 or RESP3 value from r.
func ReadValue(r *bufio.Reader) (Value, error) {
	if r == nil {
		return Value{}, errors.New("resp: nil reader")
	}
	return readValue(r, 0, newReadBudget())
}

func readValue(r *bufio.Reader, depth int, budget *readBudget) (Value, error) {
	if depth > MaxDepth {
		return Value{}, fmt.Errorf("resp: maximum nesting depth %d exceeded", MaxDepth)
	}
	prefix, err := r.ReadByte()
	if err != nil {
		return Value{}, err
	}
	switch prefix {
	case '+':
		line, err := readLine(r, maxSimpleLineBytes)
		if err != nil {
			return Value{}, err
		}
		if err := budget.consumeBytes(int64(len(line))); err != nil {
			return Value{}, err
		}
		return Value{Kind: KindSimpleString, Str: string(line)}, nil
	case '-':
		line, err := readLine(r, maxSimpleLineBytes)
		if err != nil {
			return Value{}, err
		}
		if err := budget.consumeBytes(int64(len(line))); err != nil {
			return Value{}, err
		}
		return Value{Kind: KindError, Str: string(line)}, nil
	case ':':
		return readIntValue(r)
	case '$':
		return readBulkString(r, budget)
	case '*':
		return readArrayLike(r, KindArray, depth, budget)
	case '_':
		return readNull(r)
	case '#':
		return readBool(r)
	case ',':
		return readDouble(r)
	case '(':
		return readBigNumber(r, budget)
	case '!':
		return readBlobError(r, budget)
	case '=':
		return readVerbatimString(r, budget)
	case '%':
		return readMap(r, depth, budget)
	case '~':
		return readArrayLike(r, KindSet, depth, budget)
	case '>':
		return readArrayLike(r, KindArray, depth, budget)
	case '|':
		// RESP3 attribute frame precedes the actual reply value.
		if _, err := readMap(r, depth, budget); err != nil {
			return Value{}, err
		}
		return readValue(r, depth+1, budget)
	default:
		return Value{}, fmt.Errorf("resp: unexpected type prefix 0x%02x", prefix)
	}
}

func readIntValue(r *bufio.Reader) (Value, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return Value{}, err
	}
	n, err := strconv.ParseInt(string(line), 10, 64)
	if err != nil {
		return Value{}, fmt.Errorf("resp: invalid integer: %w", err)
	}
	return Value{Kind: KindInt, Int: n}, nil
}

func readNull(r *bufio.Reader) (Value, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return Value{}, err
	}
	if len(line) != 0 {
		return Value{}, errors.New("resp: invalid null payload")
	}
	return Value{Kind: KindNull}, nil
}

func readBool(r *bufio.Reader) (Value, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return Value{}, err
	}
	if len(line) == 1 && line[0] == 't' {
		return Value{Kind: KindBool, Bool: true}, nil
	}
	if len(line) == 1 && line[0] == 'f' {
		return Value{Kind: KindBool, Bool: false}, nil
	}
	return Value{}, fmt.Errorf("resp: invalid boolean %q", string(line))
}

func readDouble(r *bufio.Reader) (Value, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return Value{}, err
	}
	s := string(line)
	switch s {
	case "inf", "+inf":
		return Value{Kind: KindDouble, Float: math.Inf(1)}, nil
	case "-inf":
		return Value{Kind: KindDouble, Float: math.Inf(-1)}, nil
	case "nan":
		return Value{Kind: KindDouble, Float: math.NaN()}, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return Value{}, fmt.Errorf("resp: invalid double: %w", err)
	}
	return Value{Kind: KindDouble, Float: f}, nil
}

func readBigNumber(r *bufio.Reader, budget *readBudget) (Value, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return Value{}, err
	}
	if err := budget.consumeBytes(int64(len(line))); err != nil {
		return Value{}, err
	}
	if !isValidBigNumber(line) {
		return Value{}, fmt.Errorf("resp: invalid big number %q", string(line))
	}
	return Value{Kind: KindBigNumber, Str: string(line)}, nil
}

func isValidBigNumber(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return false
	}
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return false
		}
	}
	return true
}

func readBulkString(r *bufio.Reader, budget *readBudget) (Value, error) {
	n, err := readLength(r, MaxBulkBytes, true)
	if err != nil {
		return Value{}, err
	}
	if n == -1 {
		return Value{Kind: KindNull}, nil
	}
	if err := budget.consumeBytes(int64(n)); err != nil {
		return Value{}, err
	}
	data, err := readBulkPayload(r, n)
	if err != nil {
		return Value{}, err
	}
	return Value{Kind: KindBulkString, Bytes: data}, nil
}

func readBlobError(r *bufio.Reader, budget *readBudget) (Value, error) {
	n, err := readLength(r, MaxBulkBytes, false)
	if err != nil {
		return Value{}, err
	}
	if err := budget.consumeBytes(int64(n)); err != nil {
		return Value{}, err
	}
	data, err := readBulkPayload(r, n)
	if err != nil {
		return Value{}, err
	}
	return Value{Kind: KindError, Str: string(data)}, nil
}

func readVerbatimString(r *bufio.Reader, budget *readBudget) (Value, error) {
	n, err := readLength(r, MaxBulkBytes, false)
	if err != nil {
		return Value{}, err
	}
	if err := budget.consumeBytes(int64(n)); err != nil {
		return Value{}, err
	}
	data, err := readBulkPayload(r, n)
	if err != nil {
		return Value{}, err
	}
	if len(data) >= 4 && data[3] == ':' {
		payload := data[4:]
		return Value{Kind: KindVerbatimString, Str: string(payload), Bytes: payload}, nil
	}
	return Value{Kind: KindVerbatimString, Str: string(data), Bytes: data}, nil
}

func readArrayLike(r *bufio.Reader, kind Kind, depth int, budget *readBudget) (Value, error) {
	n, err := readLength(r, MaxElements, true)
	if err != nil {
		return Value{}, err
	}
	if n == -1 {
		return Value{Kind: KindNull}, nil
	}
	if n > budget.remElements {
		return Value{}, fmt.Errorf("resp: cumulative elements exceed limit %d", MaxElements)
	}
	elems := make([]Value, 0, min(n, maxInitSliceCap))
	for range n {
		if err := budget.consumeElement(); err != nil {
			return Value{}, err
		}
		elem, err := readValue(r, depth+1, budget)
		if err != nil {
			return Value{}, err
		}
		elems = append(elems, elem)
	}
	return Value{Kind: kind, Elems: elems}, nil
}

func readMap(r *bufio.Reader, depth int, budget *readBudget) (Value, error) {
	n, err := readLength(r, MaxElements, true)
	if err != nil {
		return Value{}, err
	}
	if n == -1 {
		return Value{Kind: KindNull}, nil
	}
	if n > budget.remElements {
		return Value{}, fmt.Errorf("resp: cumulative elements exceed limit %d", MaxElements)
	}
	kvs := make([]KeyValue, 0, min(n, maxInitSliceCap))
	for range n {
		if err := budget.consumeElement(); err != nil {
			return Value{}, err
		}
		k, err := readValue(r, depth+1, budget)
		if err != nil {
			return Value{}, err
		}
		v, err := readValue(r, depth+1, budget)
		if err != nil {
			return Value{}, err
		}
		kvs = append(kvs, KeyValue{Key: k, Val: v})
	}
	return Value{Kind: KindMap, KV: kvs}, nil
}

func readLength(r *bufio.Reader, maxLen int, allowNull bool) (int, error) {
	line, err := readLine(r, maxHeaderLineBytes)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(string(line), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("resp: invalid length: %w", err)
	}
	if n == -1 && allowNull {
		return -1, nil
	}
	if n < 0 {
		return 0, fmt.Errorf("resp: negative length %d", n)
	}
	if n > int64(maxLen) {
		return 0, fmt.Errorf("resp: length %d exceeds limit %d", n, maxLen)
	}
	return int(n), nil
}

func readBulkPayload(r *bufio.Reader, n int) ([]byte, error) {
	var data []byte
	if n <= maxInitBufCap {
		data = make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
	} else {
		var buf bytes.Buffer
		buf.Grow(maxInitBufCap)
		if _, err := io.CopyN(&buf, r, int64(n)); err != nil {
			return nil, err
		}
		data = buf.Bytes()
	}
	cr, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	lf, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if cr != '\r' || lf != '\n' {
		return nil, errors.New("resp: missing CRLF terminator after bulk payload")
	}
	return data, nil
}

func readLine(r *bufio.Reader, maxLen int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > maxLen+2 {
			return nil, fmt.Errorf("resp: line length exceeds limit %d", maxLen)
		}
		if err == nil {
			var line []byte
			if len(out) == 0 {
				line = chunk
			} else {
				out = append(out, chunk...)
				line = out
			}
			if len(line) < 2 || line[len(line)-2] != '\r' {
				return nil, errors.New("resp: line missing CRLF terminator")
			}
			// Copy when returning a slice backed by bufio.Reader's internal buffer.
			if len(out) == 0 {
				cp := make([]byte, len(line)-2)
				copy(cp, line[:len(line)-2])
				return cp, nil
			}
			return line[:len(line)-2], nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			out = append(out, chunk...)
			continue
		}
		return nil, err
	}
}
