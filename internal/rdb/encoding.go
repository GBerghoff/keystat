package rdb

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

const (
	// maxLZFUncompressed caps LZF and raw string allocations against decompression bombs.
	maxLZFUncompressed = 128 << 20 // 128 MiB
	// maxSkippedStringBytes caps uncompressed LZF value size metadata when skipping without allocating.
	maxSkippedStringBytes = 1 << 40 // 1 TiB
	// maxRDBKeyBytes caps decoded RDB key and AUX metadata strings to prevent prefix-map amplification.
	maxRDBKeyBytes = 1 << 20 // 1 MiB

	readBufSize      = 64 * 1024
	chunkAllocSize   = 64 * 1024
	discardChunkSize = 64 * 1024
	scratchBufSize   = 64
)

// Length encoding type tags from the top two bits of the leading byte.
const (
	len6Bit   = 0x00
	len14Bit  = 0x40
	len32Bit  = 0x80
	len64Bit  = 0x81
	lenEncVal = 0xC0
)

// Special string encoding subtypes when the top two bits equal lenEncVal.
const (
	encInt8  = 0
	encInt16 = 1
	encInt32 = 2
	encLZF   = 3
)

type streamReader struct {
	br           *bufio.Reader
	scratch      [scratchBufSize]byte
	discardSmall [512]byte
	discardBig   []byte
	keyBuf       []byte
	crc          jonesCRC64
	isValkeyRDB  bool
	isValkey     bool
}

func newStreamReader(r io.Reader) *streamReader {
	if br, ok := r.(*bufio.Reader); ok {
		return &streamReader{br: br}
	}
	return &streamReader{br: bufio.NewReaderSize(r, readBufSize)}
}

func corruptErr(format string, args ...any) error {
	return exitcode.New(exitcode.BadRequest, fmt.Sprintf(format, args...), nil)
}

func wrapReadErr(ctx string, err error) error {
	if err == nil {
		return nil
	}
	var ce *exitcode.CodedError
	if errors.As(err, &ce) {
		return err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return exitcode.New(exitcode.BadRequest, fmt.Sprintf("truncated RDB stream while reading %s", ctx), io.ErrUnexpectedEOF)
	}
	return exitcode.New(exitcode.BadRequest, fmt.Sprintf("read %s", ctx), err)
}

func (sr *streamReader) readByte(ctx string) (byte, error) {
	b, err := sr.br.ReadByte()
	if err != nil {
		return 0, wrapReadErr(ctx, err)
	}
	sr.crc.writeByte(b)
	return b, nil
}

func (sr *streamReader) readFull(dst []byte, ctx string) error {
	if len(dst) == 0 {
		return nil
	}
	n, err := sr.br.Read(dst)
	if n == len(dst) {
		_, _ = sr.crc.Write(dst)
		return nil
	}
	if err != nil {
		return wrapReadErr(ctx, err)
	}
	if _, err := io.ReadFull(sr.br, dst[n:]); err != nil {
		return wrapReadErr(ctx, err)
	}
	_, _ = sr.crc.Write(dst)
	return nil
}

func (sr *streamReader) readUint32LE(ctx string) (uint32, error) {
	if err := sr.readFull(sr.scratch[:4], ctx); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(sr.scratch[:4]), nil
}

func (sr *streamReader) readUint64LE(ctx string) (uint64, error) {
	if err := sr.readFull(sr.scratch[:8], ctx); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(sr.scratch[:8]), nil
}

// discardN streams and discards exactly n bytes without per-key buffer allocations.
func (sr *streamReader) discardN(n uint64, ctx string) error {
	if n == 0 {
		return nil
	}
	if n <= uint64(len(sr.discardSmall)) {
		return sr.readFull(sr.discardSmall[:n], ctx)
	}
	if len(sr.discardBig) == 0 {
		sr.discardBig = make([]byte, discardChunkSize)
	}
	remaining := n
	for remaining > 0 {
		buf := sr.discardBig
		if remaining < uint64(len(buf)) {
			buf = buf[:remaining]
		}
		if err := sr.readFull(buf, ctx); err != nil {
			return err
		}
		remaining -= uint64(len(buf))
	}
	return nil
}

// readLength parses an RDB length-encoded integer or special encoding marker.
func (sr *streamReader) readLength(ctx string) (val uint64, isEncoded bool, err error) {
	b, err := sr.readByte(ctx)
	if err != nil {
		return 0, false, err
	}
	switch b & 0xC0 {
	case len6Bit:
		return uint64(b & 0x3F), false, nil
	case len14Bit:
		b2, err := sr.readByte(ctx)
		if err != nil {
			return 0, false, err
		}
		return (uint64(b&0x3F) << 8) | uint64(b2), false, nil
	case lenEncVal:
		return uint64(b & 0x3F), true, nil
	default:
		return sr.readExtendedLength(b, ctx)
	}
}

func (sr *streamReader) readExtendedLength(prefix byte, ctx string) (uint64, bool, error) {
	switch prefix {
	case len32Bit:
		if err := sr.readFull(sr.scratch[:4], ctx); err != nil {
			return 0, false, err
		}
		return uint64(binary.BigEndian.Uint32(sr.scratch[:4])), false, nil
	case len64Bit:
		if err := sr.readFull(sr.scratch[:8], ctx); err != nil {
			return 0, false, err
		}
		return binary.BigEndian.Uint64(sr.scratch[:8]), false, nil
	default:
		return 0, false, corruptErr("invalid RDB length prefix 0x%02x while reading %s", prefix, ctx)
	}
}

// readPlainLength reads a non-encoded RDB length value.
func (sr *streamReader) readPlainLength(ctx string) (uint64, error) {
	val, isEncoded, err := sr.readLength(ctx)
	if err != nil {
		return 0, err
	}
	if isEncoded {
		return 0, corruptErr("unexpected special encoding %d while reading %s", val, ctx)
	}
	return val, nil
}

// readBoundedBytes reads exactly n bytes up to maxRDBKeyBytes, growing incrementally to prevent allocation
// bombs when truncated streams declare large lengths.
func (sr *streamReader) readBoundedBytes(n uint64, ctx string) ([]byte, error) {
	if n > maxRDBKeyBytes {
		return nil, corruptErr("string length %d exceeds maximum %d while reading %s", n, maxRDBKeyBytes, ctx)
	}
	if n == 0 {
		return nil, nil
	}
	if n <= chunkAllocSize {
		buf := make([]byte, n)
		if err := sr.readFull(buf, ctx); err != nil {
			return nil, err
		}
		return buf, nil
	}
	out := make([]byte, 0, chunkAllocSize)
	tmp := make([]byte, chunkAllocSize)
	remaining := n
	for remaining > 0 {
		want := len(tmp)
		if remaining < uint64(want) {
			want = int(remaining)
		}
		if err := sr.readFull(tmp[:want], ctx); err != nil {
			return nil, err
		}
		out = append(out, tmp[:want]...)
		remaining -= uint64(want)
	}
	return out, nil
}

// readKeyBytes decodes an RDB key into a reusable scratch buffer when possible
// (raw or integer-encoded), capped at maxRDBKeyBytes. The returned slice is only
// valid until the next call to readKeyBytes or readKeyOrAuxString.
func (sr *streamReader) readKeyBytes(ctx string) ([]byte, error) {
	length, isEncoded, err := sr.readLength(ctx)
	if err != nil {
		return nil, err
	}
	if !isEncoded {
		if length == 0 {
			return nil, nil
		}
		if length <= chunkAllocSize {
			if cap(sr.keyBuf) < int(length) {
				size := max(int(length), 256)
				sr.keyBuf = make([]byte, size)
			}
			buf := sr.keyBuf[:length]
			if err := sr.readFull(buf, ctx); err != nil {
				return nil, err
			}
			return buf, nil
		}
		return sr.readBoundedBytes(length, ctx)
	}
	return sr.readEncodedBytes(length, ctx)
}

// readKeyOrAuxString decodes an RDB key or AUX string object (raw, integer-encoded, or LZF-compressed)
// capped at maxRDBKeyBytes.
func (sr *streamReader) readKeyOrAuxString(ctx string) (string, error) {
	b, err := sr.readKeyBytes(ctx)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", nil
	}
	return string(b), nil
}

func (sr *streamReader) readEncodedInt(encType uint64, ctx string) (int64, error) {
	switch encType {
	case encInt8:
		b, err := sr.readByte(ctx)
		if err != nil {
			return 0, err
		}
		v := int64(b)
		if v >= 1<<7 {
			v -= 1 << 8
		}
		return v, nil
	case encInt16:
		if err := sr.readFull(sr.scratch[:2], ctx); err != nil {
			return 0, err
		}
		v := int64(binary.LittleEndian.Uint16(sr.scratch[:2]))
		if v >= 1<<15 {
			v -= 1 << 16
		}
		return v, nil
	case encInt32:
		if err := sr.readFull(sr.scratch[:4], ctx); err != nil {
			return 0, err
		}
		v := int64(binary.LittleEndian.Uint32(sr.scratch[:4]))
		if v >= 1<<31 {
			v -= 1 << 32
		}
		return v, nil
	default:
		return 0, corruptErr("unknown RDB integer encoding %d while reading %s", encType, ctx)
	}
}

func (sr *streamReader) readEncodedBytes(encType uint64, ctx string) ([]byte, error) {
	switch encType {
	case encInt8, encInt16, encInt32:
		v, err := sr.readEncodedInt(encType, ctx)
		if err != nil {
			return nil, err
		}
		sr.keyBuf = strconv.AppendInt(sr.keyBuf[:0], v, 10)
		return sr.keyBuf, nil
	case encLZF:
		clen, err := sr.readPlainLength(ctx + " LZF compressed len")
		if err != nil {
			return nil, err
		}
		ulen, err := sr.readPlainLength(ctx + " LZF uncompressed len")
		if err != nil {
			return nil, err
		}
		if ulen > maxRDBKeyBytes {
			return nil, corruptErr("LZF uncompressed length %d exceeds cap %d", ulen, maxRDBKeyBytes)
		}
		compressed, err := sr.readBoundedBytes(clen, ctx+" LZF payload")
		if err != nil {
			return nil, err
		}
		return decompressLZF(compressed, int(ulen))
	default:
		return nil, corruptErr("unknown RDB string encoding %d while reading %s", encType, ctx)
	}
}

// skipString consumes an RDB string without allocating payload memory, returning its
// uncompressed byte length and whether it used compact integer encoding.
func (sr *streamReader) skipString(ctx string) (payloadLen int64, isInt bool, err error) {
	length, isEncoded, err := sr.readLength(ctx)
	if err != nil {
		return 0, false, err
	}
	if !isEncoded {
		if length > math.MaxInt64 {
			return 0, false, corruptErr("string length %d overflows int64 while skipping %s", length, ctx)
		}
		if err := sr.discardN(length, ctx); err != nil {
			return 0, false, err
		}
		return int64(length), false, nil
	}
	return sr.skipEncodedString(length, ctx)
}

type packedHeaderKind uint8

const (
	packedNone packedHeaderKind = iota
	packedIntset
	packedZiplist
	packedListpack
)

// skipPackedString consumes a serialized packed collection blob without heap allocations,
// peeking the small leading header (including LZF-compressed headers) into stack/scratch
// memory to extract the collection's element count before discarding the remaining payload.
func (sr *streamReader) skipPackedString(ctx string, kind packedHeaderKind, elemDiv int64) (payloadLen, elems int64, err error) {
	length, isEncoded, err := sr.readLength(ctx)
	if err != nil {
		return 0, 0, err
	}
	hdrLen := packedHeaderLen(kind)
	if isEncoded {
		if length == encLZF && hdrLen > 0 {
			return sr.skipLZFPackedString(ctx, kind, hdrLen, elemDiv)
		}
		n, _, err := sr.skipEncodedString(length, ctx)
		return n, 0, err
	}
	if length > math.MaxInt64 {
		return 0, 0, corruptErr("string length %d overflows int64 while skipping %s", length, ctx)
	}
	if hdrLen == 0 || length < hdrLen {
		if err := sr.discardN(length, ctx); err != nil {
			return 0, 0, err
		}
		return int64(length), 0, nil
	}
	if err := sr.readFull(sr.scratch[:hdrLen], ctx); err != nil {
		return 0, 0, err
	}
	elems = parsePackedHeaderElems(kind, sr.scratch[:hdrLen], elemDiv)
	if err := sr.discardN(length-hdrLen, ctx); err != nil {
		return 0, 0, err
	}
	return int64(length), elems, nil
}

func (sr *streamReader) skipLZFPackedString(ctx string, kind packedHeaderKind, hdrLen uint64, elemDiv int64) (int64, int64, error) {
	clen, err := sr.readPlainLength(ctx + " LZF compressed len")
	if err != nil {
		return 0, 0, err
	}
	ulen, err := sr.readPlainLength(ctx + " LZF uncompressed len")
	if err != nil {
		return 0, 0, err
	}
	if ulen > maxSkippedStringBytes {
		return 0, 0, corruptErr("LZF uncompressed length %d exceeds cap %d", ulen, maxSkippedStringBytes)
	}
	if ulen < hdrLen || clen == 0 {
		if err := sr.discardN(clen, ctx+" LZF payload"); err != nil {
			return 0, 0, err
		}
		return int64(ulen), 0, nil
	}
	const maxPeekBytes uint64 = 32
	peekN := min(clen, min(maxPeekBytes, uint64(scratchBufSize)))
	if err := sr.readFull(sr.scratch[:peekN], ctx+" LZF header"); err != nil {
		return 0, 0, err
	}
	var elems int64
	if hdrLen <= 16 {
		if hdr, ok := peekLZFHeader(sr.scratch[:peekN], int(hdrLen)); ok {
			elems = parsePackedHeaderElems(kind, hdr[:hdrLen], elemDiv)
		}
	}
	if err := sr.discardN(clen-peekN, ctx+" LZF payload"); err != nil {
		return 0, 0, err
	}
	return int64(ulen), elems, nil
}

// peekLZFHeader decodes up to want (<= 16) leading bytes from an LZF stream prefix
// into a fixed stack buffer with zero heap allocations.
func peekLZFHeader(in []byte, want int) ([16]byte, bool) {
	var out [16]byte
	if want <= 0 || want > len(out) {
		return out, false
	}
	ip, op := 0, 0
	for op < want && ip < len(in) {
		ctrl := int(in[ip])
		ip++
		if ctrl < 32 {
			litLen := ctrl + 1
			copyN := min(litLen, want-op)
			if ip+copyN > len(in) {
				return out, false
			}
			copy(out[op:op+copyN], in[ip:ip+copyN])
			op += copyN
			ip += litLen
			continue
		}
		refLen, ref, nextIP, ok := decodeLZFBackref(ctrl, in, ip, op)
		if !ok {
			return out, false
		}
		ip = nextIP
		copyN := min(refLen, want-op)
		for k := range copyN {
			out[op] = out[ref+k]
			op++
		}
	}
	return out, op >= want
}

func decodeLZFBackref(ctrl int, in []byte, ip, op int) (refLen, ref, nextIP int, ok bool) {
	refLen = ctrl >> 5
	ref = op - ((ctrl & 0x1F) << 8) - 1
	if refLen == 7 {
		if ip >= len(in) {
			return 0, 0, ip, false
		}
		refLen += int(in[ip])
		ip++
	}
	if ip >= len(in) {
		return 0, 0, ip, false
	}
	ref -= int(in[ip])
	ip++
	refLen += 2
	if ref < 0 {
		return 0, 0, ip, false
	}
	return refLen, ref, ip, true
}

func packedHeaderLen(kind packedHeaderKind) uint64 {
	switch kind {
	case packedIntset:
		return 8
	case packedZiplist:
		return 10
	case packedListpack:
		return 6
	default:
		return 0
	}
}

func parsePackedHeaderElems(kind packedHeaderKind, hdr []byte, elemDiv int64) int64 {
	if elemDiv <= 0 {
		elemDiv = 1
	}
	switch kind {
	case packedIntset:
		return int64(binary.LittleEndian.Uint32(hdr[4:8]))
	case packedZiplist:
		zllen := binary.LittleEndian.Uint16(hdr[8:10])
		if zllen < 0xFFFF {
			return int64(zllen) / elemDiv
		}
	case packedListpack:
		lpElems := binary.LittleEndian.Uint16(hdr[4:6])
		if lpElems < 0xFFFF {
			return int64(lpElems) / elemDiv
		}
	}
	return 0
}

func (sr *streamReader) skipEncodedString(encType uint64, ctx string) (int64, bool, error) {
	switch encType {
	case encInt8, encInt16, encInt32:
		v, err := sr.readEncodedInt(encType, ctx)
		if err != nil {
			return 0, false, err
		}
		return int64DecimalLen(v), true, nil
	case encLZF:
		clen, err := sr.readPlainLength(ctx + " LZF compressed len")
		if err != nil {
			return 0, false, err
		}
		ulen, err := sr.readPlainLength(ctx + " LZF uncompressed len")
		if err != nil {
			return 0, false, err
		}
		if ulen > maxSkippedStringBytes {
			return 0, false, corruptErr("LZF uncompressed length %d exceeds cap %d", ulen, maxSkippedStringBytes)
		}
		if err := sr.discardN(clen, ctx+" LZF payload"); err != nil {
			return 0, false, err
		}
		return int64(ulen), false, nil
	default:
		return 0, false, corruptErr("unknown RDB string encoding %d while skipping %s", encType, ctx)
	}
}

func int64DecimalLen(v int64) int64 {
	var n int64 = 1
	var u uint64
	if v < 0 {
		n = 2
		u = uint64(-v)
	} else {
		u = uint64(v)
	}
	for u >= 10 {
		u /= 10
		n++
	}
	return n
}

// decompressLZF inflates an LZF-compressed block into a byte slice of expected length ulen.
func decompressLZF(in []byte, ulen int) ([]byte, error) {
	if ulen < 0 || ulen > maxLZFUncompressed {
		return nil, corruptErr("LZF uncompressed length %d out of bounds", ulen)
	}
	if ulen == 0 {
		if len(in) != 0 {
			return nil, corruptErr("unexpected LZF data for zero uncompressed length")
		}
		return nil, nil
	}
	initCap := min(ulen, max(len(in)*2, 256))
	if initCap > chunkAllocSize {
		initCap = chunkAllocSize
	}
	out := make([]byte, 0, initCap)
	ip := 0
	for ip < len(in) {
		ctrl := int(in[ip])
		ip++
		if ctrl < 32 {
			litLen := ctrl + 1
			if ip+litLen > len(in) || len(out)+litLen > ulen {
				return nil, corruptErr("corrupt LZF literal run")
			}
			out = append(out, in[ip:ip+litLen]...)
			ip += litLen
			continue
		}
		refLen := ctrl >> 5
		ref := len(out) - ((ctrl & 0x1F) << 8) - 1
		if refLen == 7 {
			if ip >= len(in) {
				return nil, corruptErr("truncated LZF extended back-reference")
			}
			refLen += int(in[ip])
			ip++
		}
		if ip >= len(in) {
			return nil, corruptErr("truncated LZF back-reference offset")
		}
		ref -= int(in[ip])
		ip++
		refLen += 2
		if ref < 0 || len(out)+refLen > ulen {
			return nil, corruptErr("corrupt LZF back-reference out of bounds")
		}
		for i := 0; i < refLen; i++ {
			out = append(out, out[ref+i])
		}
	}
	if len(out) != ulen {
		return nil, corruptErr("LZF decompressed length %d does not match expected %d", len(out), ulen)
	}
	return out, nil
}
