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
	// maxRDBKeyBytes caps decoded RDB key and AUX metadata strings to prevent prefix-map amplification.
	maxRDBKeyBytes = 1 << 20 // 1 MiB

	readBufSize      = 64 * 1024
	chunkAllocSize   = 64 * 1024
	discardChunkSize = 64 * 1024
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
	br      *bufio.Reader
	scratch [16]byte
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
	return b, nil
}

func (sr *streamReader) readFull(dst []byte, ctx string) error {
	if _, err := io.ReadFull(sr.br, dst); err != nil {
		return wrapReadErr(ctx, err)
	}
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

// discardN streams and discards exactly n bytes without allocating large buffers.
func (sr *streamReader) discardN(n uint64, ctx string) error {
	remaining := n
	for remaining > 0 {
		step := int64(discardChunkSize)
		if remaining < uint64(discardChunkSize) {
			step = int64(remaining)
		}
		written, err := io.CopyN(io.Discard, sr.br, step)
		if err != nil {
			return wrapReadErr(ctx, err)
		}
		if written <= 0 {
			return wrapReadErr(ctx, io.ErrUnexpectedEOF)
		}
		remaining -= uint64(written)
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

// readKeyOrAuxString decodes an RDB key or AUX string object (raw, integer-encoded, or LZF-compressed)
// capped at maxRDBKeyBytes.
func (sr *streamReader) readKeyOrAuxString(ctx string) (string, error) {
	length, isEncoded, err := sr.readLength(ctx)
	if err != nil {
		return "", err
	}
	if !isEncoded {
		b, err := sr.readBoundedBytes(length, ctx)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return sr.readEncodedString(length, ctx)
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

func (sr *streamReader) readEncodedString(encType uint64, ctx string) (string, error) {
	switch encType {
	case encInt8, encInt16, encInt32:
		v, err := sr.readEncodedInt(encType, ctx)
		if err != nil {
			return "", err
		}
		return strconv.FormatInt(v, 10), nil
	case encLZF:
		clen, err := sr.readPlainLength(ctx + " LZF compressed len")
		if err != nil {
			return "", err
		}
		ulen, err := sr.readPlainLength(ctx + " LZF uncompressed len")
		if err != nil {
			return "", err
		}
		if ulen > maxRDBKeyBytes {
			return "", corruptErr("LZF uncompressed length %d exceeds cap %d", ulen, maxRDBKeyBytes)
		}
		compressed, err := sr.readBoundedBytes(clen, ctx+" LZF payload")
		if err != nil {
			return "", err
		}
		out, err := decompressLZF(compressed, int(ulen))
		if err != nil {
			return "", err
		}
		return string(out), nil
	default:
		return "", corruptErr("unknown RDB string encoding %d while reading %s", encType, ctx)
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

func (sr *streamReader) skipEncodedString(encType uint64, ctx string) (int64, bool, error) {
	switch encType {
	case encInt8, encInt16, encInt32:
		v, err := sr.readEncodedInt(encType, ctx)
		if err != nil {
			return 0, false, err
		}
		return int64(len(strconv.FormatInt(v, 10))), true, nil
	case encLZF:
		clen, err := sr.readPlainLength(ctx + " LZF compressed len")
		if err != nil {
			return 0, false, err
		}
		ulen, err := sr.readPlainLength(ctx + " LZF uncompressed len")
		if err != nil {
			return 0, false, err
		}
		if ulen > maxLZFUncompressed {
			return 0, false, corruptErr("LZF uncompressed length %d exceeds cap %d", ulen, maxLZFUncompressed)
		}
		if err := sr.discardN(clen, ctx+" LZF payload"); err != nil {
			return 0, false, err
		}
		return int64(ulen), false, nil
	default:
		return 0, false, corruptErr("unknown RDB string encoding %d while skipping %s", encType, ctx)
	}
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
