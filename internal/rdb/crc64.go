package rdb

import "encoding/binary"

// jonesCRC64Poly is the reflected Jones CRC64 polynomial used by Redis and Valkey RDB files
// (reflected form of 0xad93d23594c935a9).
const jonesCRC64Poly uint64 = 0x95ac9329ac4bc9b5

var jonesCRC64Tables [8][256]uint64

func init() {
	for i := range 256 {
		crc := uint64(i)
		for range 8 {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ jonesCRC64Poly
			} else {
				crc >>= 1
			}
		}
		jonesCRC64Tables[0][i] = crc
	}
	for t := 1; t < 8; t++ {
		for i := range 256 {
			prev := jonesCRC64Tables[t-1][i]
			jonesCRC64Tables[t][i] = jonesCRC64Tables[0][prev&0xff] ^ (prev >> 8)
		}
	}
}

// jonesCRC64 accumulates a streaming Redis/Valkey Jones CRC64 checksum (initial value 0).
type jonesCRC64 struct {
	sum uint64
}

func (c *jonesCRC64) writeByte(b byte) {
	idx := (c.sum & 0xff) ^ uint64(b)
	c.sum = jonesCRC64Tables[0][idx] ^ (c.sum >> 8)
}

func (c *jonesCRC64) Write(p []byte) (int, error) {
	n := len(p)
	crc := c.sum
	t0 := &jonesCRC64Tables[0]
	t1 := &jonesCRC64Tables[1]
	t2 := &jonesCRC64Tables[2]
	t3 := &jonesCRC64Tables[3]
	t4 := &jonesCRC64Tables[4]
	t5 := &jonesCRC64Tables[5]
	t6 := &jonesCRC64Tables[6]
	t7 := &jonesCRC64Tables[7]

	for len(p) >= 8 {
		v := crc ^ binary.LittleEndian.Uint64(p)
		crc = t7[v&0xff] ^
			t6[(v>>8)&0xff] ^
			t5[(v>>16)&0xff] ^
			t4[(v>>24)&0xff] ^
			t3[(v>>32)&0xff] ^
			t2[(v>>40)&0xff] ^
			t1[(v>>48)&0xff] ^
			t0[v>>56]
		p = p[8:]
	}
	for _, b := range p {
		crc = t0[(crc&0xff)^uint64(b)] ^ (crc >> 8)
	}
	c.sum = crc
	return n, nil
}

func (c *jonesCRC64) Sum64() uint64 {
	return c.sum
}

func jonesCRC64Sum(p []byte) uint64 {
	var h jonesCRC64
	_, _ = h.Write(p)
	return h.Sum64()
}
