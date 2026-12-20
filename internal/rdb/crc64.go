package rdb

// jonesCRC64Poly is the reflected Jones CRC64 polynomial used by Redis and Valkey RDB files
// (reflected form of 0xad93d23594c935a9).
const jonesCRC64Poly uint64 = 0x95ac9329ac4bc9b5

var jonesCRC64Table = buildJonesCRC64Table()

func buildJonesCRC64Table() [256]uint64 {
	var table [256]uint64
	for i := range 256 {
		crc := uint64(i)
		for range 8 {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ jonesCRC64Poly
			} else {
				crc >>= 1
			}
		}
		table[i] = crc
	}
	return table
}

// jonesCRC64 accumulates a streaming Redis/Valkey Jones CRC64 checksum (initial value 0).
type jonesCRC64 struct {
	sum uint64
}

func (c *jonesCRC64) writeByte(b byte) {
	idx := (c.sum & 0xff) ^ uint64(b)
	c.sum = jonesCRC64Table[idx] ^ (c.sum >> 8)
}

func (c *jonesCRC64) Write(p []byte) (int, error) {
	crc := c.sum
	for _, b := range p {
		idx := (crc & 0xff) ^ uint64(b)
		crc = jonesCRC64Table[idx] ^ (crc >> 8)
	}
	c.sum = crc
	return len(p), nil
}

func (c *jonesCRC64) Sum64() uint64 {
	return c.sum
}

func jonesCRC64Sum(p []byte) uint64 {
	var h jonesCRC64
	_, _ = h.Write(p)
	return h.Sum64()
}
