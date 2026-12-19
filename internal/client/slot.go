package client

import "strings"

// HashSlot computes the Valkey/Redis Cluster hash slot (0..16383) using CRC16-CCITT (0x1021),
// respecting non-empty `{hashtag}` substrings per the cluster specification.
func HashSlot(key string) uint16 {
	sub := extractHashTag(key)
	return crc16CCITT(sub) & 0x3fff
}

func extractHashTag(key string) string {
	start := strings.IndexByte(key, '{')
	if start < 0 {
		return key
	}
	end := strings.IndexByte(key[start+1:], '}')
	if end <= 0 {
		return key
	}
	return key[start+1 : start+1+end]
}

func crc16CCITT(s string) uint16 {
	var crc uint16
	for i := 0; i < len(s); i++ {
		crc ^= uint16(s[i]) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}
