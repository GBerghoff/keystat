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

var singleKeyArg1Commands = map[string]bool{
	"TYPE":             true,
	"PTTL":             true,
	"TTL":              true,
	"EXPIRETIME":       true,
	"PEXPIRETIME":      true,
	"GET":              true,
	"GETRANGE":         true,
	"SUBSTR":           true,
	"STRLEN":           true,
	"BITCOUNT":         true,
	"BITPOS":           true,
	"GETBIT":           true,
	"HLEN":             true,
	"HGET":             true,
	"HMGET":            true,
	"HKEYS":            true,
	"HVALS":            true,
	"HEXISTS":          true,
	"HRANDFIELD":       true,
	"HGETALL":          true,
	"HSCAN":            true,
	"HSTRLEN":          true,
	"HTTL":             true,
	"HPTTL":            true,
	"LLEN":             true,
	"LRANGE":           true,
	"LINDEX":           true,
	"LPOS":             true,
	"SCARD":            true,
	"SISMEMBER":        true,
	"SMISMEMBER":       true,
	"SRANDMEMBER":      true,
	"SMEMBERS":         true,
	"SSCAN":            true,
	"ZCARD":            true,
	"ZRANGE":           true,
	"ZREVRANGE":        true,
	"ZRANGEBYSCORE":    true,
	"ZREVRANGEBYSCORE": true,
	"ZRANGEBYLEX":      true,
	"ZSCORE":           true,
	"ZMSCORE":          true,
	"ZRANK":            true,
	"ZREVRANK":         true,
	"ZCOUNT":           true,
	"ZLEXCOUNT":        true,
	"ZRANDMEMBER":      true,
	"ZSCAN":            true,
	"XLEN":             true,
	"XRANGE":           true,
	"XREVRANGE":        true,
	"XPENDING":         true,
	"DUMP":             true,
	"JSON.GET":         true,
	"JSON.TYPE":        true,
	"JSON.STRLEN":      true,
	"JSON.OBJKEYS":     true,
	"JSON.OBJLEN":      true,
	"JSON.ARRLEN":      true,
}

func extractSingleKeyArg(args []string) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	cmd := strings.ToUpper(strings.TrimSpace(args[0]))
	if singleKeyArg1Commands[cmd] {
		return args[1], true
	}
	if cmd == "EXISTS" && len(args) == 2 {
		return args[1], true
	}
	if len(args) < 3 {
		return "", false
	}
	sub := strings.ToUpper(strings.TrimSpace(args[1]))
	switch cmd {
	case "MEMORY":
		if sub == "USAGE" {
			return args[2], true
		}
	case "OBJECT":
		switch sub {
		case "ENCODING", "IDLETIME", "FREQ", "REFCOUNT":
			return args[2], true
		}
	case "XINFO":
		switch sub {
		case "STREAM", "GROUPS", "CONSUMERS":
			return args[2], true
		}
	}
	return "", false
}

func (c *Client) updateSlotTable(nodes []NodeSnapshot) {
	var table [totalHashSlots]string
	populated := false
	for _, n := range nodes {
		if n.Role != "primary" || n.Addr == "" {
			continue
		}
		if c.validatePeerAddr(n.Addr) != nil {
			continue
		}
		for _, r := range n.Slots {
			s := max(r.Start, 0)
			e := min(r.End, totalHashSlots-1)
			for slot := s; slot <= e; slot++ {
				table[slot] = n.Addr
				populated = true
			}
		}
	}
	if !populated {
		return
	}
	c.mu.Lock()
	c.slotAddrs = table
	c.hasSlotTable = true
	c.mu.Unlock()
}

func (c *Client) updateSlotOwner(slot int, addr string) {
	if slot < 0 || slot >= totalHashSlots || addr == "" {
		return
	}
	c.mu.Lock()
	c.slotAddrs[slot] = addr
	c.hasSlotTable = true
	c.mu.Unlock()
}

func (c *Client) clearSlotOwner(slot int, addr string) {
	if slot < 0 || slot >= totalHashSlots {
		return
	}
	c.mu.Lock()
	if c.slotAddrs[slot] == addr {
		c.slotAddrs[slot] = ""
	}
	c.mu.Unlock()
}

func (c *Client) lookupSlotAddr(args []string) (string, int, bool) {
	key, ok := extractSingleKeyArg(args)
	if !ok {
		return "", -1, false
	}
	slot := int(HashSlot(key))
	c.mu.Lock()
	hasTable := c.hasSlotTable
	var addr string
	if hasTable {
		addr = c.slotAddrs[slot]
	}
	c.mu.Unlock()
	if !hasTable || addr == "" {
		return "", -1, false
	}
	return addr, slot, true
}
