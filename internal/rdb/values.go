package rdb

import "fmt"

// RDB opcodes (0xF4..0xFF).
const (
	opSlotInfo      = 0xF4 // Redis 7.4 / Valkey 8+: slot_id, slot_size, expires_slot_size
	opFunction2     = 0xF5 // Redis 7.0+ library code string
	opFunctionPreGA = 0xF6 // Unsupported pre-GA Redis 7.0 function opcode
	opModuleAux     = 0xF7 // Module auxiliary data
	opIdle          = 0xF8 // LRU idle time in seconds
	opFreq          = 0xF9 // LFU frequency counter (1 byte)
	opAux           = 0xFA // Auxiliary metadata key/value pair
	opResizeDB      = 0xFB // Hash table resize hints (db_size, expires_size)
	opExpireTimeMS  = 0xFC // 8-byte LE Unix timestamp in milliseconds
	opExpireTime    = 0xFD // 4-byte LE Unix timestamp in seconds
	opSelectDB      = 0xFE // Logical database selector
	opEOF           = 0xFF // End of RDB stream (followed by optional 8-byte CRC64)
)

// RDB value type tags (0..25).
const (
	typeString              = 0
	typeList                = 1
	typeSet                 = 2
	typeZSet                = 3
	typeHash                = 4
	typeZSet2               = 5
	typeModule              = 6
	typeModule2             = 7
	typeHashZipmap          = 9
	typeListZiplist         = 10
	typeSetIntset           = 11
	typeZSetZiplist         = 12
	typeHashZiplist         = 13
	typeListQuicklist       = 14
	typeStreamListpacks     = 15
	typeHashListpack        = 16
	typeZSetListpack        = 17
	typeListQuicklist2      = 18
	typeStreamListpacks2    = 19
	typeSetListpack         = 20
	typeStreamListpacks3    = 21
	typeHashMetadataPreGA   = 22
	typeHashListpackExPreGA = 23
	typeHashMetadata        = 24
	typeHashListpackEx      = 25
)

// Module2 typed stream opcodes.
const (
	moduleOpEOF    = 0
	moduleOpSInt   = 1
	moduleOpUInt   = 2
	moduleOpFloat  = 3
	moduleOpDouble = 4
	moduleOpString = 5
)

// Quicklist2 node container types.
const (
	quicklistContainerPlain  = 1
	quicklistContainerPacked = 2
)

// In-memory byte overhead constants modeling Redis/Valkey allocator structures.
const (
	dictEntryBytes         = 56
	robjBytes              = 16
	dictStructBytes        = 64
	listStructBytes        = 48
	listNodeBytes          = 32
	setEntryBytes          = 32
	hashEntryBytes         = 40
	hashExEntryBytes       = 56
	zsetStructBytes        = 96
	zsetNodeBytes          = 96
	packedBlobHeaderBytes  = 16
	hashExBlobHeaderBytes  = 24
	quicklistStructBytes   = 48
	quicklistNodeBytes     = 40
	streamStructBytes      = 128
	streamRadixNodeBytes   = 64
	streamCGroupBytes      = 96
	streamPELEntryBytes    = 64
	streamConsumerBytes    = 64
	streamConsumerPELBytes = 32
	moduleStructBytes      = 64
)

// sdsSize estimates the in-memory allocation size of an SDS string of length n.
func sdsSize(n int64) int64 {
	if n < 0 {
		n = 0
	}
	var raw int64
	switch {
	case n < 32:
		raw = n + 2 // sdshdr5 (1B) + NUL (1B)
	case n < 256:
		raw = n + 4 // sdshdr8 (3B) + NUL (1B)
	case n < 65536:
		raw = n + 6 // sdshdr16 (5B) + NUL (1B)
	case n < 1<<32:
		raw = n + 10 // sdshdr32 (9B) + NUL (1B)
	default:
		raw = n + 18 // sdshdr64 (17B) + NUL (1B)
	}
	// Align to 8-byte allocator boundary.
	return (raw + 7) &^ 7
}

// keyMemoryBytes estimates total in-memory bytes for a key and its value payload.
func keyMemoryBytes(keyLen int, valueBytes int64) int64 {
	return dictEntryBytes + robjBytes + sdsSize(int64(keyLen)) + valueBytes
}

// skipValue streams past one RDB value of the given type, returning its canonical
// Redis/Valkey type name and estimated in-memory value bytes.
func (sr *streamReader) skipValue(valueType byte) (string, int64, error) {
	switch valueType {
	case typeString:
		n, err := sr.skipStringValue()
		return "string", n, err
	case typeList:
		n, err := sr.skipListValue()
		return "list", n, err
	case typeSet:
		n, err := sr.skipSetValue()
		return "set", n, err
	case typeZSet:
		n, err := sr.skipZSetValue(false)
		return "zset", n, err
	case typeZSet2:
		n, err := sr.skipZSetValue(true)
		return "zset", n, err
	case typeHash:
		n, err := sr.skipHashValue()
		return "hash", n, err
	case typeModule:
		return "", 0, corruptErr("unsupported legacy RDB module v1 value type (6)")
	case typeModule2:
		n, err := sr.skipModule2Value()
		return "module", n, err
	case typeHashZipmap, typeHashZiplist, typeHashListpack:
		n, err := sr.skipPackedBlob("hash blob")
		return "hash", n, err
	case typeListZiplist:
		n, err := sr.skipPackedBlob("list ziplist")
		return "list", n, err
	case typeSetIntset, typeSetListpack:
		n, err := sr.skipPackedBlob("set blob")
		return "set", n, err
	case typeZSetZiplist, typeZSetListpack:
		n, err := sr.skipPackedBlob("zset blob")
		return "zset", n, err
	case typeListQuicklist:
		n, err := sr.skipQuicklistValue()
		return "list", n, err
	case typeListQuicklist2:
		n, err := sr.skipQuicklist2Value()
		return "list", n, err
	case typeStreamListpacks:
		n, err := sr.skipStreamListpacks(1)
		return "stream", n, err
	case typeStreamListpacks2:
		n, err := sr.skipStreamListpacks(2)
		return "stream", n, err
	case typeStreamListpacks3:
		n, err := sr.skipStreamListpacks(3)
		return "stream", n, err
	case typeHashMetadataPreGA, typeHashMetadata:
		n, err := sr.skipHashMetadata()
		return "hash", n, err
	case typeHashListpackExPreGA, typeHashListpackEx:
		n, err := sr.skipHashListpackEx()
		return "hash", n, err
	default:
		return "", 0, corruptErr("unsupported or corrupt RDB value type 0x%02x", valueType)
	}
}

func (sr *streamReader) skipStringValue() (int64, error) {
	n, isInt, err := sr.skipString("string value")
	if err != nil {
		return 0, err
	}
	if isInt {
		// Compact integers are stored inline inside robj.ptr.
		return 0, nil
	}
	return sdsSize(n), nil
}

func (sr *streamReader) skipListValue() (int64, error) {
	count, err := sr.readPlainLength("list length")
	if err != nil {
		return 0, err
	}
	mem := int64(listStructBytes)
	for range count {
		elemLen, _, err := sr.skipString("list element")
		if err != nil {
			return 0, err
		}
		mem += listNodeBytes + sdsSize(elemLen)
	}
	return mem, nil
}

func (sr *streamReader) skipSetValue() (int64, error) {
	count, err := sr.readPlainLength("set length")
	if err != nil {
		return 0, err
	}
	mem := int64(dictStructBytes)
	for range count {
		elemLen, _, err := sr.skipString("set member")
		if err != nil {
			return 0, err
		}
		mem += setEntryBytes + sdsSize(elemLen)
	}
	return mem, nil
}

func (sr *streamReader) skipZSetValue(binaryScore bool) (int64, error) {
	count, err := sr.readPlainLength("zset length")
	if err != nil {
		return 0, err
	}
	mem := int64(zsetStructBytes)
	for range count {
		memberLen, _, err := sr.skipString("zset member")
		if err != nil {
			return 0, err
		}
		if binaryScore {
			if err := sr.discardN(8, "zset2 score"); err != nil {
				return 0, err
			}
		} else {
			if err := sr.skipLegacyDouble("zset score"); err != nil {
				return 0, err
			}
		}
		mem += zsetNodeBytes + sdsSize(memberLen)
	}
	return mem, nil
}

func (sr *streamReader) skipLegacyDouble(ctx string) error {
	n, err := sr.readByte(ctx)
	if err != nil {
		return err
	}
	// 253=NaN, 254=+Inf, 255=-Inf have no trailing ASCII bytes.
	if n >= 253 {
		return nil
	}
	return sr.discardN(uint64(n), ctx)
}

func (sr *streamReader) skipHashValue() (int64, error) {
	count, err := sr.readPlainLength("hash length")
	if err != nil {
		return 0, err
	}
	mem := int64(dictStructBytes)
	for range count {
		fieldLen, _, err := sr.skipString("hash field")
		if err != nil {
			return 0, err
		}
		valLen, _, err := sr.skipString("hash value")
		if err != nil {
			return 0, err
		}
		mem += hashEntryBytes + sdsSize(fieldLen) + sdsSize(valLen)
	}
	return mem, nil
}

func (sr *streamReader) skipPackedBlob(ctx string) (int64, error) {
	n, _, err := sr.skipString(ctx)
	if err != nil {
		return 0, err
	}
	return packedBlobHeaderBytes + n, nil
}

func (sr *streamReader) skipQuicklistValue() (int64, error) {
	count, err := sr.readPlainLength("quicklist length")
	if err != nil {
		return 0, err
	}
	mem := int64(quicklistStructBytes)
	for range count {
		nodeLen, _, err := sr.skipString("quicklist node")
		if err != nil {
			return 0, err
		}
		mem += quicklistNodeBytes + nodeLen
	}
	return mem, nil
}

func (sr *streamReader) skipQuicklist2Value() (int64, error) {
	count, err := sr.readPlainLength("quicklist2 length")
	if err != nil {
		return 0, err
	}
	mem := int64(quicklistStructBytes)
	for range count {
		container, err := sr.readPlainLength("quicklist2 container")
		if err != nil {
			return 0, err
		}
		if container != quicklistContainerPlain && container != quicklistContainerPacked {
			return 0, corruptErr("invalid quicklist2 container type %d", container)
		}
		nodeLen, _, err := sr.skipString("quicklist2 node")
		if err != nil {
			return 0, err
		}
		mem += quicklistNodeBytes + nodeLen
	}
	return mem, nil
}

func (sr *streamReader) skipModule2Value() (int64, error) {
	if _, err := sr.readPlainLength("module2 id"); err != nil {
		return 0, err
	}
	mem := int64(moduleStructBytes)
	for {
		opcode, err := sr.readPlainLength("module2 opcode")
		if err != nil {
			return 0, err
		}
		switch opcode {
		case moduleOpEOF:
			return mem, nil
		case moduleOpSInt, moduleOpUInt:
			if _, err := sr.readPlainLength("module2 integer"); err != nil {
				return 0, err
			}
			mem += 8
		case moduleOpFloat:
			if err := sr.discardN(4, "module2 float"); err != nil {
				return 0, err
			}
			mem += 4
		case moduleOpDouble:
			if err := sr.discardN(8, "module2 double"); err != nil {
				return 0, err
			}
			mem += 8
		case moduleOpString:
			n, _, err := sr.skipString("module2 string")
			if err != nil {
				return 0, err
			}
			mem += sdsSize(n)
		default:
			return 0, corruptErr("unknown module2 opcode %d", opcode)
		}
	}
}

func (sr *streamReader) skipStreamListpacks(version int) (int64, error) {
	lpCount, err := sr.readPlainLength("stream listpacks count")
	if err != nil {
		return 0, err
	}
	mem := int64(streamStructBytes)
	for range lpCount {
		idLen, _, err := sr.skipString("stream master id")
		if err != nil {
			return 0, err
		}
		lpLen, _, err := sr.skipString("stream listpack")
		if err != nil {
			return 0, err
		}
		mem += streamRadixNodeBytes + idLen + lpLen
	}
	if err := sr.skipStreamMeta(version); err != nil {
		return 0, err
	}
	cgMem, err := sr.skipStreamCGroups(version)
	if err != nil {
		return 0, err
	}
	return mem + cgMem, nil
}

func (sr *streamReader) skipStreamMeta(version int) error {
	// length, lastIDMs, lastIDSeq
	fields := 3
	if version >= 2 {
		// firstIDMs, firstIDSeq, maxDeletedIDMs, maxDeletedIDSeq, entriesAdded
		fields += 5
	}
	for range fields {
		if _, err := sr.readPlainLength("stream metadata"); err != nil {
			return err
		}
	}
	return nil
}

func (sr *streamReader) skipStreamCGroups(version int) (int64, error) {
	cgCount, err := sr.readPlainLength("stream cgroups count")
	if err != nil {
		return 0, err
	}
	var mem int64
	for range cgCount {
		cgMem, err := sr.skipOneStreamCGroup(version)
		if err != nil {
			return 0, err
		}
		mem += cgMem
	}
	return mem, nil
}

func (sr *streamReader) skipOneStreamCGroup(version int) (int64, error) {
	nameLen, _, err := sr.skipString("stream cgroup name")
	if err != nil {
		return 0, err
	}
	metaFields := 2 // lastIDMs, lastIDSeq
	if version >= 2 {
		metaFields++ // entriesRead
	}
	for range metaFields {
		if _, err := sr.readPlainLength("stream cgroup meta"); err != nil {
			return 0, err
		}
	}
	mem := streamCGroupBytes + sdsSize(nameLen)

	pelCount, err := sr.readPlainLength("stream global PEL count")
	if err != nil {
		return 0, err
	}
	for range pelCount {
		// 16-byte raw entry ID + 8-byte LE delivery time.
		if err := sr.discardN(24, "stream PEL entry"); err != nil {
			return 0, err
		}
		if _, err := sr.readPlainLength("stream PEL delivery count"); err != nil {
			return 0, err
		}
		mem += streamPELEntryBytes
	}

	consCount, err := sr.readPlainLength("stream consumers count")
	if err != nil {
		return 0, err
	}
	for range consCount {
		cMem, err := sr.skipOneStreamConsumer(version)
		if err != nil {
			return 0, err
		}
		mem += cMem
	}
	return mem, nil
}

func (sr *streamReader) skipOneStreamConsumer(version int) (int64, error) {
	cnameLen, _, err := sr.skipString("stream consumer name")
	if err != nil {
		return 0, err
	}
	// seenTime (8B LE), plus activeTime (8B LE) in v3.
	timeBytes := uint64(8)
	if version >= 3 {
		timeBytes = 16
	}
	if err := sr.discardN(timeBytes, "stream consumer timestamps"); err != nil {
		return 0, err
	}
	cpelCount, err := sr.readPlainLength("stream consumer PEL count")
	if err != nil {
		return 0, err
	}
	mem := streamConsumerBytes + sdsSize(cnameLen)
	for range cpelCount {
		if err := sr.discardN(16, "stream consumer PEL id"); err != nil {
			return 0, err
		}
		mem += streamConsumerPELBytes
	}
	return mem, nil
}

func (sr *streamReader) skipHashMetadata() (int64, error) {
	if err := sr.discardN(8, "hash metadata min_expire"); err != nil {
		return 0, err
	}
	count, err := sr.readPlainLength("hash metadata length")
	if err != nil {
		return 0, err
	}
	mem := int64(dictStructBytes)
	for range count {
		if _, err := sr.readPlainLength("hash field ttl"); err != nil {
			return 0, err
		}
		fieldLen, _, err := sr.skipString("hash metadata field")
		if err != nil {
			return 0, err
		}
		valLen, _, err := sr.skipString("hash metadata value")
		if err != nil {
			return 0, err
		}
		mem += hashExEntryBytes + sdsSize(fieldLen) + sdsSize(valLen)
	}
	return mem, nil
}

func (sr *streamReader) skipHashListpackEx() (int64, error) {
	if err := sr.discardN(8, "hash listpack ex min_expire"); err != nil {
		return 0, err
	}
	n, _, err := sr.skipString("hash listpack ex blob")
	if err != nil {
		return 0, err
	}
	return hashExBlobHeaderBytes + n, nil
}

func formatCountWarning(n int64) string {
	if n == 1 {
		return "skipped 1 already-expired key"
	}
	return fmt.Sprintf("skipped %d already-expired keys", n)
}
