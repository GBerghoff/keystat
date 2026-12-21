package rdb

import (
	"fmt"
	"math"
	"math/bits"
)

// RDB opcodes (0xF3..0xFF).
const (
	opSlotImport    = 0xF3 // Valkey 9.0+: CLUSTER MIGRATESLOTS import job metadata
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

	maxSlotImportRanges = 16384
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
	typeHashMetadataPreGA   = 22 // Also Valkey 9.0 RDB_TYPE_HASH_2 when VALKEYxxx header is present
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

// In-memory byte overhead constants modeling 64-bit Redis/Valkey jemalloc structures.
const (
	dictEntryBytes         = 24
	dictEntryExpireBytes   = 32
	valkeyEntryBytes       = 16 // Valkey 8/9 Swiss-table slot + kvobj embedded key overhead
	valkeyEntryExpireBytes = 24
	robjBytes              = 16
	embstrMaxLen           = 44
	embstrHeaderBytes      = 19 // robj (16B) + sdshdr8 (3B)
	dictStructBytes        = 64
	valkeyTableStructBytes = 48 // Valkey 8/9 Swiss-table hashtable header
	listStructBytes        = 48
	listNodeBytes          = 32
	setEntryBytes          = 32
	valkeySetEntryBytes    = 16
	hashEntryBytes         = 40
	hashExEntryBytes       = 56
	valkeyHashEntryBytes   = 12 // Valkey 8/9 Swiss-table bucket slot amortized at ~75% load
	valkeyHashExEntryBytes = 24 // Valkey 9 Swiss-table slot + per-field expiry metadata
	zsetStructBytes        = 96
	zsetNodeBytes          = 96
	hashExBlobHeaderBytes  = 24
	quicklistStructBytes   = 48
	quicklistNodeBytes     = 40
	streamStructBytes      = 256  // stream struct + top-level rax radix tree
	streamRadixNodeBytes   = 128  // per-listpack rax node + key overhead
	streamNodeMinBytes     = 4096 // default stream-node-max-bytes jemalloc page slab floor
	streamCGroupBytes      = 320  // streamCG struct + pel & consumers rax headers
	streamPELEntryBytes    = 112  // streamNACK + rax entry
	streamConsumerBytes    = 192  // streamConsumer struct + consumer pel rax header
	streamConsumerPELBytes = 48   // consumer PEL rax entry
	moduleStructBytes      = 64
)

// jemallocSize rounds an allocation size n to the 64-bit jemalloc size class.
func jemallocSize(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if n <= 64 {
		return (n + 7) &^ 7
	}
	shift := bits.Len64(uint64(n-1)) - 3 // 1/4 power-of-two step matching jemalloc
	step := int64(1) << shift
	if n > math.MaxInt64-step {
		return n
	}
	return (n + step - 1) &^ (step - 1)
}

// sdsSize estimates the in-memory jemalloc allocation size of an SDS string of length n.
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
	return jemallocSize(raw)
}

// keyMemoryBytes estimates total 64-bit jemalloc in-memory bytes for a key entry and its value object.
func keyMemoryBytes(keyLen int, hasExpire, isValkey bool, valueObjBytes int64) int64 {
	if isValkey {
		entry := int64(valkeyEntryBytes)
		if hasExpire {
			entry = valkeyEntryExpireBytes
		}
		return entry + sdsSize(int64(keyLen)) + valueObjBytes
	}
	entry := int64(dictEntryBytes)
	if hasExpire {
		entry = dictEntryExpireBytes
	}
	return jemallocSize(entry) + sdsSize(int64(keyLen)) + valueObjBytes
}

// skipValue streams past one RDB value of the given type, returning its canonical
// Redis/Valkey type name, estimated in-memory value bytes, and decoded element count when available.
func (sr *streamReader) skipValue(valueType byte) (string, int64, int64, error) {
	switch valueType {
	case typeString:
		n, err := sr.skipStringValue()
		return "string", n, 0, err
	case typeList:
		n, elems, err := sr.skipListValue()
		return "list", n, elems, err
	case typeSet:
		n, elems, err := sr.skipSetValue()
		return "set", n, elems, err
	case typeZSet, typeZSet2:
		n, elems, err := sr.skipZSetValue(valueType == typeZSet2)
		return "zset", n, elems, err
	case typeHash:
		n, elems, err := sr.skipHashValue()
		return "hash", n, elems, err
	case typeModule:
		return "", 0, 0, corruptErr("unsupported legacy RDB module v1 value type (6)")
	case typeModule2:
		modType, n, err := sr.skipModule2Value()
		return modType, n, 0, err
	case typeHashZipmap, typeHashZiplist, typeHashListpack,
		typeListZiplist, typeSetIntset, typeSetListpack,
		typeZSetZiplist, typeZSetListpack:
		return sr.skipPackedValue(valueType)
	case typeListQuicklist:
		n, elems, err := sr.skipQuicklistValue()
		return "list", n, elems, err
	case typeListQuicklist2:
		n, elems, err := sr.skipQuicklist2Value()
		return "list", n, elems, err
	case typeStreamListpacks:
		n, elems, err := sr.skipStreamListpacks(1)
		return "stream", n, elems, err
	case typeStreamListpacks2:
		n, elems, err := sr.skipStreamListpacks(2)
		return "stream", n, elems, err
	case typeStreamListpacks3:
		n, elems, err := sr.skipStreamListpacks(3)
		return "stream", n, elems, err
	case typeHashMetadataPreGA:
		if sr.isValkeyRDB {
			n, elems, err := sr.skipValkeyHash2()
			return "hash", n, elems, err
		}
		n, elems, err := sr.skipHashMetadata(false)
		return "hash", n, elems, err
	case typeHashMetadata:
		n, elems, err := sr.skipHashMetadata(true)
		return "hash", n, elems, err
	case typeHashListpackExPreGA, typeHashListpackEx:
		n, elems, err := sr.skipHashListpackEx(valueType == typeHashListpackEx)
		return "hash", n, elems, err
	default:
		return "", 0, 0, corruptErr("unsupported or corrupt RDB value type 0x%02x", valueType)
	}
}

func (sr *streamReader) skipPackedValue(valueType byte) (string, int64, int64, error) {
	switch valueType {
	case typeHashZipmap:
		n, elems, err := sr.skipPackedBlob("hash zipmap", packedNone, 1)
		return "hash", n, elems, err
	case typeHashZiplist:
		n, elems, err := sr.skipPackedBlob("hash ziplist", packedZiplist, 2)
		return "hash", n, elems, err
	case typeHashListpack:
		n, elems, err := sr.skipPackedBlob("hash listpack", packedListpack, 2)
		return "hash", n, elems, err
	case typeListZiplist:
		n, elems, err := sr.skipPackedBlob("list ziplist", packedZiplist, 1)
		return "list", n, elems, err
	case typeSetIntset:
		n, elems, err := sr.skipPackedBlob("set intset", packedIntset, 1)
		return "set", n, elems, err
	case typeSetListpack:
		n, elems, err := sr.skipPackedBlob("set listpack", packedListpack, 1)
		return "set", n, elems, err
	case typeZSetZiplist:
		n, elems, err := sr.skipPackedBlob("zset ziplist", packedZiplist, 2)
		return "zset", n, elems, err
	case typeZSetListpack:
		n, elems, err := sr.skipPackedBlob("zset listpack", packedListpack, 2)
		return "zset", n, elems, err
	default:
		return "", 0, 0, corruptErr("unsupported packed RDB value type 0x%02x", valueType)
	}
}

func clampInt64(u uint64) int64 {
	if u > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(u)
}

func (sr *streamReader) skipStringValue() (int64, error) {
	n, isInt, err := sr.skipString("string value")
	if err != nil {
		return 0, err
	}
	if isInt {
		// Compact integers are stored inline inside robj.ptr with no extra SDS allocation.
		return robjBytes, nil
	}
	if n <= embstrMaxLen {
		// OBJ_ENCODING_EMBSTR packs robj (16B) + sdshdr8 (3B) + bytes + NUL (1B) in one allocation.
		return jemallocSize(embstrHeaderBytes + n + 1), nil
	}
	return robjBytes + sdsSize(n), nil
}

func (sr *streamReader) skipListValue() (int64, int64, error) {
	count, err := sr.readPlainLength("list length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + listStructBytes)
	for range count {
		elemLen, _, err := sr.skipString("list element")
		if err != nil {
			return 0, 0, err
		}
		mem += listNodeBytes + sdsSize(elemLen)
	}
	return mem, clampInt64(count), nil
}

func (sr *streamReader) skipSetValue() (int64, int64, error) {
	count, err := sr.readPlainLength("set length")
	if err != nil {
		return 0, 0, err
	}
	structBytes := int64(dictStructBytes)
	entryBytes := int64(setEntryBytes)
	if sr.isValkey {
		structBytes = valkeyTableStructBytes
		entryBytes = valkeySetEntryBytes
	}
	mem := robjBytes + structBytes
	for range count {
		elemLen, _, err := sr.skipString("set member")
		if err != nil {
			return 0, 0, err
		}
		mem += entryBytes + sdsSize(elemLen)
	}
	return mem, clampInt64(count), nil
}

func (sr *streamReader) skipZSetValue(binaryScore bool) (int64, int64, error) {
	count, err := sr.readPlainLength("zset length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + zsetStructBytes)
	for range count {
		memberLen, _, err := sr.skipString("zset member")
		if err != nil {
			return 0, 0, err
		}
		if binaryScore {
			if err := sr.discardN(8, "zset2 score"); err != nil {
				return 0, 0, err
			}
		} else {
			if err := sr.skipLegacyDouble("zset score"); err != nil {
				return 0, 0, err
			}
		}
		mem += zsetNodeBytes + sdsSize(memberLen)
	}
	return mem, clampInt64(count), nil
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

func (sr *streamReader) skipHashValue() (int64, int64, error) {
	count, err := sr.readPlainLength("hash length")
	if err != nil {
		return 0, 0, err
	}
	structBytes := int64(dictStructBytes)
	if sr.isValkey {
		structBytes = valkeyTableStructBytes
	}
	mem := robjBytes + structBytes
	for range count {
		fieldLen, _, err := sr.skipString("hash field")
		if err != nil {
			return 0, 0, err
		}
		valLen, _, err := sr.skipString("hash value")
		if err != nil {
			return 0, 0, err
		}
		if sr.isValkey {
			mem += valkeyHashEntryBytes + jemallocSize(fieldLen+valLen+4)
		} else {
			mem += hashEntryBytes + sdsSize(fieldLen) + sdsSize(valLen)
		}
	}
	return mem, clampInt64(count), nil
}

func (sr *streamReader) skipPackedBlob(ctx string, kind packedHeaderKind, elemDiv int64) (int64, int64, error) {
	n, elems, err := sr.skipPackedString(ctx, kind, elemDiv)
	if err != nil {
		return 0, 0, err
	}
	// Serialized ziplist/listpack/intset blobs already include their internal headers.
	return robjBytes + jemallocSize(n), elems, nil
}

func (sr *streamReader) skipQuicklistValue() (int64, int64, error) {
	count, err := sr.readPlainLength("quicklist length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + quicklistStructBytes)
	var elems int64
	for range count {
		nodeLen, nodeElems, err := sr.skipPackedString("quicklist node", packedZiplist, 1)
		if err != nil {
			return 0, 0, err
		}
		mem += quicklistNodeBytes + jemallocSize(nodeLen)
		elems += nodeElems
	}
	return mem, elems, nil
}

func (sr *streamReader) skipQuicklist2Value() (int64, int64, error) {
	count, err := sr.readPlainLength("quicklist2 length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + quicklistStructBytes)
	var elems int64
	for range count {
		container, err := sr.readPlainLength("quicklist2 container")
		if err != nil {
			return 0, 0, err
		}
		var (
			nodeLen   int64
			nodeElems int64
		)
		switch container {
		case quicklistContainerPlain:
			nodeLen, _, err = sr.skipString("quicklist2 node")
			nodeElems = 1
		case quicklistContainerPacked:
			nodeLen, nodeElems, err = sr.skipPackedString("quicklist2 node", packedListpack, 1)
		default:
			return 0, 0, corruptErr("invalid quicklist2 container type %d", container)
		}
		if err != nil {
			return 0, 0, err
		}
		// Single packed listpack lists live inline as OBJ_ENCODING_LISTPACK without
		// multi-node quicklist / quicklistNode wrapper headers.
		if count == 1 && container == quicklistContainerPacked {
			return robjBytes + jemallocSize(nodeLen), nodeElems, nil
		}
		mem += quicklistNodeBytes + jemallocSize(nodeLen)
		elems += nodeElems
	}
	return mem, elems, nil
}

const moduleTypeNameCharset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// decodeModuleTypeName decodes the 9-character Redis/Valkey module type name
// encoded in the upper 54 bits of a 64-bit RDB moduleid (lower 10 bits store encver).
func decodeModuleTypeName(moduleID uint64) string {
	var name [9]byte
	v := moduleID >> 10
	for i := 8; i >= 0; i-- {
		name[i] = moduleTypeNameCharset[v&0x3F]
		v >>= 6
	}
	return string(name[:])
}

func canonicalModuleTypeName(moduleID uint64) string {
	if (moduleID >> 28) == 0 {
		return "module"
	}
	return decodeModuleTypeName(moduleID)
}

func (sr *streamReader) skipModule2Value() (string, int64, error) {
	moduleID, err := sr.readPlainLength("module2 id")
	if err != nil {
		return "", 0, err
	}
	modName := canonicalModuleTypeName(moduleID)
	mem := int64(robjBytes + moduleStructBytes)
	for {
		opcode, err := sr.readPlainLength("module2 opcode")
		if err != nil {
			return "", 0, err
		}
		switch opcode {
		case moduleOpEOF:
			return modName, mem, nil
		case moduleOpSInt, moduleOpUInt:
			if _, err := sr.readPlainLength("module2 integer"); err != nil {
				return "", 0, err
			}
			mem += 8
		case moduleOpFloat:
			if err := sr.discardN(4, "module2 float"); err != nil {
				return "", 0, err
			}
			mem += 4
		case moduleOpDouble:
			if err := sr.discardN(8, "module2 double"); err != nil {
				return "", 0, err
			}
			mem += 8
		case moduleOpString:
			n, _, err := sr.skipString("module2 string")
			if err != nil {
				return "", 0, err
			}
			mem += sdsSize(n)
		default:
			return "", 0, corruptErr("unknown module2 (%s) opcode %d", decodeModuleTypeName(moduleID), opcode)
		}
	}
}

func (sr *streamReader) skipStreamListpacks(version int) (int64, int64, error) {
	lpCount, err := sr.readPlainLength("stream listpacks count")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + streamStructBytes)
	for range lpCount {
		idLen, _, err := sr.skipString("stream master id")
		if err != nil {
			return 0, 0, err
		}
		lpLen, _, err := sr.skipString("stream listpack")
		if err != nil {
			return 0, 0, err
		}
		nodeAlloc := jemallocSize(lpLen)
		if lpLen > 0 && nodeAlloc < streamNodeMinBytes {
			nodeAlloc = streamNodeMinBytes
		}
		mem += streamRadixNodeBytes + jemallocSize(idLen) + nodeAlloc
	}
	streamLen, err := sr.skipStreamMeta(version)
	if err != nil {
		return 0, 0, err
	}
	cgMem, err := sr.skipStreamCGroups(version)
	if err != nil {
		return 0, 0, err
	}
	return mem + cgMem, streamLen, nil
}

func (sr *streamReader) skipStreamMeta(version int) (int64, error) {
	// length, lastIDMs, lastIDSeq
	length, err := sr.readPlainLength("stream length")
	if err != nil {
		return 0, err
	}
	fields := 2
	if version >= 2 {
		// firstIDMs, firstIDSeq, maxDeletedIDMs, maxDeletedIDSeq, entriesAdded
		fields += 5
	}
	for range fields {
		if _, err := sr.readPlainLength("stream metadata"); err != nil {
			return 0, err
		}
	}
	return clampInt64(length), nil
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

func (sr *streamReader) skipHashMetadata(hasMinExpire bool) (int64, int64, error) {
	if hasMinExpire {
		if _, err := sr.readUint64LE("hash metadata min_expire"); err != nil {
			return 0, 0, err
		}
	}
	count, err := sr.readPlainLength("hash metadata length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + dictStructBytes)
	for range count {
		ttl, err := sr.readPlainLength("hash field ttl")
		if err != nil {
			return 0, 0, err
		}
		fieldLen, _, err := sr.skipString("hash metadata field")
		if err != nil {
			return 0, 0, err
		}
		valLen, _, err := sr.skipString("hash metadata value")
		if err != nil {
			return 0, 0, err
		}
		entryOverhead := int64(hashEntryBytes)
		if ttl > 0 {
			entryOverhead = hashExEntryBytes
		}
		mem += entryOverhead + sdsSize(fieldLen) + sdsSize(valLen)
	}
	return mem, clampInt64(count), nil
}

// skipValkeyHash2 skips Valkey 9.0 RDB_TYPE_HASH_2 (type 0x16), which stores
// [field_count][ (field, value, expire_at_ms uint64 LE) ... ] with no leading min_expire.
func (sr *streamReader) skipValkeyHash2() (int64, int64, error) {
	count, err := sr.readPlainLength("valkey hash2 length")
	if err != nil {
		return 0, 0, err
	}
	mem := int64(robjBytes + valkeyTableStructBytes)
	for range count {
		fieldLen, _, err := sr.skipString("valkey hash2 field")
		if err != nil {
			return 0, 0, err
		}
		valLen, _, err := sr.skipString("valkey hash2 value")
		if err != nil {
			return 0, 0, err
		}
		expireAt, err := sr.readUint64LE("valkey hash2 field expire")
		if err != nil {
			return 0, 0, err
		}
		if expireAt != 0 && expireAt != math.MaxUint64 {
			mem += valkeyHashExEntryBytes + jemallocSize(fieldLen+valLen+12)
		} else {
			mem += valkeyHashEntryBytes + jemallocSize(fieldLen+valLen+4)
		}
	}
	return mem, clampInt64(count), nil
}

func (sr *streamReader) skipHashListpackEx(hasMinExpire bool) (int64, int64, error) {
	if hasMinExpire {
		if _, err := sr.readUint64LE("hash listpack ex min_expire"); err != nil {
			return 0, 0, err
		}
	}
	n, elems, err := sr.skipPackedString("hash listpack ex blob", packedListpack, 3)
	if err != nil {
		return 0, 0, err
	}
	return robjBytes + jemallocSize(hashExBlobHeaderBytes+n), elems, nil
}

func formatCountWarning(n int64) string {
	if n == 1 {
		return "skipped 1 already-expired key"
	}
	return fmt.Sprintf("skipped %d already-expired keys", n)
}

func formatIncludedExpiredWarning(n int64) string {
	if n == 1 {
		return "included 1 already-expired key"
	}
	return fmt.Sprintf("included %d already-expired keys", n)
}
