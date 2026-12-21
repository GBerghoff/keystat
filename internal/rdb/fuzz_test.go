package rdb

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"
)

func FuzzAnalyze(f *testing.F) {
	fixedNow := time.Unix(1_700_000_000, 0).UTC()

	// Seed 1: Minimal RDB v9 with string + expire + idle
	s1 := newRDBBuilder("0009")
	s1.writeAux("redis-ver", "6.2.14")
	s1.writeSelectDB(0)
	s1.writeResizeDB(1, 1)
	s1.writeExpireMS(uint64(fixedNow.Add(60 * time.Second).UnixMilli()))
	s1.writeIdle(45)
	s1.writeKVString("user:42", "alice")
	s1.writeEOF()
	f.Add(s1.bytes())

	// Seed 2: RDB v11 with LZF, Quicklist2, Module2, Stream v3
	s2 := newRDBBuilder("0011")
	s2.writeAux("valkey-ver", "8.0.0")
	s2.writeFunction2("#!lua name=lib\n")
	s2.writeModuleAux(100, 1, "aux")
	s2.writeSelectDB(0)
	s2.writeSlotInfo(0, 3, 0)
	s2.writeByte(typeString)
	lzfKey := "lzf:aaaaaaabbbbbbb"
	s2.writeLZFString(compressLZFSimple([]byte(lzfKey)), uint64(len(lzfKey)))
	s2.writeInt16String(1234)
	s2.writeByte(typeListQuicklist2)
	s2.writeString("ql:1")
	s2.writeLen(1)
	s2.writeLen(quicklistContainerPacked)
	s2.writeString("node")
	s2.writeByte(typeModule2)
	s2.writeString("m:1")
	s2.writeLen(55)
	s2.writeLen(moduleOpDouble)
	var d [8]byte
	binary.LittleEndian.PutUint64(d[:], math.Float64bits(2.5))
	s2.buf.Write(d[:])
	s2.writeLen(moduleOpEOF)
	s2.writeEOF()
	f.Add(s2.bytes())

	// Seed 3: RDB v12 with Hash-Metadata and Hash-Listpack-Ex
	s3 := newRDBBuilder("0012")
	s3.writeSelectDB(0)
	s3.writeByte(typeHashMetadata)
	s3.writeString("hm:1")
	s3.buf.Write(make([]byte, 8))
	s3.writeLen(1)
	s3.writeLen(1000)
	s3.writeString("f")
	s3.writeString("v")
	s3.writeByte(typeHashListpackEx)
	s3.writeString("hl:1")
	s3.buf.Write(make([]byte, 8))
	s3.writeString("lp")
	s3.writeEOF()
	f.Add(s3.bytes())

	// Seed 4: VALKEY080 with ValkeyHash2 and SLOT_IMPORT
	s4 := newValkeyRDBBuilder("080")
	s4.writeAux("valkey-ver", "9.0.0")
	s4.writeSlotImport("job-1", [][2]uint64{{0, 127}})
	s4.writeSelectDB(0)
	s4.writeByte(typeHashMetadataPreGA)
	s4.writeString("vh:1")
	s4.writeLen(2)
	s4.writeString("f1")
	s4.writeString("v1")
	var noTTL [8]byte
	binary.LittleEndian.PutUint64(noTTL[:], math.MaxUint64)
	s4.buf.Write(noTTL[:])
	s4.writeString("f2")
	s4.writeString("v2")
	var expMs [8]byte
	binary.LittleEndian.PutUint64(expMs[:], uint64(fixedNow.Add(60*time.Second).UnixMilli()))
	s4.buf.Write(expMs[:])
	s4.writeEOFWithCRC()
	f.Add(s4.bytes())

	// Seed 5: LZF-compressed packed blobs with clen > 16 and clen > 64
	s5 := newRDBBuilder("0012")
	s5.writeSelectDB(0)
	var lpPayload bytes.Buffer
	var lpHdr [6]byte
	binary.LittleEndian.PutUint32(lpHdr[0:4], 86)
	binary.LittleEndian.PutUint16(lpHdr[4:6], 8)
	lpPayload.Write(lpHdr[:])
	for i := range 80 {
		lpPayload.WriteByte(byte('A' + (i*7)%26))
	}
	lzfLP := compressLZFSimple(lpPayload.Bytes())
	lpUncompressedLen := uint64(len(lpPayload.Bytes()))
	s5.writeByte(typeHashListpack)
	s5.writeString("hlp:lzf")
	s5.writeLZFString(lzfLP, lpUncompressedLen)
	s5.writeByte(typeSetIntset)
	s5.writeString("is:lzf")
	s5.writeLZFString(lzfLP, lpUncompressedLen)
	s5.writeEOFWithCRC()
	f.Add(s5.bytes())

	// Seed 6: Malformed inputs including short LZF packed-string boundary case
	f.Add([]byte("REDIS0012\xfe\x00\x00\x80\x00\x00\x00\x05abc"))
	f.Add([]byte("REDIS0010\x10\x00\xc300"))

	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := Analyze(bytes.NewReader(data), "fuzz.rdb", Options{
			DB:   -1,
			TopN: 10,
			Now:  fixedNow,
		})
		if err != nil {
			return
		}
		if rep == nil {
			t.Fatal("Analyze returned nil report with nil error")
		}
		if !rep.Exact || rep.Source != "rdb" {
			t.Fatalf("unexpected report invariants: exact=%v source=%q", rep.Exact, rep.Source)
		}
	})
}
