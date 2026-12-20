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

	// Seed 4: Malformed input
	f.Add([]byte("REDIS0012\xfe\x00\x00\x80\x00\x00\x00\x05abc"))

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
