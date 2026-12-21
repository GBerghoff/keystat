package model

import "testing"

func TestWeightedIdleReservoirMerge(t *testing.T) {
	large := NewIdleReservoir()
	for range 100_000 {
		large.Add(10)
	}
	tiny := NewIdleReservoir()
	for range 100 {
		tiny.Add(9999)
	}
	large.Merge(tiny)
	p50, p95 := large.Percentiles()
	if p50 != 10 || p95 != 10 {
		t.Fatalf("expected large shard (100k keys @ 10s) to dominate tiny shard (100 keys @ 9999s), got p50=%d p95=%d", p50, p95)
	}
}

func TestAllocateShardQuotasNeverExceedsSmallBudgetOnManyShards(t *testing.T) {
	est := make([]int64, 32)
	for i := range est {
		est[i] = 10_000
	}
	quotas := AllocateShardQuotas(est, 200, false, 5_000_000, 50)
	var sum int64
	for _, q := range quotas {
		if q <= 0 {
			t.Fatalf("expected positive quota per shard, got %d", q)
		}
		sum += q
	}
	if sum != 200 {
		t.Fatalf("expected exact total quota 200 across 32 shards, got %d", sum)
	}
}

func TestBigKeyHeapAndTTLBuckets(t *testing.T) {
	h := NewBigKeyHeap(2, 15, 100)
	h.MaybeAdd(BigKeyCandidate{RawKey: "b", Pattern: "b", Type: "string", EstBytes: 100, PTTLMs: -1})
	h.MaybeAdd(BigKeyCandidate{RawKey: "a", Pattern: "a", Type: "string", EstBytes: 500, PTTLMs: 1000})
	h.MaybeAdd(BigKeyCandidate{RawKey: "c", Pattern: "c", Type: "string", EstBytes: 300, PTTLMs: -1})
	got := h.Finalize(nil, nil)
	if len(got) != 2 || got[0].Key != "a" || got[1].Key != "c" {
		t.Fatalf("unexpected top-2 keys: %+v", got)
	}

	var b TTLBuckets
	b.Record(-1)
	b.Record(10_000)
	b.Record(600_000)
	b.Record(7_200_000)
	b.Record(172_800_000)
	b.Record(900_000_000)
	if b.Total() != 6 || !b.HasExpiring() {
		t.Fatalf("unexpected TTLBuckets: %+v", b)
	}
}

func TestBigKeyHeapWouldAcceptAndTieBreak(t *testing.T) {
	var nilHeap *BigKeyHeap
	if nilHeap.WouldAccept(100) || nilHeap.WouldAcceptBytes(100, []byte("a")) {
		t.Fatal("nil heap should reject candidates")
	}

	disabled := NewBigKeyHeap(-1, 15, 100)
	if disabled.WouldAccept(100) || disabled.WouldAcceptBytes(100, []byte("a")) {
		t.Fatal("disabled heap should reject candidates")
	}

	h := NewBigKeyHeap(2, 15, 100)
	if !h.WouldAccept(10) || !h.WouldAcceptBytes(10, []byte("z")) {
		t.Fatal("under-capacity heap should accept any candidate")
	}
	h.MaybeAdd(BigKeyCandidate{RawKey: "k:b", Pattern: "k:b", Type: "string", EstBytes: 500})
	h.MaybeAdd(BigKeyCandidate{RawKey: "k:d", Pattern: "k:d", Type: "string", EstBytes: 500})

	if h.WouldAccept(499) {
		t.Fatal("smaller key should be rejected by WouldAccept")
	}
	if !h.WouldAccept(500) || !h.WouldAccept(501) {
		t.Fatal("equal or larger key should pass WouldAccept")
	}
	if h.WouldAcceptBytes(499, []byte("k:a")) {
		t.Fatal("smaller key should be rejected by WouldAcceptBytes")
	}
	if h.WouldAcceptBytes(500, []byte("k:e")) {
		t.Fatal("equal-size lexicographically larger key should be rejected")
	}
	if !h.WouldAcceptBytes(500, []byte("k:a")) {
		t.Fatal("equal-size lexicographically smaller key should be accepted")
	}
	h.MaybeAdd(BigKeyCandidate{RawKey: "k:a", Pattern: "k:a", Type: "string", EstBytes: 500})
	got := h.Finalize(nil, nil)
	if len(got) != 2 || got[0].Key != "k:a" || got[1].Key != "k:b" {
		t.Fatalf("unexpected tie-broken top-2 keys: %+v", got)
	}
}
