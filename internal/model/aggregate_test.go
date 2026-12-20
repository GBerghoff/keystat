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
