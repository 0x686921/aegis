// Copied from github.com/TecharoHQ/samesame v1.0.0 (nonce_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testNonceStore returns a store with a controllable clock.
func testNonceStore(size int) (*MemoryNonceStore, *time.Time) {
	now := time.Unix(1_000_000, 0)
	s := NewMemoryNonceStore(size)
	s.now = func() time.Time { return now }
	return s, &now
}

func mustCheck(t *testing.T, s *MemoryNonceStore, scope, nonce string, until time.Time, wantFresh bool) {
	t.Helper()

	fresh, err := s.CheckAndRecord(context.Background(), scope, nonce, until)
	if err != nil {
		t.Fatalf("%s/%s: %v", scope, nonce, err)
	}
	if fresh != wantFresh {
		t.Fatalf("%s/%s: want fresh=%v, got %v", scope, nonce, wantFresh, fresh)
	}
}

func TestMemoryNonceStore(t *testing.T) {
	t.Parallel()

	s, now := testNonceStore(4)
	later := func(d time.Duration) time.Time { return now.Add(d) }

	mustCheck(t, s, "agent", "a", later(time.Minute), true)
	mustCheck(t, s, "agent", "a", later(time.Minute), false)

	// Nonces are per scope.
	mustCheck(t, s, "other", "a", later(time.Minute), true)

	// An already-expired signature has nothing to remember.
	mustCheck(t, s, "agent", "b", *now, true)
	if s.Len() != 2 {
		t.Fatalf("want 2 nonces, got %d", s.Len())
	}

	// Once a nonce expires it is forgotten.
	*now = now.Add(time.Minute)
	mustCheck(t, s, "agent", "a", later(time.Minute), true)
	if s.Len() != 1 {
		t.Fatalf("want 1 nonce after expiry, got %d", s.Len())
	}
	if len(s.groups) != 1 {
		t.Errorf("want 1 group after expiry, got %d", len(s.groups))
	}
	if s.Evicted() != 0 {
		t.Errorf("want no evictions, got %d", s.Evicted())
	}
}

// A flood from one scope must not stop other scopes from being checked,
// and must not evict their nonces.
func TestMemoryNonceStoreFloodEvictsFlooder(t *testing.T) {
	t.Parallel()

	s, now := testNonceStore(8)
	until := now.Add(24 * time.Hour)

	mustCheck(t, s, "honest", "h1", until, true)
	for i := range 100 {
		mustCheck(t, s, "flooder", fmt.Sprint(i), until, true)
	}

	// The honest agent still gets answers, and its nonce survived.
	mustCheck(t, s, "honest", "h2", until, true)
	mustCheck(t, s, "honest", "h1", until, false)

	if s.Len() != 8 {
		t.Errorf("want the store full at 8, got %d", s.Len())
	}
	if s.Evicted() == 0 {
		t.Error("evictions were not counted")
	}
}

func TestMemoryNonceStoreEvictsLargestScopeFirst(t *testing.T) {
	t.Parallel()

	s, now := testNonceStore(6)

	// small holds 1, big holds 3 with different expiries, mid holds 2.
	mustCheck(t, s, "small", "s", now.Add(time.Hour), true)
	mustCheck(t, s, "big", "b-late", now.Add(3*time.Hour), true)
	mustCheck(t, s, "big", "b-soon", now.Add(time.Hour), true)
	mustCheck(t, s, "big", "b-mid", now.Add(2*time.Hour), true)
	mustCheck(t, s, "mid", "m1", now.Add(time.Hour), true)
	mustCheck(t, s, "mid", "m2", now.Add(time.Hour), true)

	// Full: the next add evicts big's soonest-expiring nonce.
	mustCheck(t, s, "small", "s2", now.Add(time.Hour), true)

	mustCheck(t, s, "big", "b-late", now.Add(3*time.Hour), false)
	mustCheck(t, s, "big", "b-mid", now.Add(2*time.Hour), false)
	mustCheck(t, s, "mid", "m1", now.Add(time.Hour), false)
	mustCheck(t, s, "small", "s", now.Add(time.Hour), false)
	if s.Evicted() != 1 {
		t.Errorf("want 1 eviction, got %d", s.Evicted())
	}

	// b-soon was the one evicted, so it reads as fresh again. Re-adding it
	// evicts another nonce from the now-largest scope.
	mustCheck(t, s, "big", "b-soon", now.Add(time.Hour), true)
}

// The scopes on one host name count together, so a full store keeps the nonces
// of a host that holds fewer, also when those expire first.
func TestMemoryNonceStoreEvictsByHost(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, scope string }{
		{"many paths", "https://other.example/%d"},
		{"many ports", "https://other.example:%d/d"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			const first = "https://first.example/d"
			s, now := testNonceStore(64)
			mustCheck(t, s, first, "h1", now.Add(time.Hour), true)
			mustCheck(t, s, first, "h2", now.Add(time.Hour), true)
			for i := range 200 {
				mustCheck(t, s, fmt.Sprintf(tc.scope, 1024+i), "n", now.Add(2*time.Hour), true)
			}

			mustCheck(t, s, first, "h1", now.Add(time.Hour), false)
			mustCheck(t, s, first, "h2", now.Add(time.Hour), false)
		})
	}
}

func TestGroupOf(t *testing.T) {
	t.Parallel()

	for scope, want := range map[string]string{
		"https://Agent.Example:8443/d?q=1": "agent.example",
		"https://[2001:db8::1]:8443/d":     "2001:db8::1",
		"keyid:abc":                        "keyid:abc",
		"https://:8443/d":                  "https://:8443/d",
	} {
		if got := groupOf(scope); got != want {
			t.Errorf("groupOf(%q) = %q, want %q", scope, got, want)
		}
	}
}

// Scopes on one host name still have nonces of their own.
func TestMemoryNonceStoreChecksFullScope(t *testing.T) {
	t.Parallel()

	s, now := testNonceStore(4)
	until := now.Add(time.Hour)
	for _, scope := range []string{"https://agent.example/a", "https://agent.example/b"} {
		mustCheck(t, s, scope, "n", until, true)
		mustCheck(t, s, scope, "n", until, false)
	}
}

// A scope and a nonce that join to the same text are still two pairs.
func TestMemoryNonceStoreSeparatesScopeAndNonce(t *testing.T) {
	t.Parallel()

	s, now := testNonceStore(4)
	until := now.Add(time.Hour)
	mustCheck(t, s, "ab", "c", until, true)
	mustCheck(t, s, "a", "bc", until, true)
	mustCheck(t, s, "ab", "c", until, false)
	mustCheck(t, s, "a", "bc", until, false)
}

// A long scope must take no more memory than a short one, also when each nonce
// has a host of its own and while evicted nonces wait in the expiry heap. The
// test is not parallel because it measures the heap of the whole process.
func TestMemoryNonceStoreMemoryIgnoresScopeLength(t *testing.T) {
	const size = 1 << 13

	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	// fill returns the heap of a store once it is full, and once it has evicted
	// as many nonces as it holds.
	fill := func(t *testing.T, hosts, pathLen int) (full, evicted int64) {
		before := heap()
		s, now := testNonceStore(size)
		path := strings.Repeat("a", pathLen)
		for i := range 2 * size {
			scope := fmt.Sprintf("https://%d.example/%s", i%hosts, path)
			mustCheck(t, s, scope, fmt.Sprint(i), now.Add(time.Hour+time.Duration(i)), true)
			if i == size-1 {
				full = heap() - before
			}
		}
		evicted = heap() - before
		runtime.KeepAlive(s)
		return full, evicted
	}

	for _, tc := range []struct {
		name  string
		hosts int
	}{
		{"one host", 1},
		{"a host per nonce", 2 * size},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shortFull, shortEvicted := fill(t, tc.hosts, 40)
			longFull, longEvicted := fill(t, tc.hosts, 2048)
			t.Logf("full: %d and %d bytes, after evictions: %d and %d bytes", shortFull, longFull, shortEvicted, longEvicted)
			if longFull > shortFull*11/10 {
				t.Errorf("full store with long scopes takes %d bytes, with short ones %d", longFull, shortFull)
			}
			if longEvicted > shortEvicted*11/10 {
				t.Errorf("store that evicted takes %d bytes with long scopes, with short ones %d", longEvicted, shortEvicted)
			}
		})
	}
}

// A sustained flood must not grow internal state past the capacity bound.
func TestMemoryNonceStoreBoundedUnderFlood(t *testing.T) {
	t.Parallel()

	const size = 64
	s, now := testNonceStore(size)
	until := now.Add(24 * time.Hour)

	for i := range 100 * size {
		mustCheck(t, s, fmt.Sprint("scope", i%7), fmt.Sprint(i), until, true)
	}

	expiry, queues := s.heapSizes()
	if expiry > 2*size+1 {
		t.Errorf("expiry heap grew to %d, bound is %d", expiry, 2*size+1)
	}
	if queues > 2*size {
		t.Errorf("scope queues grew to %d", queues)
	}
	if s.Len() != size {
		t.Errorf("want %d live nonces, got %d", size, s.Len())
	}
}

// A host that filled the store and then holds one nonce must not keep the
// memory of a full store.
func TestMemoryNonceStoreHeapsShrink(t *testing.T) {
	t.Parallel()

	const (
		size  = 1 << 10
		hosts = 16
	)
	s, now := testNonceStore(size)
	for host := range hosts {
		scope := fmt.Sprintf("https://%d.example/d", host)
		mustCheck(t, s, scope, "kept", now.Add(24*time.Hour), true)
		for i := s.Len(); i < size; i++ {
			mustCheck(t, s, scope, fmt.Sprint(i), now.Add(time.Minute), true)
		}
		*now = now.Add(time.Minute)
		s.expire(*now)
	}

	if s.Len() != hosts || s.Evicted() != 0 {
		t.Fatalf("want %d nonces and no evictions, got %d and %d", hosts, s.Len(), s.Evicted())
	}
	queues := 0
	for _, g := range s.groups {
		queues += cap(g.queue)
	}
	if limit := 8 * hosts; cap(s.expiry) > limit || queues > limit {
		t.Errorf("%d nonces keep room for %d in the expiry heap and %d in the queues, limit is %d", hosts, cap(s.expiry), queues, limit)
	}
}

// Finding the scope to evict from must not scan every scope, or a flood of
// distinct scopes (as from wildcard subdomains) would make each insert
// slow. Wall-clock limits are flaky, especially under -race, so compare
// many scopes against few: a per-eviction scan would make the first
// hundreds of times slower, while constant-time bookkeeping keeps them
// close.
func TestMemoryNonceStoreManyScopes(t *testing.T) {
	t.Parallel()

	const (
		size    = 1 << 14
		inserts = 50_000
	)

	run := func(scopes int) time.Duration {
		s, now := testNonceStore(size)
		until := now.Add(time.Hour)
		start := time.Now()
		for i := range inserts {
			if _, err := s.CheckAndRecord(context.Background(), fmt.Sprint(i%scopes), fmt.Sprint(i), until); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start)
	}

	// A busy machine can stall any run, so the shortest of three counts.
	few, many := run(8), run(inserts) // many gives every insert its own scope
	for range 2 {
		few, many = min(few, run(8)), min(many, run(inserts))
	}
	if ratio := float64(many) / float64(few); ratio > 10 {
		t.Errorf("inserts over many scopes took %.1fx as long as over few (%s vs %s)", ratio, many, few)
	}
}

func TestMemoryNonceStoreConcurrent(t *testing.T) {
	t.Parallel()

	s := NewMemoryNonceStore(0)
	until := time.Now().Add(time.Hour)

	var (
		wg    sync.WaitGroup
		fresh atomic.Int64
	)
	for i := range 64 {
		wg.Go(func() {
			// Every goroutine races on the same 8 nonces.
			ok, err := s.CheckAndRecord(context.Background(), "agent", fmt.Sprint(i%8), until)
			if err != nil {
				t.Error(err)
			}
			if ok {
				fresh.Add(1)
			}
		})
	}
	wg.Wait()

	if got := fresh.Load(); got != 8 {
		t.Errorf("want exactly 8 fresh nonces, got %d", got)
	}
}
