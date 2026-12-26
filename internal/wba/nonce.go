// Copied from github.com/TecharoHQ/samesame v1.0.0 (nonce.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultNonceStoreSize is the default capacity of a MemoryNonceStore.
const DefaultNonceStoreSize = 1 << 16

// NonceStore records signature nonces to detect replays.
//
// CheckAndRecord must atomically check whether nonce has been seen in scope
// and, if not, record it until the given time. It returns true when the
// nonce is fresh. The verifier passes the agent's identifier, or its keyid
// for static keys, as scope, so one agent's nonces cannot collide with
// another's.
//
// If CheckAndRecord returns an error, the verifier treats the signature as
// unverified: without nonce state it cannot say whether the request is a
// replay (protocol draft Appendix C.6).
type NonceStore interface {
	CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (fresh bool, err error)
}

// MemoryNonceStore is an in-process NonceStore with a fixed capacity.
// Entries are forgotten once their signature expires.
//
// When the store is full, it evicts the soonest-expiring nonce of the group
// holding the most entries instead of refusing new ones. The scopes on one
// host name form one group, so the host with the most nonces loses its own
// first, under however many URLs its agents sign, and every agent stays
// verifiable. Agents on many hosts can still evict the nonces of another
// host. Evicted reports how often the store evicts.
type MemoryNonceStore struct {
	mu      sync.Mutex
	max     int
	now     func() time.Time
	entries map[nonceKey]nonceValue
	groups  map[string]*nonceGroup
	expiry  nonceHeap // every entry by expiry; stale items are skipped

	// byCount[n] is the set of groups holding n entries, and maxCount is
	// the largest n with a non-empty set. Together they find the largest
	// group in constant time.
	byCount  map[int]map[string]struct{}
	maxCount int

	evicted atomic.Uint64
}

// nonceKey identifies an entry by a digest of its scope and nonce, so that an
// entry takes the same memory however long they are.
type nonceKey [sha256.Size]byte

// keyOf returns the key of nonce in scope. The length of scope in front keeps
// two pairs apart that join to the same text.
func keyOf(scope, nonce string) nonceKey {
	b := binary.BigEndian.AppendUint64(nil, uint64(len(scope)))
	b = append(b, scope...)
	b = append(b, nonce...)
	return sha256.Sum256(b)
}

type nonceValue struct {
	until time.Time
	group *nonceGroup
}

type nonceGroup struct {
	name  string
	count int
	queue nonceHeap // this group's entries by expiry; stale items are skipped
}

// groupOf returns the group that scope counts in, which is the lowercase host
// name of its URL without the port. A scope that is not a URL with a host is
// its own group.
func groupOf(scope string) string {
	u, err := url.Parse(scope)
	if err != nil || u.Hostname() == "" {
		return scope
	}
	return strings.ToLower(u.Hostname())
}

// NewMemoryNonceStore creates a MemoryNonceStore holding at most size
// nonces. A size of zero or less means DefaultNonceStoreSize.
func NewMemoryNonceStore(size int) *MemoryNonceStore {
	if size <= 0 {
		size = DefaultNonceStoreSize
	}
	return &MemoryNonceStore{
		max:     size,
		now:     time.Now,
		entries: make(map[nonceKey]nonceValue),
		groups:  make(map[string]*nonceGroup),
		byCount: make(map[int]map[string]struct{}),
	}
}

func (s *MemoryNonceStore) CheckAndRecord(_ context.Context, scope, nonce string, until time.Time) (bool, error) {
	key, group := keyOf(scope, nonce), groupOf(scope)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.expire(now)

	if _, ok := s.entries[key]; ok {
		return false, nil
	}
	if !until.After(now) {
		// Already expired; the verifier rejects the signature anyway, and
		// there is nothing to remember.
		return true, nil
	}
	if len(s.entries) >= s.max {
		s.evictFromLargest()
	}

	s.add(key, group, until)
	return true, nil
}

// Len returns the number of nonces currently remembered.
func (s *MemoryNonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Evicted returns how many unexpired nonces were dropped to make room.
func (s *MemoryNonceStore) Evicted() uint64 { return s.evicted.Load() }

func (s *MemoryNonceStore) add(key nonceKey, group string, until time.Time) {
	g, ok := s.groups[group]
	if !ok {
		// group can be a part of the scope, and without a copy it would keep
		// the whole scope in memory.
		g = &nonceGroup{name: strings.Clone(group)}
		s.groups[g.name] = g
	}
	s.entries[key] = nonceValue{until, g}
	s.setCount(g.name, g.count, g.count+1)
	g.count++

	e := nonceEntry{key: key, until: until}
	heap.Push(&g.queue, e)
	heap.Push(&s.expiry, e)

	// Evicted entries stay in the expiry heap until they expire. Under a
	// sustained flood that could be far more than max, so rebuild it from
	// the live entries now and then; the cost is amortized over max adds.
	if s.expiry.Len() > 2*s.max {
		s.expiry = s.expiry[:0]
		for k, v := range s.entries {
			s.expiry = append(s.expiry, nonceEntry{key: k, until: v.until})
		}
		heap.Init(&s.expiry)
	}
}

// heapSizes reports the expiry heap length and the total of all group
// queue lengths, for tests.
func (s *MemoryNonceStore) heapSizes() (expiry, queues int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.groups {
		queues += g.queue.Len()
	}
	return s.expiry.Len(), queues
}

func (s *MemoryNonceStore) remove(key nonceKey) {
	g := s.entries[key].group
	delete(s.entries, key)

	s.setCount(g.name, g.count, g.count-1)
	g.count--
	if g.count == 0 {
		delete(s.groups, g.name)
		return
	}
	s.dropStale(g)
}

// live reports whether e still describes a stored entry.
func (s *MemoryNonceStore) live(e nonceEntry) bool {
	v, ok := s.entries[e.key]
	return ok && v.until.Equal(e.until)
}

// dropStale pops removed entries off the front of a group's queue so the
// queue does not grow without bound.
func (s *MemoryNonceStore) dropStale(g *nonceGroup) {
	for g.queue.Len() > 0 && !s.live(g.queue[0]) {
		heap.Pop(&g.queue)
	}
}

func (s *MemoryNonceStore) expire(now time.Time) {
	for s.expiry.Len() > 0 && !s.expiry[0].until.After(now) {
		e := heap.Pop(&s.expiry).(nonceEntry)
		if s.live(e) {
			s.remove(e.key)
		}
	}
}

func (s *MemoryNonceStore) evictFromLargest() {
	for group := range s.byCount[s.maxCount] {
		g := s.groups[group]
		s.dropStale(g)
		e := heap.Pop(&g.queue).(nonceEntry)
		s.remove(e.key)
		s.evicted.Add(1)
		return
	}
}

func (s *MemoryNonceStore) setCount(group string, from, to int) {
	if from > 0 {
		delete(s.byCount[from], group)
		if len(s.byCount[from]) == 0 {
			delete(s.byCount, from)
		}
	}
	if to > 0 {
		set, ok := s.byCount[to]
		if !ok {
			set = make(map[string]struct{})
			s.byCount[to] = set
		}
		set[group] = struct{}{}
	}

	if to > s.maxCount {
		s.maxCount = to
	}
	for s.maxCount > 0 && len(s.byCount[s.maxCount]) == 0 {
		s.maxCount--
	}
}

type nonceEntry struct {
	key   nonceKey
	until time.Time
}

type nonceHeap []nonceEntry

func (h nonceHeap) Len() int           { return len(h) }
func (h nonceHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h nonceHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *nonceHeap) Push(x any)        { *h = append(*h, x.(nonceEntry)) }
func (h *nonceHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	// A heap that got much shorter moves to a smaller slice, which frees the
	// rest. Halving at a quarter leaves many calls between two moves.
	if len(*h) < cap(old)/4 {
		*h = append(make(nonceHeap, 0, cap(old)/2), *h...)
	}
	return e
}
