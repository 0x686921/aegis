//go:build linux

package main

import (
	"sync"
	"time"
)

// shared hands out one value for each key and drops it 10 seconds after its last
// user has released it, so that new workers find what the ones they replace have
// used.
type shared[K comparable, T any] struct {
	mu     sync.Mutex
	values map[K]*sharedValue[T]
}

type sharedValue[T any] struct {
	value T
	users int
	takes int // how often it was taken
}

// take returns the value for key, which build makes when there is none. The
// caller calls release once.
func (s *shared[K, T]) take(key K, build func() T) (value T, release func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.values[key]
	if v == nil {
		v = &sharedValue[T]{value: build()}
		if s.values == nil {
			s.values = make(map[K]*sharedValue[T])
		}
		s.values[key] = v
	}
	v.users++
	v.takes++
	return v.value, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		v.users--
		if v.users > 0 {
			return
		}
		takes := v.takes
		time.AfterFunc(10*time.Second, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			// A value that was taken since then has a user, or a later release
			// that drops it.
			if v.takes == takes {
				delete(s.values, key)
			}
		})
	}
}
