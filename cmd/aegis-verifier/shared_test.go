//go:build linux

package main

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestShared(t *testing.T) {
	// build returns the number of the value it builds.
	newShared := func() (s *shared[string, int], take func(key string) (int, func())) {
		s = new(shared[string, int])
		built := 0
		return s, func(key string) (int, func()) {
			return s.take(key, func() int {
				built++
				return built
			})
		}
	}
	kept := func(s *shared[string, int]) int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.values)
	}
	wait := func(d time.Duration) {
		time.Sleep(d)
		synctest.Wait()
	}

	t.Run("one value for each key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, take := newShared()
			for _, want := range []struct {
				key   string
				value int
			}{{"a", 1}, {"a", 1}, {"b", 2}, {"a", 1}} {
				if got, _ := take(want.key); got != want.value {
					t.Errorf("value of %s = %d, want %d", want.key, got, want.value)
				}
			}
		})
	})

	t.Run("dropped 10 seconds after its last user", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, take := newShared()
			_, releaseFirst := take("a")
			_, releaseSecond := take("a")
			releaseFirst()
			wait(time.Minute)
			if kept(s) != 1 {
				t.Fatal("dropped with a user left")
			}
			releaseSecond()
			wait(10*time.Second - 1)
			if kept(s) != 1 {
				t.Fatal("dropped before 10 seconds")
			}
			wait(1)
			if kept(s) != 0 {
				t.Fatal("kept after 10 seconds")
			}
			if got, _ := take("a"); got != 2 {
				t.Errorf("value = %d, want a new one", got)
			}
		})
	})

	t.Run("kept when taken again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, take := newShared()
			_, release := take("a")
			release()
			wait(9 * time.Second)
			got, release := take("a")
			if got != 1 {
				t.Errorf("value = %d, want the first one", got)
			}
			wait(time.Minute)
			if kept(s) != 1 {
				t.Fatal("dropped with a user left")
			}
			release()
			wait(time.Second)

			// The first release's 10 seconds end within those of a later one.
			_, release = take("a")
			release()
			wait(9*time.Second + 500*time.Millisecond)
			if kept(s) != 1 {
				t.Fatal("dropped 10 seconds after a release that was not the last")
			}
			wait(500 * time.Millisecond)
			if kept(s) != 0 {
				t.Fatal("kept after 10 seconds")
			}
		})
	})
}
