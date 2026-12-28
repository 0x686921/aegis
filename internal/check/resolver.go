package check

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/kauricre/aegis/internal/wba"
)

// KeyResolver looks up key directories with wba's fetcher and limits the
// downloads. That fetcher downloads in a goroutine that outlives the request
// and waits, with no time limit, for one of max_concurrent_fetches download
// slots, so without the limit every request that needed a download while all
// slots were busy would leave such a goroutine behind, also after its client
// disconnected.
//
// A request whose answer the fetcher has cached gets it at once. Any other
// lookup, also one of an agent whose cached key directory is stale, waits for
// one of max_concurrent_fetches slots of its own, but only while a request
// waits for it, and keeps the slot until the fetcher answers it, so at most
// that many lookups are in the fetcher at once. The slot covers every download
// of the lookup, also the second one when an agent's well-known key directory
// is absent.
//
// A lookup takes one of hostShare places of its host name before it waits for
// a slot, so one slow host cannot hold every slot when there are several, and
// the lookups that wait for a busy host hold none.
//
// A request waits at most timeout for its lookup to start. Then it gets the
// stale key directory when the fetcher has one. net/http does not cancel an
// HTTP/1.1 request whose client disconnects before its body is read, so this
// also ends the wait of such a request.
type KeyResolver struct {
	fetcher *wba.Fetcher
	// Exported only for the Caddy module's tests, which fill it.
	Slots     chan struct{}
	hostShare int
	timeout   time.Duration

	mu sync.Mutex
	// The lookups that have not ended, by key.
	lookups map[string]*lookup
	// The hosts of these lookups and of ended ones whose run has not returned,
	// by name without the port.
	hosts map[string]*lookupHost
}

// lookup is one lookup of a key directory that needs a download, shared by the
// requests that wait for it.
type lookup struct {
	waiters   int           // the requests that wait for it
	started   bool          // whether it has a slot and is in the fetcher
	abandoned chan struct{} // closed when the last request leaves before it starts
	done      chan struct{} // closed once dir, id and err are set
	dir       *wba.Directory
	id        *url.URL
	err       error
}

// lookupHost is a host name that lookups download from.
type lookupHost struct {
	lookups int           // the lookups that use it
	slots   chan struct{} // its share of the resolver's slots
}

// NewKeyResolver returns a KeyResolver whose fetcher has opts.
func NewKeyResolver(opts wba.FetcherOptions) *KeyResolver {
	// Provision runs before Validate rejects a negative limit, which, like
	// zero, wba replaces with its default.
	slots, timeout := opts.MaxConcurrentFetches, opts.Timeout
	if slots <= 0 {
		slots = wba.DefaultMaxConcurrentFetches
	}
	if timeout <= 0 {
		timeout = wba.DefaultFetchTimeout
	}
	return &KeyResolver{
		fetcher:   wba.NewFetcher(opts),
		Slots:     make(chan struct{}, slots),
		hostShare: max(slots/4, 1),
		timeout:   timeout,
		lookups:   make(map[string]*lookup),
		hosts:     make(map[string]*lookupHost),
	}
}

func (r *KeyResolver) Resolve(ctx context.Context, where wba.Lookup) (*wba.Directory, *url.URL, error) {
	key := where.Key()
	l, dir, id, err := r.join(key, where)
	if l == nil {
		return dir, id, err
	}

	timeout := time.NewTimer(r.timeout)
	defer timeout.Stop()
	for {
		select {
		case <-l.done:
			return l.dir, l.id, l.err
		case <-ctx.Done():
			r.mu.Lock()
			r.leave(key, l)
			r.mu.Unlock()
			return nil, nil, fmt.Errorf("%w: %w", wba.ErrFetchFailed, ctx.Err())
		case <-timeout.C:
			r.mu.Lock()
			if l.started {
				// The download has its own limit, and the timer does not
				// fire again.
				r.mu.Unlock()
				continue
			}
			r.leave(key, l)
			r.mu.Unlock()
			dir, id, _, err := r.fetcher.Cached(where)
			if dir == nil && err == nil {
				err = fmt.Errorf("%w: lookup did not start within %s", wba.ErrFetchFailed, r.timeout)
			}
			return dir, id, err
		}
	}
}

// join adds one request to the lookup of where, whose key is key, and starts
// the lookup when there is none. The lookup is nil when the fetcher has the
// answer cached, which join then returns.
func (r *KeyResolver) join(key string, where wba.Lookup) (*lookup, *wba.Directory, *url.URL, error) {
	r.mu.Lock()
	// A server can recover a panic of one request, which must not leave mu held.
	defer r.mu.Unlock()
	// A started lookup leaves r.lookups only after the fetcher has cached its
	// result, so with mu held a request cannot miss both.
	if dir, id, final, err := r.fetcher.Cached(where); final {
		return nil, dir, id, err
	}
	l := r.lookups[key]
	if l == nil {
		l = &lookup{abandoned: make(chan struct{}), done: make(chan struct{})}
		r.lookups[key] = l
		// All URLs of a lookup are on one host.
		name := where.URLs[0].Hostname()
		host := r.hosts[name]
		if host == nil {
			host = &lookupHost{slots: make(chan struct{}, r.hostShare)}
			r.hosts[name] = host
		}
		host.lookups++
		go r.run(key, where, l, name, host)
	}
	l.waiters++
	return l, nil, nil, nil
}

// leave takes one request off l, and drops l when it was the last one and l
// has not started. The caller holds mu.
func (r *KeyResolver) leave(key string, l *lookup) {
	l.waiters--
	if l.waiters == 0 && !l.started {
		delete(r.lookups, key)
		close(l.abandoned)
	}
}

// run hands l to the fetcher once it gets a place of its host and a slot,
// unless no request waits for it by then.
func (r *KeyResolver) run(key string, where wba.Lookup, l *lookup, name string, host *lookupHost) {
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		host.lookups--
		if host.lookups == 0 {
			delete(r.hosts, name)
		}
	}()
	select {
	case host.slots <- struct{}{}:
		defer func() { <-host.slots }()
	case <-l.abandoned:
		return
	}
	select {
	case r.Slots <- struct{}{}:
		defer func() { <-r.Slots }()
	case <-l.abandoned:
		return
	}
	r.mu.Lock()
	if l.waiters == 0 {
		// The last request left as the slot came free.
		r.mu.Unlock()
		return
	}
	l.started = true
	r.mu.Unlock()

	l.dir, l.id, l.err = r.fetcher.Resolve(context.Background(), where)

	r.mu.Lock()
	delete(r.lookups, key)
	r.mu.Unlock()
	close(l.done)
}
