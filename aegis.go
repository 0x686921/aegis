// Package aegis is a Caddy module that checks Web Bot Auth signatures on
// incoming requests and tells the rest of the Caddy config which outcome each
// request got.
package aegis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/0x686921/aegis/internal/wba"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("web_bot_auth", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("web_bot_auth", httpcaddyfile.Before, "method")
}

// tweakFetcher, when set, changes the options of the fetcher that downloads
// key directories. Only tests set it, to reach key directories on a loopback
// test server through AllowPrivateAddresses and TLSConfig, which config never
// reaches.
var tweakFetcher func(*wba.FetcherOptions)

// tweakVerifier, when set, changes the options of the verifier. Only tests set
// it, to check published test vectors at the times the vectors give, with keys
// from their key directory, whose host does not exist, through Now and
// Resolver, which config never reaches.
var tweakVerifier func(*wba.VerifierOptions)

// fetchers and nonceStores hold the key caches and nonce stores that the loaded
// handlers share, as Handler describes. Each is dropped once no loaded handler
// uses it.
var fetchers, nonceStores = caddy.NewUsagePool(), caddy.NewUsagePool()

// Handler checks the Web Bot Auth signature of each request with its copy of
// samesame's verifier, writes the outcome and its details to the
// {web_bot_auth.*} placeholders and to a web_bot_auth object in the request's
// access log line, and passes the request on unless the mode blocks it. Every
// setting is optional: an absent mode is observe, an absent identity_header
// removes and sets no header, and any other absent setting keeps its default.
//
// Handlers with the same key discovery settings share one cache of key
// directories, and handlers without nonce_store and with the same max_nonces
// share the nonces they remember, also across config reloads. Handlers whose
// nonce_store modules return the same NonceStoreKey share nonces too. An
// absent setting counts as different from one set to its default.
type Handler struct {
	// Which requests are blocked: observe, the default, blocks none; enforce
	// blocks invalid requests, with the status code the verifier suggests; require
	// also blocks unverified requests, with a 403 and an Accept-Signature
	// header that asks for a signature.
	Mode string `json:"mode,omitempty"`

	// The request header that tells upstreams which agent sent a verified
	// request, set to the agent's key directory URL. Any copy a client sends,
	// also one whose name differs only in case or in which punctuation it has,
	// which CGI upstreams can read as the same header, is removed from every
	// request, whatever the outcome. When unset, no header is removed or set.
	IdentityHeader string `json:"identity_header,omitempty"`

	// The only hosts whose agents' key directories are downloaded, each as
	// host or host:port; when unset, any host. Agents on other hosts get
	// unverified.
	AllowedHosts []string `json:"allowed_hosts,omitempty"`

	// How long one key directory download may take, and how long a request
	// waits for the lookup of its key directory to start.
	FetchTimeout *caddy.Duration `json:"fetch_timeout,omitempty"`

	// The largest key directory accepted, in bytes after decompression.
	MaxDirectorySize *int64 `json:"max_directory_size,omitempty"`

	// How long a downloaded key directory stays fresh when its response sets
	// no cache lifetime.
	TTL *caddy.Duration `json:"ttl,omitempty"`

	// The shortest and the longest time a downloaded key directory stays
	// fresh, whatever its response or ttl says.
	MinTTL *caddy.Duration `json:"min_ttl,omitempty"`
	MaxTTL *caddy.Duration `json:"max_ttl,omitempty"`

	// The base of the wait after a failed key directory download before the
	// next one. It doubles with each consecutive failure.
	NegativeTTL *caddy.Duration `json:"negative_ttl,omitempty"`

	// The most key directories cached at once, counting those whose download
	// failed. The cache also holds at most 64 MiB, whatever this number is.
	MaxCacheEntries *int `json:"max_cache_entries,omitempty"`

	// The most key directory downloads in flight at once, across all agents.
	// One host name, whatever the port, gets at most a quarter of them,
	// rounded down, and at least one.
	MaxConcurrentFetches *int `json:"max_concurrent_fetches,omitempty"`

	// The longest time from created to expires accepted in a signature.
	MaxValidity *caddy.Duration `json:"max_validity,omitempty"`

	// The tolerance applied to the created and expires times of a signature.
	ClockSkew *caddy.Duration `json:"clock_skew,omitempty"`

	// The most Web Bot Auth signatures one request may carry. A request with
	// more gets invalid.
	MaxSignatures *int `json:"max_signatures,omitempty"`

	// The signature algorithms accepted, most preferred first, from
	// ml-dsa-44, ed25519, rsa-pss-sha512, ecdsa-p256-sha256 and
	// ecdsa-p384-sha384. Of several signatures on a request, the one whose
	// algorithm comes first is checked. When unset, ml-dsa-44 and ed25519.
	Algorithms []string `json:"algorithms,omitempty"`

	// The most nonces remembered at once to detect replays, across all
	// agents.
	MaxNonces *int `json:"max_nonces,omitempty"`

	// The module that keeps the nonces in place of this instance's memory, so
	// that several Caddy instances can share them. When unset, the nonces are
	// kept in memory.
	NonceStoreRaw json.RawMessage `json:"nonce_store,omitempty" caddy:"namespace=http.web_bot_auth.nonce_stores inline_key=store"`

	// How long one nonce_store check may take. Needs nonce_store.
	NonceStoreTimeout *caddy.Duration `json:"nonce_store_timeout,omitempty"`

	verifier *wba.Verifier
	logger   *zap.Logger

	// The handler's keys in fetchers, nonceStores and storeHealths. Only a
	// handler without nonce_store takes an entry of nonceStores, and only one
	// with nonce_store takes an entry of storeHealths.
	fetcherKey     string
	nonceStoreKey  int
	memoryNonces   bool
	storeHealthKey string

	// The loaded nonce_store module. Caddy clears NonceStoreRaw once it has
	// loaded the module, before Validate runs.
	nonceStore NonceStore

	// Whether the handler has logged its warning about insecure_transport.
	// Each config load makes new handlers, so each load can warn again.
	warned *atomic.Bool
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.web_bot_auth",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision builds the verifier from the settings.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	h.warned = new(atomic.Bool)

	fetcherOpts, verifierOpts, nonceStoreSize := h.options()
	// %#v names every option and quotes each allowed host, so two handlers get
	// the same key only when wba gets the same options.
	h.fetcherKey, h.nonceStoreKey = fmt.Sprintf("%#v", fetcherOpts), nonceStoreSize
	if tweakFetcher != nil {
		tweakFetcher(&fetcherOpts)
	}
	// A new fetcher or nonce store opens no connections and starts no
	// goroutines, so the one LoadOrStore drops when it finds a stored one
	// costs nothing to drop.
	fetcher, _ := fetchers.LoadOrStore(h.fetcherKey, newKeyResolver(fetcherOpts))
	verifierOpts.Resolver = fetcher.(*keyResolver)
	if h.NonceStoreRaw == nil {
		nonceStore, _ := nonceStores.LoadOrStore(h.nonceStoreKey, wba.NewMemoryNonceStore(nonceStoreSize))
		h.memoryNonces = true
		memory := nonceStore.(*wba.MemoryNonceStore)
		verifierOpts.NonceStore = sharedNonceStore{memory, memory}
	} else {
		mod, err := ctx.LoadModule(h, "NonceStoreRaw")
		if err != nil {
			return err
		}
		store, ok := mod.(NonceStore)
		if !ok {
			return fmt.Errorf("nonce_store module %T does not implement aegis.NonceStore", mod)
		}
		h.nonceStore, h.storeHealthKey = store, store.NonceStoreKey()
		health, _ := storeHealths.LoadOrStore(h.storeHealthKey, new(storeHealth))
		timeout := defaultNonceStoreTimeout
		if h.NonceStoreTimeout != nil {
			timeout = time.Duration(*h.NonceStoreTimeout)
		}
		verifierOpts.NonceStore = sharedNonceStore{h.storeHealthKey, guardedStore{store, h.storeHealthKey, health.(*storeHealth), timeout, h.logger}}
	}
	verifierOpts.Scheme = clientScheme
	if tweakVerifier != nil {
		tweakVerifier(&verifierOpts)
	}
	v, err := wba.NewVerifier(verifierOpts)
	if err != nil {
		return err
	}
	h.verifier = v
	return nil
}

// Cleanup releases the handler's key cache, and its in-memory nonce store or
// its entry of storeHealths. Caddy calls it once for each handler whose
// Provision ran, also when Provision or Validate fails. Provision takes the
// key cache before anything that can fail, and sets memoryNonces or nonceStore
// where it takes the other entry, with nothing that can fail in between.
func (h *Handler) Cleanup() error {
	// Delete returns only the errors of a Destruct method, which no value
	// has.
	_, _ = fetchers.Delete(h.fetcherKey)
	if h.memoryNonces {
		_, _ = nonceStores.Delete(h.nonceStoreKey)
	}
	if h.nonceStore != nil {
		_, _ = storeHealths.Delete(h.storeHealthKey)
	}
	return nil
}

// keyResolver looks up key directories with wba's fetcher and limits the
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
type keyResolver struct {
	fetcher   *wba.Fetcher
	slots     chan struct{}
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

func newKeyResolver(opts wba.FetcherOptions) *keyResolver {
	// Provision runs before Validate rejects a negative limit, which, like
	// zero, wba replaces with its default.
	slots, timeout := opts.MaxConcurrentFetches, opts.Timeout
	if slots <= 0 {
		slots = wba.DefaultMaxConcurrentFetches
	}
	if timeout <= 0 {
		timeout = wba.DefaultFetchTimeout
	}
	return &keyResolver{
		fetcher:   wba.NewFetcher(opts),
		slots:     make(chan struct{}, slots),
		hostShare: max(slots/4, 1),
		timeout:   timeout,
		lookups:   make(map[string]*lookup),
		hosts:     make(map[string]*lookupHost),
	}
}

func (r *keyResolver) Resolve(ctx context.Context, where wba.Lookup) (*wba.Directory, *url.URL, error) {
	key := where.Key()
	r.mu.Lock()
	// A started lookup leaves r.lookups only after the fetcher has cached its
	// result, so with mu held a request cannot miss both.
	if dir, id, final, err := r.fetcher.Cached(where); final {
		r.mu.Unlock()
		return dir, id, err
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
	r.mu.Unlock()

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

// leave takes one request off l, and drops l when it was the last one and l
// has not started. The caller holds mu.
func (r *keyResolver) leave(key string, l *lookup) {
	l.waiters--
	if l.waiters == 0 && !l.started {
		delete(r.lookups, key)
		close(l.abandoned)
	}
}

// run hands l to the fetcher once it gets a place of its host and a slot,
// unless no request waits for it by then.
func (r *keyResolver) run(key string, where wba.Lookup, l *lookup, name string, host *lookupHost) {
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
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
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

// sharedNonceStore is a nonce store that handlers share. A request that passes
// several of them is checked by each, and the first check records its nonces,
// so at the later checks they count as fresh for that request only; any other
// request with one of them is still a replay.
//
// id tells stores apart. It is the *wba.MemoryNonceStore for memory and
// the NonceStoreKey for a nonce_store module.
type sharedNonceStore struct {
	id    any
	store wba.NonceStore
}

// recordedNonce is a nonce that a request recorded in a store. The store is
// part of it because a request can also pass a handler with another store,
// which must still record the nonce to catch replays sent to that handler.
type recordedNonce struct {
	store        any
	scope, nonce string
}

// recordedNoncesVar names the Caddy var that holds the nonces a request has
// recorded. Caddy keeps one set of vars per request, seen by all its handlers.
const recordedNoncesVar = "web_bot_auth.recorded_nonces"

func (s sharedNonceStore) CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error) {
	// An agent can send a nonce of any length, and its digest has one size. The
	// digest is in hex because a store that compares without case would confuse
	// two base64 values.
	digest := sha256.Sum256([]byte(nonce))
	nonce = hex.EncodeToString(digest[:])
	key := recordedNonce{s.id, scope, nonce}
	recorded, _ := caddyhttp.GetVar(ctx, recordedNoncesVar).(map[recordedNonce]bool)
	if recorded[key] {
		return true, nil
	}
	fresh, err := s.store.CheckAndRecord(ctx, scope, nonce, until)
	if fresh && err == nil {
		if recorded == nil {
			recorded = make(map[recordedNonce]bool)
			caddyhttp.SetVar(ctx, recordedNoncesVar, recorded)
		}
		recorded[key] = true
	}
	return fresh, err
}

// options returns wba's options for the settings, and the size of the
// nonce store. An absent setting stays zero, which wba replaces with its
// own default.
func (h *Handler) options() (fetcher wba.FetcherOptions, verifier wba.VerifierOptions, nonceStoreSize int) {
	return wba.FetcherOptions{
		AllowedHosts:         h.AllowedHosts,
		Timeout:              time.Duration(deref(h.FetchTimeout)),
		MaxBodySize:          deref(h.MaxDirectorySize),
		TTL:                  time.Duration(deref(h.TTL)),
		MinTTL:               time.Duration(deref(h.MinTTL)),
		MaxTTL:               time.Duration(deref(h.MaxTTL)),
		NegativeTTL:          time.Duration(deref(h.NegativeTTL)),
		MaxCacheEntries:      deref(h.MaxCacheEntries),
		MaxConcurrentFetches: deref(h.MaxConcurrentFetches),
	}, wba.VerifierOptions{
		MaxValidity:   time.Duration(deref(h.MaxValidity)),
		ClockSkew:     time.Duration(deref(h.ClockSkew)),
		MaxSignatures: deref(h.MaxSignatures),
		Algorithms:    h.Algorithms,
	}, deref(h.MaxNonces)
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// clientScheme returns the scheme the client used, which wba uses to
// refuse signatures sent over plain HTTP and to rebuild the signed URL. It
// trusts X-Forwarded-Proto only from peers that Caddy trusts as proxies, so
// the module needs no setting of its own: from such a peer, the last line of
// the header decides; otherwise the connection's own TLS does. wss counts as
// https, because Traefik sends it for WebSocket upgrades.
func clientScheme(r *http.Request) string {
	if proto := r.Header.Values("X-Forwarded-Proto"); len(proto) > 0 && fromTrustedProxy(r) {
		switch proto[len(proto)-1] {
		case "https", "wss":
			return "https"
		}
		return "http"
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// fromTrustedProxy reports whether the trusted_proxy var marks the peer that
// sent r as a trusted proxy. Caddy sets the var from trusted_proxies and
// trusted_proxies_unix before any handler runs.
func fromTrustedProxy(r *http.Request) bool {
	// Config can set the trusted_proxy var to a value of any type.
	trusted, _ := caddyhttp.GetVar(r.Context(), caddyhttp.TrustedProxyVarKey).(bool)
	return trusted
}

// Validate rejects an unknown mode, a zero or negative number, which wba
// would replace with its default, an empty, unknown or repeated algorithm in
// algorithms, and a min_ttl greater than max_ttl, under which every key
// directory would stay fresh for max_ttl.
func (h *Handler) Validate() error {
	switch h.Mode {
	case "", "observe", "enforce", "require":
	default:
		return fmt.Errorf("mode must be observe, enforce or require, not %q", h.Mode)
	}

	if err := errors.Join(
		checkPositive("fetch_timeout", h.FetchTimeout),
		checkPositive("max_directory_size", h.MaxDirectorySize),
		checkPositive("ttl", h.TTL),
		checkPositive("min_ttl", h.MinTTL),
		checkPositive("max_ttl", h.MaxTTL),
		checkPositive("negative_ttl", h.NegativeTTL),
		checkPositive("max_cache_entries", h.MaxCacheEntries),
		checkPositive("max_concurrent_fetches", h.MaxConcurrentFetches),
		checkPositive("max_validity", h.MaxValidity),
		checkPositive("clock_skew", h.ClockSkew),
		checkPositive("max_signatures", h.MaxSignatures),
		checkPositive("max_nonces", h.MaxNonces),
		checkPositive("nonce_store_timeout", h.NonceStoreTimeout),
	); err != nil {
		return err
	}
	hasStore := h.NonceStoreRaw != nil || h.nonceStore != nil
	if hasStore && h.MaxNonces != nil {
		return errors.New("max_nonces sizes the in-memory nonce store and does not apply with nonce_store")
	}
	if !hasStore && h.NonceStoreTimeout != nil {
		return errors.New("nonce_store_timeout needs nonce_store")
	}

	// JSON "algorithms": [] decodes to an empty list, which wba would
	// replace with its default.
	if h.Algorithms != nil && len(h.Algorithms) == 0 {
		return errors.New("algorithms must name at least one algorithm")
	}
	for i, name := range h.Algorithms {
		switch name {
		case wba.AlgMLDSA44, wba.AlgEd25519, wba.AlgRSAPSSSHA512, wba.AlgECDSAP256SHA256, wba.AlgECDSAP384SHA384:
		default:
			return fmt.Errorf("algorithms must be among ml-dsa-44, ed25519, rsa-pss-sha512, ecdsa-p256-sha256 and ecdsa-p384-sha384, not %q", name)
		}
		if slices.Contains(h.Algorithms[:i], name) {
			return fmt.Errorf("algorithms names %q twice", name)
		}
	}

	minTTL, minName := wba.DefaultMinTTL, "the default min_ttl"
	if h.MinTTL != nil {
		minTTL, minName = time.Duration(*h.MinTTL), "min_ttl"
	}
	maxTTL, maxName := wba.DefaultMaxTTL, "the default max_ttl"
	if h.MaxTTL != nil {
		maxTTL, maxName = time.Duration(*h.MaxTTL), "max_ttl"
	}
	if minTTL > maxTTL {
		return fmt.Errorf("%s %s is greater than %s %s", minName, minTTL, maxName, maxTTL)
	}
	return nil
}

func checkPositive[T ~int | ~int64](name string, v *T) error {
	if v != nil && *v <= 0 {
		return fmt.Errorf("%s must be positive", name)
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Any client could send the identity header to pass as a verified agent,
	// so it is removed before anything else, which keeps it off every path
	// out of this handler, including blocked requests that handle_errors
	// routes send upstream. A signature that covers it never verifies. CGI
	// upstreams can pass headers whose names differ only in case or in which
	// punctuation they have under one name, so a copy with any such spelling is
	// removed too.
	if h.IdentityHeader != "" {
		identity := cgiName(h.IdentityHeader)
		for name := range r.Header {
			if cgiName(name) == identity {
				delete(r.Header, name)
			}
		}
	}

	// The verifier checks the method, URL and request target the request
	// arrived with, which Caddy stores before any handler runs, so a rewrite
	// before this handler does not break the signature. Caddy stores no
	// headers, so a header change before it still does.
	orig := r.Context().Value(caddyhttp.OriginalRequestCtxKey).(http.Request)

	// httpsign, wba's signature engine, takes @request-target from RequestURI,
	// which a rewrite changes along with the URL. When a signature covers a
	// trailer field, httpsign also reads the whole body, with no size limit, so
	// the verifier's copy of r has no body.
	v := *r
	v.Method = orig.Method
	v.URL = orig.URL
	v.RequestURI = orig.RequestURI
	v.Body = http.NoBody

	res, err := h.verifier.Verify(&v)
	outcome := wba.OutcomeOf(err).String()
	reason := reasonOf(err)
	signed := !errors.Is(err, wba.ErrNoSignature)
	var agent, keyID, label string
	if err == nil {
		agent, keyID, label = res.Identifier.String(), res.KeyID, res.Label
	}

	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("web_bot_auth.outcome", outcome)
	repl.Set("web_bot_auth.signed", signed)
	repl.Set("web_bot_auth.reason", reason)
	repl.Set("web_bot_auth.agent", agent)
	repl.Set("web_bot_auth.keyid", keyID)
	repl.Set("web_bot_auth.label", label)

	// The access log line gets this object even when a later handler panics,
	// as reverse_proxy does when the client breaks off the response. Such a
	// panic skips the fields that log_append adds after the handlers it wraps
	// return. Set replaces the object of an earlier web_bot_auth handler, so
	// the line carries one.
	extra := r.Context().Value(caddyhttp.ExtraLogFieldsCtxKey).(*caddyhttp.ExtraLogFields)
	extra.Set(zap.Dict("web_bot_auth",
		zap.String("outcome", outcome),
		zap.Bool("signed", signed),
		zap.String("reason", reason),
		zap.String("agent", agent),
		zap.String("keyid", keyID),
		zap.String("label", label),
	))

	// Unsigned requests are most traffic, so only signed ones are logged.
	if signed {
		remoteIP, _ := repl.GetString("http.request.remote.host")
		h.logger.Debug("checked signature",
			zap.String("outcome", outcome),
			zap.String("reason", reason),
			zap.String("agent", agent),
			zap.String("keyid", keyID),
			zap.String("label", label),
			zap.Bool("signed", signed),
			zap.String("remote_ip", remoteIP),
		)

		// The module cannot read trusted_proxies to check the setup when the
		// config loads, so the handler's first insecure_transport outcome
		// after each load logs how to fix it.
		if errors.Is(err, wba.ErrInsecureTransport) && h.warned.CompareAndSwap(false, true) {
			fix := "signatures need HTTPS; behind a front server that ends TLS, use re-encryption, or send X-Forwarded-Proto from a front server that Caddy trusts as a proxy (trusted_proxies, or trusted_proxies_unix for a Unix socket)"
			if len(r.Header.Values("X-Forwarded-Proto")) > 0 && !fromTrustedProxy(r) {
				fix = "X-Forwarded-Proto was ignored because the peer is not a trusted proxy; add the front server to trusted_proxies, or set trusted_proxies_unix for a Unix socket"
			}
			h.logger.Warn("signed request over plain HTTP got insecure_transport: "+fix, zap.String("remote_ip", remoteIP))
		}
	}

	if status, challenge := blockStatus(h.Mode, err); status != 0 {
		if challenge {
			// With the default options, WriteChallenge cannot fail.
			_ = wba.WriteChallenge(w, wba.ChallengeOptions{})
		}
		// handle_errors routes can show this error's text in a response, so
		// it carries no wba error text, which can quote the client's
		// Signature-Agent header.
		return caddyhttp.Error(status, fmt.Errorf("blocked %s request: %s", outcome, reason))
	}
	if err == nil && h.IdentityHeader != "" {
		// Caddy's reverse_proxy removes each header that Connection names. A
		// signature may cover Connection, so it changes only after the check.
		removeConnectionOption(r.Header, h.IdentityHeader)
		r.Header.Set(h.IdentityHeader, agent)
	}
	return next.ServeHTTP(w, r)
}

// removeConnectionOption removes the options that equal name, compared without
// case, from the Connection lines in header, and each line that this leaves
// empty. Other options and lines stay as sent.
func removeConnectionOption(header http.Header, name string) {
	isName := func(option string) bool {
		return strings.EqualFold(textproto.TrimString(option), name)
	}
	var lines []string
	for _, line := range header["Connection"] {
		if options := strings.Split(line, ","); slices.ContainsFunc(options, isName) {
			line = textproto.TrimString(strings.Join(slices.DeleteFunc(options, isName), ","))
			if line == "" {
				continue
			}
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		delete(header, "Connection")
		return
	}
	header["Connection"] = lines
}

// cgiName returns header's name with its letters in upper case and every
// character that is not an ASCII letter or digit as '_'. Two headers with the
// same result can reach a CGI app as one variable. Caddy's php_fastcgi turns
// '-' into '_', PHP also turns '.' into '_', and lighttpd turns every such
// character into '_'.
func cgiName(header string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case 'a' <= c && c <= 'z':
			return c - 'a' + 'A'
		case 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
			return c
		}
		return '_'
	}, header)
}

// blockStatus returns the status code with which mode blocks a request that
// the verifier checked with err, and whether the response is a challenge. A zero
// status lets the request through.
func blockStatus(mode string, err error) (status int, challenge bool) {
	outcome := wba.OutcomeOf(err)
	switch {
	case outcome == wba.OutcomeInvalid && (mode == "enforce" || mode == "require"):
		return wba.StatusCode(err), false
	case outcome == wba.OutcomeUnverified && mode == "require":
		return http.StatusForbidden, true
	}
	return 0, false
}

// reasonOf returns the short code for why the verifier did not verify a request,
// given the error it returned: empty when it verified, and other for an error
// the module does not know.
func reasonOf(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, wba.ErrNoSignature):
		return "no_signature"
	case errors.Is(err, wba.ErrMalformedSignature), errors.Is(err, wba.ErrMalformedSignatureAgent):
		return "malformed"
	case errors.Is(err, wba.ErrInsecureTransport):
		return "insecure_transport"
	case errors.Is(err, wba.ErrProfile):
		return "profile"
	case errors.Is(err, wba.ErrNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, wba.ErrExpired):
		return "expired"
	case errors.Is(err, wba.ErrValidityTooLong):
		return "validity_too_long"
	case errors.Is(err, wba.ErrBadSignature):
		return "bad_signature"
	case errors.Is(err, wba.ErrKeyUnknown):
		return "key_unknown"
	case errors.Is(err, wba.ErrDiscovery):
		return "discovery_failed"
	case errors.Is(err, wba.ErrNonceRequired):
		return "nonce_required"
	case errors.Is(err, wba.ErrReplay):
		return "replay"
	case errors.Is(err, wba.ErrNonceStore):
		return "nonce_store"
	case errors.Is(err, wba.ErrTooManySignatures):
		return "too_many_signatures"
	case errors.Is(err, wba.ErrAmbiguous):
		return "ambiguous"
	case errors.Is(err, wba.ErrUnsupportedAlgorithm):
		return "unsupported_algorithm"
	default:
		return "other"
	}
}

// Interface guards
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
