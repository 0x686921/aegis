// Copied from github.com/TecharoHQ/samesame v1.0.0 (fetch.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/yaronf/httpsign"
	"golang.org/x/sync/singleflight"
)

// Fetcher defaults.
const (
	DefaultFetchTimeout         = 5 * time.Second
	DefaultMaxDirectorySize     = 64 << 10
	DefaultMinTTL               = time.Minute
	DefaultMaxTTL               = 24 * time.Hour
	DefaultTTL                  = time.Hour
	DefaultNegativeTTL          = 30 * time.Second
	DefaultMaxCacheEntries      = 10_000
	DefaultMaxConcurrentFetches = 64

	// MaxNegativeTTL bounds how long a failed fetch is remembered (protocol
	// draft Appendix C.5).
	MaxNegativeTTL = 5 * time.Minute
)

const (
	// maxCacheSize bounds the size of the cache in bytes, by entrySize.
	maxCacheSize = 64 << 20

	// maxErrorLength bounds the message of a failed lookup in bytes.
	maxErrorLength = 256

	// maxValidatorLength bounds an ETag or a Last-Modified in bytes.
	maxValidatorLength = 256

	// maxQuotedLength bounds a value quoted in an error message in bytes,
	// before quoting makes it longer.
	maxQuotedLength = 64
)

var (
	ErrFetchRefused     = errors.New("samesame: directory fetch refused")
	ErrFetchFailed      = errors.New("samesame: directory fetch failed")
	ErrNotADirectory    = errors.New("samesame: response is not a key directory")
	ErrDirectoryTooBig  = errors.New("samesame: key directory too large")
	ErrBlockedAddress   = errors.New("samesame: address is not publicly routable")
	ErrDirectoryUnbound = errors.New("samesame: directory key has no valid response signature")
)

// lookupErrorKinds are the package errors that a failed lookup can wrap.
var lookupErrorKinds = []error{
	ErrFetchFailed,
	ErrNotADirectory,
	ErrDirectoryTooBig,
	ErrMalformedDirectory,
	ErrTooManyKeys,
	ErrBlockedAddress,
}

// lookupError is a failed lookup as the cache keeps it. The original error can
// hold a whole certificate chain or response header, so a lookupError wraps
// only the package errors found in it.
type lookupError struct {
	message string
	kinds   []error
}

func newLookupError(err error) *lookupError {
	e := &lookupError{message: truncate(err.Error(), maxErrorLength)}
	for _, kind := range lookupErrorKinds {
		if errors.Is(err, kind) {
			e.kinds = append(e.kinds, kind)
		}
	}
	return e
}

func (e *lookupError) Error() string { return e.message }

func (e *lookupError) Unwrap() []error { return e.kinds }

// truncate returns the start of s, at most n bytes, without splitting a rune.
// When it cuts s, the result is a copy, because a substring keeps all of s in
// memory.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// In valid UTF-8, a rune starts at most three bytes back.
	for range utf8.UTFMax - 1 {
		if utf8.RuneStart(s[n]) {
			break
		}
		n--
	}
	return strings.Clone(s[:n])
}

// FetcherOptions configures a Fetcher.
type FetcherOptions struct {
	// Directory controls how fetched directories are parsed.
	Directory DirectoryOptions

	// Timeout bounds each fetch, including reading the body. Defaults to
	// DefaultFetchTimeout.
	Timeout time.Duration

	// MaxBodySize caps the directory size after content decoding. Defaults
	// to DefaultMaxDirectorySize.
	MaxBodySize int64

	// MinTTL and MaxTTL clamp how long a fetched directory is cached. TTL
	// is used when the response has no caching headers.
	MinTTL, MaxTTL, TTL time.Duration

	// NegativeTTL is the base backoff after a failed fetch. It grows
	// exponentially with consecutive failures, is raised to any
	// Retry-After, and never exceeds MaxNegativeTTL.
	NegativeTTL time.Duration

	// MaxCacheEntries caps the number of cached directories. Defaults to
	// DefaultMaxCacheEntries. The cache is also limited to 64 MiB.
	MaxCacheEntries int

	// MaxConcurrentFetches caps fetches in flight across all origins.
	// Lookups with the same Key are coalesced. Defaults to
	// DefaultMaxConcurrentFetches.
	MaxConcurrentFetches int

	// ClockSkew is the tolerance for directory response signature times.
	// Defaults to DefaultClockSkew.
	ClockSkew time.Duration

	// AllowedHosts, when set, is the only set of hosts (as in URL.Host)
	// that may be fetched.
	AllowedHosts []string

	// AllowPrivateAddresses permits fetching from loopback, private,
	// link-local, and other non-public addresses. Only tests should set it.
	AllowPrivateAddresses bool

	// TLSConfig is used for fetches, for example to trust a test CA.
	TLSConfig *tls.Config

	// VerifyDirectorySignatures keeps only keys that carry a valid directory
	// response signature (protocol draft Appendix B.1). The draft lets
	// verifiers use directly resolved keys without this proof, so it is off
	// by default.
	VerifyDirectorySignatures bool

	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// Fetcher finds the key directories of Signature-Agent members over HTTPS,
// with caching. It implements KeyResolver.
type Fetcher struct {
	opts   FetcherOptions
	client *http.Client
	group  singleflight.Group

	mu    sync.Mutex
	cache map[string]*cacheEntry
	size  int // the sum of the sizes of all entries
	slots chan struct{}

	maxSize int // maxCacheSize, which tests lower
}

type cacheEntry struct {
	size         int // see entrySize
	dir          *Directory
	source       *url.URL // the URL dir was fetched from
	etag         string
	lastModified string
	freshUntil   time.Time

	failures    int
	retryAfter  time.Time // no fetch before this time
	lastFailure error
}

// NewFetcher creates a Fetcher.
func NewFetcher(opts FetcherOptions) *Fetcher {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultFetchTimeout
	}
	if opts.MaxBodySize <= 0 {
		opts.MaxBodySize = DefaultMaxDirectorySize
	}
	if opts.MinTTL <= 0 {
		opts.MinTTL = DefaultMinTTL
	}
	if opts.MaxTTL <= 0 {
		opts.MaxTTL = DefaultMaxTTL
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultTTL
	}
	if opts.NegativeTTL <= 0 {
		opts.NegativeTTL = DefaultNegativeTTL
	}
	opts.NegativeTTL = min(opts.NegativeTTL, MaxNegativeTTL)
	if opts.MaxCacheEntries <= 0 {
		opts.MaxCacheEntries = DefaultMaxCacheEntries
	}
	if opts.MaxConcurrentFetches <= 0 {
		opts.MaxConcurrentFetches = DefaultMaxConcurrentFetches
	}
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = DefaultClockSkew
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	dialer := &net.Dialer{Timeout: opts.Timeout}
	if !opts.AllowPrivateAddresses {
		// Check the address actually dialed, after DNS resolution, so a
		// hostname cannot rebind to an internal address (Section 6.7).
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			return checkPublicAddress(address)
		}
	}

	transport := &http.Transport{
		// No proxy: the dialer would then check the proxy's address, not
		// the directory's.
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       opts.TLSConfig,
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		// Signed directories carry one Signature and Signature-Input
		// per key, which for many RSA keys exceeds 16 KiB.
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
		// A limit on idle connections does not close HTTP/2 connections, and
		// a directory is rarely fetched twice within the time a connection
		// would stay idle.
		DisableKeepAlives: true,
	}

	return &Fetcher{
		opts: opts,
		client: &http.Client{
			Transport: transport,
			Timeout:   opts.Timeout,
			// Section 5.5: verifiers MUST NOT follow redirects.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache:   make(map[string]*cacheEntry),
		maxSize: maxCacheSize,
		slots:   make(chan struct{}, opts.MaxConcurrentFetches),
	}
}

// Resolve returns the key directory that lookup finds, from cache when
// fresh, and the identifier of the URL it came from. The whole lookup is
// cached under its Key.
//
// A failed lookup never replaces the directory cached under its own key
// (protocol draft Section 6.10). The last good directory keeps being returned
// until a lookup succeeds or a full cache evicts it. A successful lookup always
// replaces it, even if keys disappear. A full cache evicts failed lookups under
// other keys before any directory.
func (f *Fetcher) Resolve(ctx context.Context, lookup Lookup) (*Directory, *url.URL, error) {
	if dir, identifier, final, err := f.Cached(lookup); final {
		return dir, identifier, err
	}

	key := lookup.Key()
	// Detach from the caller's cancellation: other callers may be waiting
	// on this fetch. f.opts.Timeout still bounds it.
	ch := f.group.DoChan(key, func() (any, error) {
		return f.refresh(context.WithoutCancel(ctx), key, lookup)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, nil, res.Err
		}
		r := res.Val.(resolved)
		return r.dir, r.identifier, nil
	case <-ctx.Done():
		// The fetch keeps running for other callers and fills the cache.
		return nil, nil, fmt.Errorf("%w: %w", ErrFetchFailed, ctx.Err())
	}
}

// Cached returns what the cache holds for lookup, without a download. It is
// the key directory, also a stale one, with its identifier, or the error when
// the lookup is refused or waits after a failure. With nothing cached, all of
// them are nil. final reports whether Resolve would return the same without a
// download.
func (f *Fetcher) Cached(lookup Lookup) (dir *Directory, identifier *url.URL, final bool, err error) {
	for _, u := range lookup.URLs {
		if u.Scheme != "https" {
			return nil, nil, true, fmt.Errorf("%w: %s is not https", ErrFetchRefused, u)
		}
		if len(f.opts.AllowedHosts) != 0 && !slices.Contains(f.opts.AllowedHosts, u.Host) {
			return nil, nil, true, fmt.Errorf("%w: host %s is not allowed", ErrFetchRefused, u.Host)
		}
	}

	key := lookup.Key()
	now := f.opts.Now()

	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.cache[key]
	if e == nil {
		return nil, nil, false, nil
	}
	waiting := now.Before(e.retryAfter)
	if e.dir != nil {
		return e.dir, IdentifierOf(e.source), waiting || now.Before(e.freshUntil), nil
	}
	if waiting {
		return nil, nil, true, e.lastFailure
	}
	return nil, nil, false, nil
}

// resolved is a directory that a lookup found, with its identifier.
type resolved struct {
	dir        *Directory
	identifier *url.URL
}

// refresh runs lookup and updates its cache entry, under key. It returns the
// cached directory when the lookup fails and one exists.
func (f *Fetcher) refresh(ctx context.Context, key string, lookup Lookup) (resolved, error) {
	f.mu.Lock()
	prev := f.cache[key]
	var (
		etag, lastModified string
		source             *url.URL
	)
	if prev != nil && prev.dir != nil {
		etag, lastModified, source = prev.etag, prev.lastModified, prev.source
	}
	f.mu.Unlock()

	var (
		res     fetchResult
		err     error
		fetched *url.URL
	)
	for _, u := range lookup.URLs {
		fetched = u
		// Validators belong to the URL that served the cached directory.
		var et, lm string
		if source != nil && source.String() == u.String() {
			et, lm = etag, lastModified
		}
		res, err = f.fetch(ctx, u, et, lm)
		// Only absence moves on to the next URL. A directory that is present
		// must pass on its own.
		if err == nil || (res.status != http.StatusNotFound && res.status != http.StatusGone) {
			break
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	now := f.opts.Now()
	e := f.cache[key]
	if e == nil {
		f.evictLocked(now)
		e = &cacheEntry{}
		f.cache[key] = e
		f.resizeLocked(key)
	}

	if err == nil && res.notModified && e.dir == nil {
		// The entry was evicted while the conditional request was in
		// flight, so there is nothing to revalidate.
		err = fmt.Errorf("%w: %s: 304 without a cached directory", ErrFetchFailed, fetched)
	}

	if err != nil {
		err = newLookupError(err)
		e.failures++
		e.lastFailure = err
		e.retryAfter = now.Add(f.backoff(e.failures, res.retryAfter))
		if e.dir != nil {
			return resolved{e.dir, IdentifierOf(e.source)}, nil
		}
		return resolved{}, err
	}

	if !res.notModified {
		// The key errors quote the directory, and no caller reads them.
		res.dir.Invalid = nil
		e.dir = res.dir
		e.source = fetched
		e.etag = res.etag
		e.lastModified = res.lastModified
		f.resizeLocked(key)
	}
	e.freshUntil = now.Add(res.ttl)
	e.failures = 0
	e.retryAfter = time.Time{}
	e.lastFailure = nil

	return resolved{e.dir, IdentifierOf(e.source)}, nil
}

// backoff returns how long to wait after the nth consecutive failure:
// exponential from NegativeTTL with jitter, raised to retryAfter, capped at
// MaxNegativeTTL.
func (f *Fetcher) backoff(failures int, retryAfter time.Duration) time.Duration {
	d := f.opts.NegativeTTL << min(failures-1, 10)
	d = d/2 + rand.N(d/2+1)
	d = max(d, retryAfter)
	return min(d, MaxNegativeTTL)
}

// evictLocked makes room for a new cache entry. It prefers entries without a
// directory, then entries that are stale and not backing off.
func (f *Fetcher) evictLocked(now time.Time) {
	if len(f.cache) < f.opts.MaxCacheEntries {
		return
	}
	var victim string
	// stale reports whether victim is stale and not backing off.
	var stale bool
	for k, e := range f.cache {
		if e.dir == nil {
			victim = k
			break
		}
		if !stale {
			victim = k
			stale = now.After(e.freshUntil) && now.After(e.retryAfter)
		}
	}
	f.size -= f.cache[victim].size
	delete(f.cache, victim)
}

// resizeLocked counts the entry under key again after it changed, and drops
// other entries until the cache fits maxSize. Failed lookups go first, because
// an agent whose directory is gone does not verify while its server is down.
// After them the largest directory goes first, so agents with many or large keys
// push out each other and not the small directories that most agents have.
func (f *Fetcher) resizeLocked(key string) {
	e := f.cache[key]
	f.size -= e.size
	e.size = entrySize(key, e.dir)
	f.size += e.size

	// One large directory can take the place of many failed lookups, and a scan
	// of the cache for each of them would hold the lock for long.
	for k, e := range f.cache {
		if f.size <= f.maxSize {
			break
		}
		if k != key && e.dir == nil {
			delete(f.cache, k)
			f.size -= e.size
		}
	}
	for f.size > f.maxSize && len(f.cache) > 1 {
		var victim string
		var size int
		for k, e := range f.cache {
			if k != key && e.size > size {
				victim, size = k, e.size
			}
		}
		delete(f.cache, victim)
		f.size -= size
	}
}

// entrySize returns how many bytes of memory the cache entry of dir under key
// counts as, at least as many as it takes. dir is nil when no lookup succeeded.
// The numbers cover the largest use measured, on Go 1.27 with jwx v4.7.2, which
// keeps each key in several forms.
func entrySize(key string, dir *Directory) int {
	size := 1024 + 3*len(key)
	if dir == nil {
		return size
	}
	for _, k := range dir.Keys {
		// A key from NewKey always has a JSON form.
		data, _ := json.Marshal(k.JWK)
		size += 512 + 3*len(data)
	}
	return size
}

type fetchResult struct {
	status       int
	dir          *Directory
	notModified  bool
	etag         string
	lastModified string
	ttl          time.Duration
	retryAfter   time.Duration
}

func (f *Fetcher) fetch(ctx context.Context, identifier *url.URL, etag, lastModified string) (fetchResult, error) {
	var result fetchResult

	release, err := f.acquire(ctx)
	if err != nil {
		return result, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(ctx, f.opts.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, identifier.String(), nil)
	if err != nil {
		return result, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}
	wellKnown := isWellKnown(identifier)
	accept := acceptJWKSet
	if wellKnown {
		accept = MediaTypeDirectory
	}
	req.Header.Set("Accept", accept)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return result, fmt.Errorf("%w: %s: %w", ErrFetchFailed, identifier, err)
	}
	// Close only releases the connection; the body is fully read or
	// discarded by then.
	defer func() { _ = resp.Body.Close() }()

	result.status = resp.StatusCode
	result.retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), f.opts.Now())

	switch {
	case resp.StatusCode == http.StatusNotModified && etag+lastModified != "":
		result.notModified = true
		result.ttl = f.ttl(resp.Header)
		return result, nil
	case resp.StatusCode != http.StatusOK:
		// Section 5.5: anything but 200, including redirects, is a
		// discovery failure.
		return result, fmt.Errorf("%w: %s: status %d", ErrFetchFailed, identifier, resp.StatusCode)
	}

	// Protocol draft Section 5.5.1 requires a media type only at the
	// well-known URI. A JWK Set at another URL may serve other consumers.
	if wellKnown {
		mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || mt != MediaTypeDirectory {
			return result, fmt.Errorf("%w: %s: content type %q", ErrNotADirectory, identifier, truncate(resp.Header.Get("Content-Type"), maxQuotedLength))
		}
	}

	// The transport decodes gzip transparently, so this limit applies
	// after content decoding.
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.opts.MaxBodySize+1))
	if err != nil {
		return result, fmt.Errorf("%w: %s: reading body: %w", ErrFetchFailed, identifier, err)
	}
	if int64(len(body)) > f.opts.MaxBodySize {
		return result, fmt.Errorf("%w: %s: over %d bytes", ErrDirectoryTooBig, identifier, f.opts.MaxBodySize)
	}

	dir, err := parseDirectory(body, f.opts.Directory, wellKnown)
	if err != nil {
		return result, fmt.Errorf("%s: %w", identifier, err)
	}

	if f.opts.VerifyDirectorySignatures {
		f.dropUnboundKeys(dir, resp, req, body)
	}

	result.dir = dir
	result.etag = validator(resp.Header, "ETag")
	result.lastModified = validator(resp.Header, "Last-Modified")
	result.ttl = f.ttl(resp.Header)
	return result, nil
}

// validator returns the value of the header name, or "" when it is too long to
// keep. A directory without validators is downloaded again in full.
func validator(h http.Header, name string) string {
	v := h.Get(name)
	if len(v) > maxValidatorLength {
		return ""
	}
	return v
}

// acceptJWKSet is the Accept header of a fetch away from the well-known URI.
// Protocol draft Section 5.5.1 requires the directory media type only at the
// well-known URI, and a JWK Set endpoint that negotiates content answers a
// request for that type alone with 406.
const acceptJWKSet = "application/jwk-set+json, application/json;q=0.9, */*;q=0.8"

// isWellKnown reports whether u is the well-known URI of its origin. It reads
// the path as the request sends it, because a path that only decodes to the
// well-known one, such as /.well-known%2Fhttp-message-signatures-directory,
// names another resource.
func isWellKnown(u *url.URL) bool {
	return u.EscapedPath() == WellKnownPath
}

// dropUnboundKeys removes keys without a valid directory response signature
// (protocol draft Appendix B.1): the signature must be tagged
// http-message-signatures-directory, cover "@authority";req and
// content-digest, verify with that key, and not be created in the future;
// and Content-Digest must match the body.
func (f *Fetcher) dropUnboundKeys(dir *Directory, resp *http.Response, req *http.Request, body []byte) {
	reject := func(err error) {
		for _, k := range dir.Keys {
			dir.Invalid = append(dir.Invalid, fmt.Errorf("%w: %s: %w", ErrDirectoryUnbound, k.ID, err))
		}
		dir.Keys = nil
	}

	rc := io.NopCloser(bytes.NewReader(body))
	if err := httpsign.ValidateContentDigestHeader(resp.Header.Values("Content-Digest"), &rc, []string{httpsign.DigestSha256, httpsign.DigestSha512}); err != nil {
		reject(fmt.Errorf("content-digest: %w", err))
		return
	}

	all, err := httpsign.ResponseDetailsListByTag(resp, TagDirectory)
	if err != nil {
		reject(err)
		return
	}

	now := f.opts.Now()
	fields := httpsign.NewFields().AddRequestComponent("@authority").AddHeader("content-digest")

	var bound []Key
	for _, k := range dir.Keys {
		if err := verifyBinding(k, all, resp, req, *fields, now, f.opts.ClockSkew); err != nil {
			dir.Invalid = append(dir.Invalid, fmt.Errorf("%w: %s: %w", ErrDirectoryUnbound, k.ID, err))
			continue
		}
		bound = append(bound, k)
	}
	dir.Keys = bound
}

func verifyBinding(k Key, all []*httpsign.MessageDetails, resp *http.Response, req *http.Request, fields httpsign.Fields, now time.Time, skew time.Duration) error {
	newV := k.newVerifier
	if newV == nil {
		built, err := NewKey(k.JWK)
		if err != nil {
			return err
		}
		newV = built.newVerifier
	}

	lastErr := errors.New("no signature with this keyid")
	for _, d := range all {
		if d.KeyID == nil || *d.KeyID != k.ID {
			continue
		}
		if d.Created == nil || d.Expires == nil {
			lastErr = errors.New("created and expires are required")
			continue
		}
		if !d.Expires.After(now.Add(-skew)) {
			lastErr = errors.New("signature expired")
			continue
		}
		if d.Created.After(now.Add(skew)) {
			// Appendix B.1: MUST reject a future created.
			lastErr = errors.New("created is in the future")
			continue
		}

		cfg := httpsign.NewVerifyConfig().
			SetVerifyCreated(false).
			SetRejectExpired(false). // checked above against f.opts.Now
			SetAllowedTags([]string{TagDirectory}).
			SetKeyID(k.ID)
		v, err := newV(cfg, fields)
		if err != nil {
			return err
		}
		if err := httpsign.VerifyResponse(d.Label, *v, resp, req); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

// ttl computes how long a response may be cached (Appendix C.4), clamped to
// [MinTTL, MaxTTL].
func (f *Fetcher) ttl(h http.Header) time.Duration {
	ttl := f.opts.TTL

	cc := strings.ToLower(h.Get("Cache-Control"))
	switch {
	case strings.Contains(cc, "no-store"), strings.Contains(cc, "no-cache"):
		ttl = 0
	case strings.Contains(cc, "max-age="):
		for _, d := range strings.Split(cc, ",") {
			d = strings.TrimSpace(d)
			if v, ok := strings.CutPrefix(d, "max-age="); ok {
				if n, err := strconv.ParseInt(strings.Trim(v, `"`), 10, 64); err == nil && n >= 0 {
					ttl = time.Duration(min(n, int64(f.opts.MaxTTL/time.Second))) * time.Second
				}
			}
		}
	case h.Get("Expires") != "":
		exp, err := http.ParseTime(h.Get("Expires"))
		if err != nil {
			ttl = 0
			break
		}
		date, err := http.ParseTime(h.Get("Date"))
		if err != nil {
			date = f.opts.Now()
		}
		ttl = exp.Sub(date)
	}

	return min(max(ttl, f.opts.MinTTL), f.opts.MaxTTL)
}

// acquire takes one of the MaxConcurrentFetches fetch slots.
func (f *Fetcher) acquire(ctx context.Context) (func(), error) {
	select {
	case f.slots <- struct{}{}:
		return func() { <-f.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

// checkPublicAddress rejects dialing addresses that are not publicly
// routable (protocol draft Section 6.7).
func checkPublicAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrBlockedAddress, address, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrBlockedAddress, address, err)
	}
	ip = ip.Unmap()

	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s is in %s", ErrBlockedAddress, ip, p)
		}
	}
	return nil
}

// blockedPrefixes are special-purpose ranges that IsGlobalUnicast and
// IsPrivate do not exclude.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64, can reach IPv4 internals
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, can embed private IPv4
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}
