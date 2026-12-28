package check

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kauricre/aegis/internal/wba"
)

// Settings are the settings of the Caddy module that also apply outside Caddy,
// by their names in its JSON. A nil field means that the setting is absent. A
// duration in JSON is a number of nanoseconds here, and a string such as "5s",
// which Caddy also accepts, is refused.
type Settings struct {
	AllowedHosts         []string       `json:"allowed_hosts"`
	FetchTimeout         *time.Duration `json:"fetch_timeout"`
	MaxDirectorySize     *int64         `json:"max_directory_size"`
	TTL                  *time.Duration `json:"ttl"`
	MinTTL               *time.Duration `json:"min_ttl"`
	MaxTTL               *time.Duration `json:"max_ttl"`
	NegativeTTL          *time.Duration `json:"negative_ttl"`
	MaxCacheEntries      *int           `json:"max_cache_entries"`
	MaxConcurrentFetches *int           `json:"max_concurrent_fetches"`
	MaxValidity          *time.Duration `json:"max_validity"`
	ClockSkew            *time.Duration `json:"clock_skew"`
	MaxSignatures        *int           `json:"max_signatures"`
	Algorithms           []string       `json:"algorithms"`
	MaxNonces            *int           `json:"max_nonces"`
}

// Positive rejects a zero or negative number in any setting.
func (s Settings) Positive() error {
	return errors.Join(
		Positive("fetch_timeout", s.FetchTimeout),
		Positive("max_directory_size", s.MaxDirectorySize),
		Positive("ttl", s.TTL),
		Positive("min_ttl", s.MinTTL),
		Positive("max_ttl", s.MaxTTL),
		Positive("negative_ttl", s.NegativeTTL),
		Positive("max_cache_entries", s.MaxCacheEntries),
		Positive("max_concurrent_fetches", s.MaxConcurrentFetches),
		Positive("max_validity", s.MaxValidity),
		Positive("clock_skew", s.ClockSkew),
		Positive("max_signatures", s.MaxSignatures),
		Positive("max_nonces", s.MaxNonces),
	)
}

// Options returns wba's options for the settings, and the size of the
// nonce store. An absent setting stays zero, which wba replaces with its
// own default.
func (s Settings) Options() (fetcher wba.FetcherOptions, verifier wba.VerifierOptions, nonceStoreSize int) {
	return wba.FetcherOptions{
		AllowedHosts:         s.AllowedHosts,
		Timeout:              deref(s.FetchTimeout),
		MaxBodySize:          deref(s.MaxDirectorySize),
		TTL:                  deref(s.TTL),
		MinTTL:               deref(s.MinTTL),
		MaxTTL:               deref(s.MaxTTL),
		NegativeTTL:          deref(s.NegativeTTL),
		MaxCacheEntries:      deref(s.MaxCacheEntries),
		MaxConcurrentFetches: deref(s.MaxConcurrentFetches),
	}, wba.VerifierOptions{
		MaxValidity:   deref(s.MaxValidity),
		ClockSkew:     deref(s.ClockSkew),
		MaxSignatures: deref(s.MaxSignatures),
		Algorithms:    s.Algorithms,
	}, deref(s.MaxNonces)
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// Mode rejects an unknown mode. An empty one means observe.
func Mode(mode string) error {
	switch mode {
	case "", "observe", "enforce", "require":
	default:
		return fmt.Errorf("mode must be observe, enforce or require, not %q", mode)
	}
	return nil
}

// Positive rejects a zero or negative v, the value of the setting called name.
// A nil v means that the setting is absent.
func Positive[T ~int | ~int64](name string, v *T) error {
	if v != nil && *v <= 0 {
		return fmt.Errorf("%s must be positive", name)
	}
	return nil
}

// Algorithms rejects an empty, unknown or repeated algorithm in algorithms. Nil
// means that the setting is absent.
func Algorithms(algorithms []string) error {
	// JSON "algorithms": [] decodes to an empty list, which wba would
	// replace with its default.
	if algorithms != nil && len(algorithms) == 0 {
		return errors.New("algorithms must name at least one algorithm")
	}
	for i, name := range algorithms {
		switch name {
		case wba.AlgMLDSA44, wba.AlgEd25519, wba.AlgRSAPSSSHA512, wba.AlgECDSAP256SHA256, wba.AlgECDSAP384SHA384:
		default:
			return fmt.Errorf("algorithms must be among ml-dsa-44, ed25519, rsa-pss-sha512, ecdsa-p256-sha256 and ecdsa-p384-sha384, not %q", name)
		}
		if slices.Contains(algorithms[:i], name) {
			return fmt.Errorf("algorithms names %q twice", name)
		}
	}
	return nil
}

// TTLs rejects a min_ttl greater than max_ttl. Nil means that the setting is
// absent, and its default counts.
func TTLs(minSetting, maxSetting *time.Duration) error {
	minTTL, minName := wba.DefaultMinTTL, "the default min_ttl"
	if minSetting != nil {
		minTTL, minName = *minSetting, "min_ttl"
	}
	maxTTL, maxName := wba.DefaultMaxTTL, "the default max_ttl"
	if maxSetting != nil {
		maxTTL, maxName = *maxSetting, "max_ttl"
	}
	if minTTL > maxTTL {
		return fmt.Errorf("%s %s is greater than %s %s", minName, minTTL, maxName, maxTTL)
	}
	return nil
}
