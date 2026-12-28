package check

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0x686921/aegis/internal/wba"
)

func TestSettingsPositive(t *testing.T) {
	// The order in which Positive reports them.
	names := []string{
		"fetch_timeout", "max_directory_size", "ttl", "min_ttl", "max_ttl", "negative_ttl",
		"max_cache_entries", "max_concurrent_fetches", "max_validity", "clock_skew", "max_signatures", "max_nonces",
	}
	type row struct{ json, wantErr string }
	rows := []row{{`{}`, ""}}
	for _, v := range []string{"0", "-1", "1"} {
		var settings, errs []string
		for _, name := range names {
			setting, wantErr := `"`+name+`":`+v, ""
			if v != "1" {
				wantErr = name + " must be positive"
				errs = append(errs, wantErr)
			}
			settings = append(settings, setting)
			rows = append(rows, row{"{" + setting + "}", wantErr})
		}
		rows = append(rows, row{"{" + strings.Join(settings, ",") + "}", strings.Join(errs, "\n")})
	}

	for _, tc := range rows {
		t.Run(tc.json, func(t *testing.T) {
			var s Settings
			if err := json.Unmarshal([]byte(tc.json), &s); err != nil {
				t.Fatal(err)
			}
			var got string
			if err := s.Positive(); err != nil {
				got = err.Error()
			}
			if got != tc.wantErr {
				t.Errorf("Positive error = %q, want %q", got, tc.wantErr)
			}
		})
	}
}

func TestSettingsOptions(t *testing.T) {
	for _, tc := range []struct {
		name           string
		json           string
		fetcher        wba.FetcherOptions
		verifier       wba.VerifierOptions
		nonceStoreSize int
	}{
		{name: "no settings", json: `{}`},
		{
			name: "every setting",
			json: `{"allowed_hosts":["a.example","b.example:8443"],"fetch_timeout":1,"max_directory_size":2,"ttl":3,` +
				`"min_ttl":4,"max_ttl":5,"negative_ttl":6,"max_cache_entries":7,"max_concurrent_fetches":8,` +
				`"max_validity":9,"clock_skew":10,"max_signatures":11,"algorithms":["rsa-pss-sha512","ed25519"],"max_nonces":12}`,
			fetcher: wba.FetcherOptions{
				AllowedHosts:         []string{"a.example", "b.example:8443"},
				Timeout:              1 * time.Nanosecond,
				MaxBodySize:          2,
				TTL:                  3 * time.Nanosecond,
				MinTTL:               4 * time.Nanosecond,
				MaxTTL:               5 * time.Nanosecond,
				NegativeTTL:          6 * time.Nanosecond,
				MaxCacheEntries:      7,
				MaxConcurrentFetches: 8,
			},
			verifier: wba.VerifierOptions{
				MaxValidity:   9 * time.Nanosecond,
				ClockSkew:     10 * time.Nanosecond,
				MaxSignatures: 11,
				Algorithms:    []string{"rsa-pss-sha512", "ed25519"},
			},
			nonceStoreSize: 12,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s Settings
			if err := json.Unmarshal([]byte(tc.json), &s); err != nil {
				t.Fatal(err)
			}
			fetcher, verifier, nonceStoreSize := s.Options()
			if !reflect.DeepEqual(fetcher, tc.fetcher) {
				t.Errorf("fetcher options = %+v, want %+v", fetcher, tc.fetcher)
			}
			if !reflect.DeepEqual(verifier, tc.verifier) {
				t.Errorf("verifier options = %+v, want %+v", verifier, tc.verifier)
			}
			if nonceStoreSize != tc.nonceStoreSize {
				t.Errorf("nonce store size = %d, want %d", nonceStoreSize, tc.nonceStoreSize)
			}
		})
	}
}
