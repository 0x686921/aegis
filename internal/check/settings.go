package check

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/0x686921/aegis/internal/wba"
)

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
