package check

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/0x686921/aegis/internal/wba"
)

func TestReasonOf(t *testing.T) {
	if got := ReasonOf(nil); got != "" {
		t.Errorf("ReasonOf(nil) = %q, want empty", got)
	}

	for _, tc := range []struct {
		err  error
		want string
	}{
		{wba.ErrNoSignature, "no_signature"},
		{wba.ErrMalformedSignature, "malformed"},
		{wba.ErrMalformedSignatureAgent, "malformed"},
		{wba.ErrInsecureTransport, "insecure_transport"},
		{wba.ErrProfile, "profile"},
		{wba.ErrNotYetValid, "not_yet_valid"},
		{wba.ErrExpired, "expired"},
		{wba.ErrValidityTooLong, "validity_too_long"},
		{wba.ErrBadSignature, "bad_signature"},
		{wba.ErrKeyUnknown, "key_unknown"},
		{wba.ErrDiscovery, "discovery_failed"},
		{wba.ErrNonceRequired, "nonce_required"},
		{wba.ErrReplay, "replay"},
		{wba.ErrNonceStore, "nonce_store"},
		{wba.ErrTooManySignatures, "too_many_signatures"},
		{wba.ErrAmbiguous, "ambiguous"},
		{wba.ErrUnsupportedAlgorithm, "unsupported_algorithm"},
		{errors.New("samesame: an error added after v1.0.0"), "other"},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			// samesame returns each error in a VerifyError, most of them
			// wrapped with details.
			err := &wba.VerifyError{Outcome: wba.OutcomeInvalid, Err: fmt.Errorf("%w: details", tc.err)}
			if got := ReasonOf(err); got != tc.want {
				t.Errorf("ReasonOf = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBlockedInvalidRequestStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{wba.ErrMalformedSignature, http.StatusBadRequest},
		{wba.ErrMalformedSignatureAgent, http.StatusBadRequest},
		{wba.ErrReplay, http.StatusTooManyRequests},
		{wba.ErrBadSignature, http.StatusForbidden},
		{wba.ErrAmbiguous, http.StatusForbidden},
	} {
		// samesame returns each error in a VerifyError, most of them wrapped
		// with details.
		err := &wba.VerifyError{Outcome: wba.OutcomeInvalid, Err: fmt.Errorf("%w: details", tc.err)}
		for _, mode := range []string{"enforce", "require"} {
			t.Run(mode+" "+tc.err.Error(), func(t *testing.T) {
				status, challenge := BlockStatus(mode, err)
				if status != tc.want || challenge {
					t.Errorf("BlockStatus = %d, challenge %t; want %d without a challenge", status, challenge, tc.want)
				}
			})
		}
	}
}
