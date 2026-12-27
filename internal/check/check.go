// Package check holds the rules around the verifier that do not depend on
// Caddy. It must not import Caddy, so that a program without it can use them.
package check

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/kauricre/aegis/internal/wba"
)

// BlockStatus returns the status code with which mode blocks a request that
// the verifier checked with err, and whether the response is a challenge. A zero
// status lets the request through.
func BlockStatus(mode string, err error) (status int, challenge bool) {
	outcome := wba.OutcomeOf(err)
	switch {
	case outcome == wba.OutcomeInvalid && (mode == "enforce" || mode == "require"):
		return wba.StatusCode(err), false
	case outcome == wba.OutcomeUnverified && mode == "require":
		return http.StatusForbidden, true
	}
	return 0, false
}

// ReasonOf returns the short code for why the verifier did not verify a request,
// given the error it returned: empty when it verified, and other for an error
// the module does not know.
func ReasonOf(err error) string {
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

// NonceDigest returns the SHA-256 digest of nonce in lowercase hex, which a
// nonce store gets in place of the nonce.
func NonceDigest(nonce string) string {
	// An agent can send a nonce of any length, and its digest has one size. The
	// digest is in hex because a store that compares without case would confuse
	// two base64 values.
	digest := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(digest[:])
}
