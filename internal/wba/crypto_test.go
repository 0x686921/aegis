// Copied from github.com/TecharoHQ/samesame v1.0.0 (crypto.go and sign_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/yaronf/httpsign"
)

const testAgentOrigin = "https://signature-agent.test"

func mustGenerate(t *testing.T, name string) crypto.Signer {
	t.Helper()

	var (
		k   crypto.Signer
		err error
	)
	switch name {
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024)
	case "mldsa44":
		k, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		k, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("unknown key type %q", name)
	}
	if err != nil {
		t.Fatalf("can't generate %s key: %v", name, err)
	}
	return k
}

type newHTTPSigner func(*httpsign.SignConfig, httpsign.Fields) (*httpsign.Signer, error)

// signerFunc stays with the tests because only signCustom signs.
func signerFunc(key crypto.Signer) (newHTTPSigner, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return func(c *httpsign.SignConfig, f httpsign.Fields) (*httpsign.Signer, error) {
			return httpsign.NewEd25519Signer(k, c, f)
		}, nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return func(c *httpsign.SignConfig, f httpsign.Fields) (*httpsign.Signer, error) {
				return httpsign.NewP256Signer(*k, c, f)
			}, nil
		case elliptic.P384():
			return func(c *httpsign.SignConfig, f httpsign.Fields) (*httpsign.Signer, error) {
				return httpsign.NewP384Signer(*k, c, f)
			}, nil
		default:
			return nil, fmt.Errorf("%w: ECDSA curve %s", ErrUnsupportedKey, k.Curve.Params().Name)
		}
	case *rsa.PrivateKey:
		if err := checkRSASize(&k.PublicKey); err != nil {
			return nil, err
		}
		return func(c *httpsign.SignConfig, f httpsign.Fields) (*httpsign.Signer, error) {
			return httpsign.NewRSAPSSSigner(*k, c, f)
		}, nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedKey, key)
	}
}

// rsaPublicKeyOfSize returns an RSA public key whose modulus has exactly bits
// bits. The modulus is random and not a product of two primes, because
// generating a large key is slow. The size checks do not see the difference.
func rsaPublicKeyOfSize(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()

	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1)
	n.SetBit(n, 0, 1)
	return &rsa.PublicKey{N: n, E: 65537}
}

func TestCheckRSASize(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		bits int
		err  error
	}{
		{bits: 2047, err: ErrUnsupportedKey},
		{bits: 2048},
		{bits: 4096},
		{bits: 8192},
		{bits: 8193, err: ErrUnsupportedKey},
	} {
		if err := checkRSASize(rsaPublicKeyOfSize(t, tt.bits)); !errors.Is(err, tt.err) {
			t.Errorf("%d bits: want %v, got %v", tt.bits, tt.err, err)
		}
	}
}

func TestCryptoFuncsRejectWeakRSA(t *testing.T) {
	t.Parallel()

	weak := mustGenerate(t, "rsa1024")
	if _, _, err := verifierFunc(weak.Public()); !errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("verifierFunc: want %v, got %v", ErrUnsupportedKey, err)
	}
}
