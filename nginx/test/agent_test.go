//go:build linux && nginx

package test

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/TecharoHQ/samesame"
)

// testAgent is an agent whose key directory is on a loopback server. Only the
// module variant hooked can verify it, because the shipped program connects to no
// loopback address.
type testAgent struct {
	t      *testing.T
	key    crypto.Signer
	origin string

	downloads *atomic.Int32 // of its key directory
}

func agent(t *testing.T) testAgent {
	t.Helper()
	key, err := samesame.GenerateKey(samesame.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	authority := srv.Listener.Addr().String()
	directory, err := samesame.NewDirectoryHandler([]crypto.Signer{key}, samesame.DirectoryHandlerOptions{
		Authorities: []string{authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := testAgent{t, key, "https://" + authority, new(atomic.Int32)}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.downloads.Add(1)
		directory.ServeHTTP(w, r)
	})
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return a
}

// sign adds a signature of a to r.
func sign(r *http.Request, a testAgent) {
	a.t.Helper()
	a.sign(r, samesame.SignerOptions{AgentOrigin: a.origin})
}

// signWithoutNonce is sign without a nonce. The program does not verify a nonce
// from before its start.
func signWithoutNonce(r *http.Request, a testAgent) {
	a.t.Helper()
	a.sign(r, samesame.SignerOptions{AgentOrigin: a.origin, DisableNonce: true})
}

func (a testAgent) sign(r *http.Request, options samesame.SignerOptions) {
	a.t.Helper()
	signer, err := samesame.NewSigner(a.key, options)
	if err != nil {
		a.t.Fatal(err)
	}
	if err := signer.Sign(r); err != nil {
		a.t.Fatal(err)
	}
}
