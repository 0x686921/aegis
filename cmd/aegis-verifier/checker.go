//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
)

// tweakFetcher, when set, changes the options of the fetcher that downloads
// key directories. Only tests set it, to reach key directories on a loopback
// test server through AllowPrivateAddresses and TLSConfig, which a worker's
// settings never reach.
var tweakFetcher func(*wba.FetcherOptions)

// tweakVerifier, when set, changes the options of the verifier. Only tests set
// it, to reach Now and Resolver, which a worker's settings never reach.
var tweakVerifier func(*wba.VerifierOptions)

// storeStart returns the start of a nonce store that is made now. Only tests
// change it, to let a store vouch for signatures from before it was made.
var storeStart = time.Now

// checker answers the requests of nginx's workers. Sites with the same key
// discovery settings share one cache of key directories, and sites with the
// same max_nonces share the nonces they remember, also across workers. An
// absent setting counts as different from one set to its default.
type checker struct {
	log       *log.Logger
	resolvers shared[string, *check.KeyResolver]
	nonces    shared[int, digestStore]
}

func newChecker(log *log.Logger) *checker {
	return &checker{log: log}
}

var errCutOff = errors.New("the message was cut off")

// run takes workers' connections from control until control ends, and then
// returns nil. nginx is then gone or has sent an empty message, and the
// supervisor finds out which.
func (c *checker) run(control *net.UnixConn) error {
	b := make([]byte, maxMessage)
	// Where the kernel rounds control messages up to 8 bytes, a second
	// descriptor also fits. The kernel closes those that do not fit and sets
	// MSG_CTRUNC.
	oob := make([]byte, syscall.CmsgSpace(4))
	for {
		n, oobn, flags, _, err := control.ReadMsgUnix(b, oob)
		// Go reports an empty message as io.EOF too. A descriptor that came with
		// it shows that nginx is still there. Without one the supervisor finds
		// out which it was.
		if err == io.EOF && oobn == 0 {
			return nil
		}
		if err != nil && err != io.EOF {
			return err
		}
		files := descriptors(oob[:oobn])
		if err := c.accept(b[:n], flags, files); err != nil {
			refuse(err, flags, files)
			// The error can span lines and quote the hello.
			c.log.Printf("refused a worker: %q", err)
		}
		for _, f := range files {
			_ = f.Close()
		}
	}
}

// descriptors returns the descriptors that came with the control messages in
// oob.
func descriptors(oob []byte) []*os.File {
	// The kernel wrote oob, and only descriptors come without a socket option
	// that asks for more, so nothing here fails.
	messages, _ := syscall.ParseSocketControlMessage(oob)
	var files []*os.File
	for _, m := range messages {
		fds, _ := syscall.ParseUnixRights(&m)
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "worker"))
		}
	}
	return files
}

// accept serves the worker that sent the hello b with files. The caller closes
// files.
func (c *checker) accept(b []byte, flags int, files []*os.File) error {
	if isCutOff(flags) {
		return errCutOff
	}
	if len(files) != 1 {
		return fmt.Errorf("the hello came with %d descriptors, not 1", len(files))
	}
	sites, err := parseHello(b, version)
	if err != nil {
		return err
	}
	conn, err := workerConn(files[0])
	if err != nil {
		return connError{err}
	}
	w := &worker{log: c.log, conn: conn, waiting: make(map[uint64]*context.CancelFunc)}
	w.returned.L = &w.mu
	for i, s := range sites {
		if err := c.addSite(w, s); err != nil {
			_ = conn.Close()
			w.release()
			return fmt.Errorf("site %d: %w", i, err)
		}
	}
	go w.serve()
	return nil
}

// connError is why accept has no connection for a hello. The cause can pass, so
// the same hello could be accepted later.
type connError struct{ error }

// refuse sends the reply to a hello that came with flags and files and that
// accept refused with err. The caller closes files.
func refuse(err error, flags int, files []*os.File) {
	// The worker takes the reply as final.
	if errors.As(err, new(connError)) {
		return
	}
	// With MSG_CTRUNC the hello came with more descriptors than files has.
	if flags&syscall.MSG_CTRUNC != 0 || len(files) != 1 {
		return
	}
	conn, err := workerConn(files[0])
	if err != nil {
		return
	}
	// The write waits while the socket is full, so it must not hold up the next
	// hello.
	go func() {
		_, _ = conn.Write([]byte{replyRefused})
		_ = conn.Close()
	}()
}

// workerConn returns the connection of f, which must be a packet socket. The
// caller closes f.
func workerConn(f *os.File) (*net.UnixConn, error) {
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	if conn.LocalAddr().Network() != "unixpacket" {
		_ = conn.Close()
		return nil, errors.New("the descriptor is not a packet socket")
	}
	return conn.(*net.UnixConn), nil
}

// isCutOff reports whether a message with flags was larger than the buffer or
// came with more descriptors than there was room for.
func isCutOff(flags int) bool {
	return flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0
}

// addSite gives w the verifier for a site with settings s.
func (c *checker) addSite(w *worker, s check.Settings) error {
	fetcherOpts, verifierOpts, nonceStoreSize := s.Options()
	// %#v names every option and quotes each allowed host, so two sites get the
	// same key only when wba gets the same options.
	fetcherKey := fmt.Sprintf("%#v", fetcherOpts)
	if tweakFetcher != nil {
		tweakFetcher(&fetcherOpts)
	}
	resolver, release := c.resolvers.take(fetcherKey, func() *check.KeyResolver {
		return check.NewKeyResolver(fetcherOpts)
	})
	w.releases = append(w.releases, release)
	nonces, release := c.nonces.take(nonceStoreSize, func() digestStore {
		return digestStore{wba.NewMemoryNonceStore(nonceStoreSize), storeStart()}
	})
	w.releases = append(w.releases, release)
	verifierOpts.Resolver, verifierOpts.NonceStore = resolver, nonces
	if tweakVerifier != nil {
		tweakVerifier(&verifierOpts)
	}
	v, err := wba.NewVerifier(verifierOpts)
	if err != nil {
		return err
	}
	w.verifiers = append(w.verifiers, verifier{v, nonces.start})
	return nil
}

// digestStore gives a nonce store the digest of each nonce in its place. The
// store knows no nonce from before start, so worker.check does not accept a
// nonce as new when its signature is older than start. The start belongs to the
// store and not to the checker, because the checker also makes a store when a
// worker brings another max_nonces or when the last store was dropped.
type digestStore struct {
	store wba.NonceStore
	start time.Time
}

func (s digestStore) CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error) {
	return s.store.CheckAndRecord(ctx, scope, check.NonceDigest(nonce), until)
}

// verifier is the verifier of a site, with the start of its nonce store.
type verifier struct {
	*wba.Verifier
	start time.Time
}

// predates reports whether a signature that was created at created is older than
// a nonce store that began at start. The start keeps its fraction of a second,
// which created does not have, so a signature from the second of the start is
// older.
func predates(created, start, now time.Time) bool {
	// Sub reads the monotonic clock, so when the wall clock is set, the start
	// moves with it.
	return created.Before(now.Add(-now.Sub(start)))
}

// maxCancelled is how many cancelled checks of a worker may still run while the
// checker reads its next message.
const maxCancelled = 32

// worker is the connection of one of nginx's workers.
type worker struct {
	log       *log.Logger
	conn      *net.UnixConn
	verifiers []verifier // by the index of the site
	releases  []func()   // of the shared values that verifiers use

	checks sync.WaitGroup

	mu sync.Mutex
	// The requests that wait for their answer, by id. The pointer keeps a
	// cancelled check from answering a later request with its id. A worker must
	// still not use an id twice, as the wire format at maxMessage says.
	waiting map[uint64]*context.CancelFunc
	// The cancelled checks that still run. nginx no longer counts their requests,
	// so the checker limits them itself.
	cancelled int
	returned  sync.Cond // of mu, when one of these has returned
}

// serve tells the worker that it is ready and answers its requests until the
// connection ends.
func (w *worker) serve() {
	ctx, cancel := context.WithCancel(context.Background())
	// The write fails when the worker is gone or has shut down its reading end.
	if _, err := w.conn.Write([]byte{replyReady}); err == nil {
		if err := w.read(ctx); err != nil {
			w.log.Printf("closed the connection of a worker: %v", err)
		}
	}
	// The connection closes before the checks are cancelled, so that the worker
	// gets no answer from a cancelled check. This also ends the answers that
	// wait for a worker that does not read them.
	_ = w.conn.Close()
	cancel()
	w.checks.Wait()
	w.release()
}

// release lets go of the shared values that the verifiers use.
func (w *worker) release() {
	for _, release := range w.releases {
		release()
	}
}

// read starts and cancels checks as the worker asks. It returns an error when
// the worker sent a broken message, and nil when reading fails, as it does once
// the worker is gone. Go reports an empty message in the same way.
func (w *worker) read(ctx context.Context) error {
	b := make([]byte, maxMessage)
	for {
		n, _, flags, _, err := w.conn.ReadMsgUnix(b, nil)
		if err != nil {
			return nil
		}
		if isCutOff(flags) {
			return errCutOff
		}
		m, err := parseMessage(b[:n])
		if err != nil {
			return err
		}
		if err := w.handle(ctx, m); err != nil {
			return err
		}
	}
}

// handle starts the check that m asks for, or cancels one.
func (w *worker) handle(ctx context.Context, m message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	waiting := w.waiting[m.id]
	if m.cancel {
		// The cancel of a request that has its answer has crossed it.
		if waiting != nil {
			(*waiting)()
			delete(w.waiting, m.id)
			w.cancelled++
			// A cancelled check waits for no download, so each of them returns on
			// its own.
			for w.cancelled > maxCancelled {
				w.returned.Wait()
			}
		}
		return nil
	}
	if waiting != nil {
		return fmt.Errorf("request %d is still waiting", m.id)
	}
	if uint64(m.site) >= uint64(len(w.verifiers)) {
		return fmt.Errorf("the message names site %d of %d", m.site, len(w.verifiers))
	}
	// The next message overwrites the head.
	m.head = bytes.Clone(m.head)
	ctx, cancel := context.WithCancel(ctx)
	w.waiting[m.id] = &cancel
	w.checks.Go(func() {
		defer cancel()
		w.answer(m.id, &cancel, w.check(ctx, m))
	})
	return nil
}

// check returns the answer for the request that m asks about, or nil when ctx is
// already cancelled.
func (w *worker) check(ctx context.Context, m message) (answer []byte) {
	// Verify would do all its work for a cancelled request whose key directory is
	// cached.
	if ctx.Err() != nil {
		return nil
	}
	defer func() {
		if v := recover(); v != nil {
			// The value can quote the request, so only its type is logged.
			w.log.Printf("a check panicked with %T: %q", v, debug.Stack())
			answer = appendAnswer(nil, m.id, nil, errors.New("the check panicked"))
		}
	}()
	r, err := readHead(m)
	var res *wba.Result
	if err == nil {
		v := w.verifiers[m.site]
		res, err = v.Verify(r.WithContext(ctx))
		if err == nil && res.NonceChecked && predates(res.Created, v.start, time.Now()) {
			err = &wba.VerifyError{Outcome: wba.OutcomeUnverified, Label: res.Label, Err: wba.ErrNonceStore}
		}
	}
	return appendAnswer(nil, m.id, res, err)
}

// answer sends b, the answer for the request id, unless the request that cancel
// belongs to was cancelled.
func (w *worker) answer(id uint64, cancel *context.CancelFunc, b []byte) {
	w.mu.Lock()
	waiting := w.waiting[id] == cancel
	if waiting {
		delete(w.waiting, id)
	} else {
		w.cancelled--
		w.returned.Signal()
	}
	w.mu.Unlock()
	if !waiting {
		return
	}
	// The write waits while the worker does not read, so it must not hold mu.
	if _, err := w.conn.Write(b); err != nil {
		// Without its answer the request would wait on.
		_ = w.conn.Close()
	}
}
