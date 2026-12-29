//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
)

// maxMessage is the largest message in bytes. Linux passes a packet of this
// size with its default socket buffers.
//
// The rest of this comment is the wire format between nginx's workers and this
// program. One packet is one message. Binary numbers are unsigned and in native
// byte order, with no padding between fields.
//
// A worker never sends an empty message.
//
// A worker sends its hello over the control socket, with one end of a new
// SOCK_SEQPACKET pair as the only descriptor. It then closes its copy of that
// end, or it would never see the connection end. The hello is JSON.
//
//	{"version":"1.2.3","sites":[{"ttl":3600000000000},{}]}
//
// The version must be the one of this program. There is at least one site, and
// each has its settings by their JSON names in check.Settings, with durations
// in nanoseconds. Their values follow the rules of the Caddy module. A setting
// that is left out keeps its default. An unknown setting is refused, and so is
// a number that is 0 or negative.
//
// The first packet that the worker gets on its connection is the reply to its
// hello. It is one byte, 1 for ready and 2 for refused. Every later packet is an
// answer, which has at least 8 bytes. After refused the connection ends, and the
// worker sends no other hello, because this program would refuse it too. A hello
// without a descriptor, with more than one or with one that is no SOCK_SEQPACKET
// socket gets no reply. The worker sends nothing on its connection before it has
// read ready. A refusal could otherwise reach it as ECONNRESET.
//
// A broken message ends the worker's connection without another packet, as a
// crash does. The connection can also end before the reply, after a crash or
// when this program could not take the connection. The worker reads the end as
// the end of the socket or as ECONNRESET, and stops reading there. Its requests
// that have no answer by then get none, and unless it was refused, it sends a
// new hello with a new pair.
//
// After ready the worker sends check and cancel, and gets answer. Each number in
// parentheses is a length in bytes.
//
//	check   kind 1 (1), id (8), https 0 or 1 (1), site (4),
//	        number of header lines with Host (4), request head
//	cancel  kind 2 (1), id (8)
//	answer  id (8), outcome, reason, agent, key ID, label,
//	        status for enforce, status for require
//
// The site is its index in the hello, from 0. The head is that of an HTTP/1.1
// request, from the request line to the empty line at its end. The number of
// header lines counts the Host line, and a head without a host cannot be read.
// The fields of an answer after the id are text, with a newline between them.
// The reason is empty when the outcome is verified, and agent, key ID and label
// are empty when it is not. Each status is a decimal number, and 0 lets the
// request through. The answer does not say when require asks for a challenge.
// The worker sends one when the outcome is unverified.
//
// Answers come in any order. A head that cannot be read gets the outcome
// unverified, and any other message that breaks the format ends the connection.
// A cancelled request gets no answer, unless the answer crosses the cancel. A
// worker must therefore not use an id twice on one connection. A cancel for an
// unknown or answered id is ignored. The worker's socket can be full. The worker
// then sends later, and it drops an unsent check whose request was cancelled.
const maxMessage = 200 << 10

// The replies to a hello.
const (
	replyReady   = 1
	replyRefused = 2
)

// The kinds of message from a worker, and the length of each without a request
// head.
const (
	kindCheck  = 1
	kindCancel = 2

	checkSize  = 18
	cancelSize = 9
)

// parseHello returns the settings of the sites. It compares the version before
// it reads the sites, because a module of another version can name settings this
// program does not know.
func parseHello(b []byte, version string) ([]check.Settings, error) {
	var module struct {
		Version string `json:"version"`
	}
	// Unmarshal also refuses anything after the JSON, which a Decoder does not.
	if err := json.Unmarshal(b, &module); err != nil {
		return nil, err
	}
	if module.Version != version {
		return nil, fmt.Errorf("the module has version %q and this program %q", module.Version, version)
	}

	var hello struct {
		Version string           `json:"version"`
		Sites   []check.Settings `json:"sites"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&hello); err != nil {
		return nil, err
	}
	if len(hello.Sites) == 0 {
		return nil, errors.New("the module sent no sites")
	}
	for i, s := range hello.Sites {
		err := s.Positive()
		if err == nil {
			err = check.Algorithms(s.Algorithms)
		}
		if err == nil {
			err = check.TTLs(s.MinTTL, s.MaxTTL)
		}
		if err != nil {
			return nil, fmt.Errorf("site %d: %w", i, err)
		}
	}
	return hello.Sites, nil
}

// message is what a worker asks on its connection. It either cancels the check
// with its id or asks for one.
type message struct {
	cancel bool
	id     uint64
	https  bool
	site   uint32 // index in the sites of the worker's hello
	lines  uint32 // number of header lines in head, with Host
	head   []byte // shares the memory of the parsed bytes
}

// parseMessage rejects a message that breaks the format.
func parseMessage(b []byte) (message, error) {
	if len(b) < cancelSize {
		return message{}, fmt.Errorf("a message of %d bytes is too short", len(b))
	}
	id := binary.NativeEndian.Uint64(b[1:])
	switch b[0] {
	case kindCheck:
		if len(b) < checkSize {
			return message{}, fmt.Errorf("a message of %d bytes is too short", len(b))
		}
		if b[9] > 1 {
			return message{}, fmt.Errorf("the https byte is %d, not 0 or 1", b[9])
		}
		return message{
			id:    id,
			https: b[9] == 1,
			site:  binary.NativeEndian.Uint32(b[10:]),
			lines: binary.NativeEndian.Uint32(b[14:]),
			head:  b[checkSize:],
		}, nil
	case kindCancel:
		if len(b) > cancelSize {
			return message{}, fmt.Errorf("a cancel message has %d extra bytes", len(b)-cancelSize)
		}
		return message{cancel: true, id: id}, nil
	}
	return message{}, fmt.Errorf("unknown message kind %d", b[0])
}

// errUnreadable stands for every reason why readHead refuses a head. The errors
// of http.ReadRequest quote header values, which must not reach the log.
var errUnreadable = errors.New("the request head cannot be read")

// readHead returns the request that m asks about, or errUnreadable.
func readHead(m message) (*http.Request, error) {
	// A header value with a newline in it would add a header or continue one.
	// The lines are counted here because ReadRequest joins continued lines and
	// removes some headers. The request line and the empty line at the end make
	// two more.
	if uint64(bytes.Count(m.head, []byte("\n"))) != uint64(m.lines)+2 ||
		bytes.Contains(m.head, []byte("\n ")) || bytes.Contains(m.head, []byte("\n\t")) {
		return nil, errUnreadable
	}
	b := bufio.NewReader(bytes.NewReader(m.head))
	r, err := http.ReadRequest(b)
	if err != nil {
		return nil, errUnreadable
	}
	if _, err := b.Peek(1); err == nil || r.Host == "" {
		return nil, errUnreadable
	}
	// When a signature covers a trailer field, httpsign, wba's signature engine,
	// reads the whole body, and the worker sends none.
	r.Body = http.NoBody
	if m.https {
		r.TLS = new(tls.ConnectionState)
	}
	return r, nil
}

// appendAnswer appends the answer for a request that the verifier checked with
// res and err.
func appendAnswer(b []byte, id uint64, res *wba.Result, err error) []byte {
	var agent, keyID, label string
	if err == nil {
		agent, keyID, label = res.Identifier.String(), res.KeyID, res.Label
	}
	enforce, _ := check.BlockStatus("enforce", err)
	require, _ := check.BlockStatus("require", err)
	b = binary.NativeEndian.AppendUint64(b, id)
	// None of the fields can hold a newline. A label is a structured field key,
	// a key ID is a structured field String, and String escapes the host and the
	// path of an identifier, which has no query.
	return fmt.Appendf(b, "%s\n%s\n%s\n%s\n%s\n%d\n%d",
		wba.OutcomeOf(err), check.ReasonOf(err), agent, keyID, label, enforce, require)
}
