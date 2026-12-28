//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
)

func TestReadHead(t *testing.T) {
	for _, tc := range []struct {
		name             string
		head             string
		lines            uint32
		method, uri      string
		header           http.Header
		transferEncoding []string
	}{
		{
			name:   "plain",
			head:   "GET /a?b=c HTTP/1.1\r\nHost: site.example\r\nAccept: text/html\r\n\r\n",
			lines:  2,
			method: "GET", uri: "/a?b=c",
			header: http.Header{"Accept": {"text/html"}},
		},
		{
			name:   "chunked body",
			head:   "POST / HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: chunked\r\nAccept: text/html\r\n\r\n",
			lines:  3,
			method: "POST", uri: "/",
			header:           http.Header{"Accept": {"text/html"}},
			transferEncoding: []string{"chunked"},
		},
		{
			name:   "body with a length",
			head:   "POST / HTTP/1.1\r\nHost: site.example\r\nContent-Length: 5\r\n\r\n",
			lines:  2,
			method: "POST", uri: "/",
			header: http.Header{"Content-Length": {"5"}},
		},
		{
			name:   "header on two lines",
			head:   "GET / HTTP/1.1\r\nHost: site.example\r\nAccept: text/html\r\naccept: text/plain\r\n\r\n",
			lines:  3,
			method: "GET", uri: "/",
			header: http.Header{"Accept": {"text/html", "text/plain"}},
		},
		{
			name:   "absolute request target",
			head:   "GET http://site.example/a HTTP/1.1\r\nHost: other.example\r\n\r\n",
			lines:  1,
			method: "GET", uri: "http://site.example/a",
			header: http.Header{},
		},
	} {
		for _, https := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, https %t", tc.name, https), func(t *testing.T) {
				r, err := readHead(message{https: https, lines: tc.lines, head: []byte(tc.head)})
				if err != nil {
					t.Fatal(err)
				}
				if r.Method != tc.method || r.RequestURI != tc.uri || r.Host != "site.example" {
					t.Errorf("request = %s %s on %s, want %s %s on site.example", r.Method, r.RequestURI, r.Host, tc.method, tc.uri)
				}
				if !reflect.DeepEqual(r.Header, tc.header) {
					t.Errorf("header = %v, want %v", r.Header, tc.header)
				}
				if !reflect.DeepEqual(r.TransferEncoding, tc.transferEncoding) {
					t.Errorf("transfer encoding = %v, want %v", r.TransferEncoding, tc.transferEncoding)
				}
				if r.Body != http.NoBody {
					t.Errorf("body = %T, want http.NoBody", r.Body)
				}
				if (r.TLS != nil) != https {
					t.Errorf("TLS = %v, want it set only for https", r.TLS)
				}
			})
		}
	}
}

func TestReadHeadRefuses(t *testing.T) {
	const plain = "GET / HTTP/1.1\r\nHost: site.example\r\n\r\n"
	withValue := func(value string) string {
		return "GET / HTTP/1.1\r\nHost: site.example\r\nUser-Agent: " + value + "\r\n\r\n"
	}
	// Some heads come with a second count, the number of lines they really
	// have, so that the count alone does not refuse them.
	for _, tc := range []struct {
		name  string
		head  string
		lines uint32
	}{
		{"empty", "", 0},
		{"garbage", "\x16\x03\x01\x02\r\n\r\n", 0},
		{"no closing empty line", "GET / HTTP/1.1\r\nHost: site.example\r\n", 1},
		{"no closing empty line, counted", "GET / HTTP/1.1\r\nHost: site.example\r\n", 0},
		{"value with a header", withValue("a\r\nSignature-Agent: x"), 2},
		{"value with a header after a bare newline", withValue("a\nX: y"), 2},
		{"value folded with a space", withValue("a\r\n folded"), 2},
		{"value folded with a space, counted", withValue("a\r\n folded"), 3},
		{"value folded with a tab", withValue("a\r\n\tfolded"), 2},
		{"value folded with a tab, counted", withValue("a\r\n\tfolded"), 3},
		{"value with a bare carriage return", withValue("a\rb"), 2},
		{"value with the end of the head", withValue("a\r\n\r\n"), 2},
		{"value with the end of the head, counted", withValue("a\r\n\r\n"), 4},
		{"one line too many", plain, 2},
		{"one line too few", plain, 0},
		{"bytes after the head", plain + "body", 1},
		{"request line after a space", " " + plain, 1},
		{"request line after a tab", "\t" + plain, 1},
		{"two Host lines", "GET / HTTP/1.1\r\nHost: site.example\r\nHost: site.example\r\n\r\n", 2},
		{"no Host", "GET / HTTP/1.1\r\nAccept: text/html\r\n\r\n", 1},
		{"empty Host", "GET / HTTP/1.1\r\nHost: \r\n\r\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := readHead(message{https: true, lines: tc.lines, head: []byte(tc.head)})
			// An error that wraps errUnreadable could add text from the head.
			if err != errUnreadable {
				t.Errorf("error = %v, want errUnreadable itself", err)
			}
			if r != nil {
				t.Errorf("request = %v, want none", r)
			}
		})
	}
}

func FuzzReadHead(f *testing.F) {
	for _, seed := range []struct {
		head  string
		lines uint32
	}{
		{"GET / HTTP/1.1\r\nHost: site.example\r\nAccept: a\r\nAccept: b\r\n\r\n", 3},
		{"POST / HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: chunked\r\nTrailer: X\r\n\r\n", 3},
		{"POST / HTTP/1.1\r\nHost: site.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", 3},
		{"GET / HTTP/1.1\nHost: site.example\nPragma: no-cache\n\n", 2},
		{"GET / HTTP/1.1\r\nHost: site.example\r\nAccept: a\r\n folded\r\n\r\n", 3},
		{"GET / HTTP/1.1\r\nHost: site.example\r\nAccept: a\r\n\tfolded\r\n\r\n", 3},
		{"GET http://site.example/ HTTP/1.1\r\n\r\nX: y\r\n", 1},
	} {
		f.Add([]byte(seed.head), seed.lines)
	}
	// Go removes, rewrites or adds these.
	changed := map[string]bool{
		"Host": true, "Transfer-Encoding": true, "Trailer": true, "Content-Length": true, "Cache-Control": true,
	}
	f.Fuzz(func(t *testing.T, head []byte, lines uint32) {
		r, err := readHead(message{lines: lines, head: head})
		if err != nil {
			return
		}
		sent, ok := strings.CutSuffix(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n\n")
		if !ok {
			t.Fatalf("accepted a head without its closing empty line")
		}
		headerLines := strings.Split(sent, "\n")[1:]
		if len(headerLines) != int(lines) {
			t.Errorf("accepted %d header lines, %d stated", len(headerLines), lines)
		}
		want := 0
		for _, line := range headerLines {
			name, _, _ := strings.Cut(line, ":")
			if !changed[textproto.CanonicalMIMEHeaderKey(name)] {
				want++
			}
		}
		got := 0
		for name, values := range r.Header {
			if !changed[name] {
				got += len(values)
			}
		}
		if got != want {
			t.Errorf("request has %d header values, want %d", got, want)
		}
	})
}

// checkMessage returns a check message with the id 7, for the third site.
func checkMessage(https byte, lines uint32, head string) []byte {
	b := binary.NativeEndian.AppendUint64([]byte{1}, 7)
	b = append(b, https)
	b = binary.NativeEndian.AppendUint32(b, 2)
	b = binary.NativeEndian.AppendUint32(b, lines)
	return append(b, head...)
}

func cancelMessage() []byte {
	return binary.NativeEndian.AppendUint64([]byte{2}, 7)
}

func TestParseMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		b    []byte
		want message
	}{
		{"check over http", checkMessage(0, 3, "head"), message{id: 7, site: 2, lines: 3, head: []byte("head")}},
		{"check over https", checkMessage(1, 3, "head"), message{id: 7, https: true, site: 2, lines: 3, head: []byte("head")}},
		{"check without a head", checkMessage(1, 0, ""), message{id: 7, https: true, site: 2, head: []byte{}}},
		{"cancel", cancelMessage(), message{cancel: true, id: 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMessage(tc.b)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("message = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseMessageRefuses(t *testing.T) {
	otherKind := func(kind byte) []byte {
		b := checkMessage(1, 3, "head")
		b[0] = kind
		return b
	}
	for _, tc := range []struct {
		name    string
		b       []byte
		wantErr string
	}{
		{"empty", nil, "a message of 0 bytes is too short"},
		{"check one byte short", checkMessage(1, 0, "")[:17], "a message of 17 bytes is too short"},
		{"cancel one byte short", cancelMessage()[:8], "a message of 8 bytes is too short"},
		{"kind 0", otherKind(0), "unknown message kind 0"},
		{"kind 3", otherKind(3), "unknown message kind 3"},
		{"https byte 2", checkMessage(2, 3, "head"), "the https byte is 2, not 0 or 1"},
		{"cancel with an extra byte", append(cancelMessage(), 0), "a cancel message has 1 extra bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMessage(tc.b)
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("error = %v, want %q", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, message{}) {
				t.Errorf("message = %+v, want none", got)
			}
		})
	}
}

func TestParseHello(t *testing.T) {
	ttl, maxNonces := 90*time.Second, 12
	want := []check.Settings{
		{},
		{AllowedHosts: []string{"agent.example"}, TTL: &ttl, Algorithms: []string{"ed25519"}, MaxNonces: &maxNonces},
	}
	got, err := parseHello([]byte(`{"version":"1.2.3","sites":[{},`+
		`{"allowed_hosts":["agent.example"],"ttl":90000000000,"algorithms":["ed25519"],"max_nonces":12}]}`), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("settings = %+v, want %+v", got, want)
	}
}

func TestParseHelloRefuses(t *testing.T) {
	const versionErr = `the module has version "1.2.4" and this program "1.2.3"`
	for _, tc := range []struct {
		name  string
		hello string
		// Only the part that names the problem is checked when the text comes
		// from encoding/json.
		wantErr, wantInErr string
	}{
		{name: "empty", hello: ``, wantInErr: "unexpected end of JSON input"},
		{name: "no version", hello: `{"sites":[{}]}`, wantErr: `the module has version "" and this program "1.2.3"`},
		{name: "another version", hello: `{"version":"1.2.4","sites":[{}]}`, wantErr: versionErr},
		{name: "another version with an unknown setting", hello: `{"version":"1.2.4","sites":[{"new":1}]}`, wantErr: versionErr},
		{name: "another version with other sites", hello: `{"version":"1.2.4","sites":{"a":1}}`, wantErr: versionErr},
		{name: "nonce_store", hello: `{"version":"1.2.3","sites":[{"nonce_store":{}}]}`, wantInErr: `unknown field "nonce_store"`},
		{name: "mode", hello: `{"version":"1.2.3","sites":[{},{"mode":"enforce"}]}`, wantInErr: `unknown field "mode"`},
		{name: "unknown name beside the sites", hello: `{"version":"1.2.3","sites":[{}],"new":1}`, wantInErr: `unknown field "new"`},
		{name: "trailing bytes", hello: `{"version":"1.2.3","sites":[{}]}{}`, wantInErr: "after top-level value"},
		{name: "absent sites", hello: `{"version":"1.2.3"}`, wantErr: "the module sent no sites"},
		{name: "null sites", hello: `{"version":"1.2.3","sites":null}`, wantErr: "the module sent no sites"},
		{name: "empty sites", hello: `{"version":"1.2.3","sites":[]}`, wantErr: "the module sent no sites"},
		{name: "zero ttl", hello: `{"version":"1.2.3","sites":[{"ttl":0}]}`, wantErr: "site 0: ttl must be positive"},
		{
			name:    "unknown algorithm",
			hello:   `{"version":"1.2.3","sites":[{},{"algorithms":["hmac-sha256"]}]}`,
			wantErr: `site 1: algorithms must be among ml-dsa-44, ed25519, rsa-pss-sha512, ecdsa-p256-sha256 and ecdsa-p384-sha384, not "hmac-sha256"`,
		},
		{
			name:    "min_ttl over max_ttl",
			hello:   `{"version":"1.2.3","sites":[{"min_ttl":2000000000,"max_ttl":1000000000}]}`,
			wantErr: "site 0: min_ttl 2s is greater than max_ttl 1s",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sites, err := parseHello([]byte(tc.hello), "1.2.3")
			switch {
			case err == nil:
				t.Error("no error")
			case tc.wantErr != "" && err.Error() != tc.wantErr:
				t.Errorf("error = %q, want %q", err, tc.wantErr)
			case !strings.Contains(err.Error(), tc.wantInErr):
				t.Errorf("error = %q, want %q in it", err, tc.wantInErr)
			}
			if sites != nil {
				t.Errorf("settings = %+v, want none", sites)
			}
		})
	}
}

func TestAppendAnswer(t *testing.T) {
	res := &wba.Result{
		Label:      "sig1",
		KeyID:      "key",
		Identifier: &url.URL{Scheme: "https", Host: "agent.example", Path: "/keys"},
	}
	newline := &wba.Result{
		Label:      "sig1",
		KeyID:      "key",
		Identifier: &url.URL{Scheme: "https", Host: "agent.example", Path: "/a\nb"},
	}
	invalid := func(err error) error { return &wba.VerifyError{Outcome: wba.OutcomeInvalid, Err: err} }
	unverified := func(err error) error { return &wba.VerifyError{Outcome: wba.OutcomeUnverified, Err: err} }
	for _, tc := range []struct {
		name string
		res  *wba.Result
		err  error
		want string
	}{
		{"verified", res, nil, "verified\n\nhttps://agent.example/keys\nkey\nsig1\n0\n0"},
		{"verified with a newline in the path", newline, nil, "verified\n\nhttps://agent.example/a%0Ab\nkey\nsig1\n0\n0"},
		// With an error the result must not reach the answer.
		{"no signature", res, unverified(wba.ErrNoSignature), "unverified\nno_signature\n\n\n\n0\n403"},
		{"malformed", res, invalid(wba.ErrMalformedSignature), "invalid\nmalformed\n\n\n\n400\n400"},
		{"replay", res, invalid(wba.ErrReplay), "invalid\nreplay\n\n\n\n429\n429"},
		{"key unknown", res, unverified(wba.ErrKeyUnknown), "unverified\nkey_unknown\n\n\n\n0\n403"},
		{"unreadable", nil, errUnreadable, "unverified\nother\n\n\n\n0\n403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := string(appendAnswer([]byte("before"), 7, tc.res, tc.err))
			want := string(binary.NativeEndian.AppendUint64([]byte("before"), 7)) + tc.want
			if got != want {
				t.Errorf("answer = %q, want %q", got, want)
			}
			if n := strings.Count(got, "\n") + 1; n != 7 {
				t.Errorf("answer has %d fields, want 7", n)
			}
		})
	}
}
