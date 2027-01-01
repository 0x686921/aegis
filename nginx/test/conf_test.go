//go:build linux && nginx

package test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
)

// maxHello is maxMessage of cmd/aegis-verifier, which a test cannot import.
const maxHello = 200 << 10

// refusal returns the only [emerg] line in the output of a refused nginx -t.
func refusal(t *testing.T, output string) string {
	t.Helper()
	var found []string
	for line := range strings.Lines(output) {
		if strings.Contains(line, "[emerg]") {
			found = append(found, strings.TrimSpace(line))
		}
	}
	if len(found) != 1 {
		t.Fatalf("nginx -t printed %d [emerg] lines, want 1:\n%s", len(found), output)
	}
	return found[0]
}

// siteConf is a site that uses the module and has the given directives.
func siteConf(directives string) string {
	return "http { server { %%HTTP%% server_name example.com; web_bot_auth observe; " + directives + " } }"
}

// goRefuses decodes a setting and checks it as parseHello in cmd/aegis-verifier
// does.
func goRefuses(name, value string) error {
	var s check.Settings
	if err := json.Unmarshal(fmt.Appendf(nil, `{%q:%s}`, name, value), &s); err != nil {
		return err
	}
	if err := s.Positive(); err != nil {
		return err
	}
	if err := check.Algorithms(s.Algorithms); err != nil {
		return err
	}
	return check.TTLs(s.MinTTL, s.MaxTTL)
}

// goAlgorithms returns the values of the Alg constants of wba. They are read from
// its source, so that a new one is tested without a change here.
func goAlgorithms(t *testing.T) []string {
	t.Helper()
	source, err := os.ReadFile("../../internal/wba/crypto.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^\s*Alg\w+\s*= "(.+)"$`).FindAllSubmatch(source, -1) {
		names = append(names, string(m[1]))
	}
	if names == nil {
		t.Fatal("crypto.go has no Alg constant")
	}
	return names
}

func TestSettingValues(t *testing.T) {
	t.Parallel()
	type value struct{ nginx, json string }
	durations := []value{
		{"5s", "5000000000"},
		{"90", "90000000000"},
		{"1ms", "1000000"},
		{"1h 30m", "5400000000000"},
		{"0", "0"},
		{"0s", "0"},
		{"-5s", "-5000000000"},
		{"9223372036854ms", "9223372036854000000"},
		{"9223372036855ms", "9223372036855000000"},
		// The nanoseconds of this one are a small positive number in 64 bits.
		{"18446744073710ms", "18446744073710000000"},
		{"9223372036854775807ms", "9223372036854775807000000"},
		{"99999999999999999999", "99999999999999999999000000000"},
		{"soon", `"soon"`},
		{"", `""`},
	}
	counts := []value{
		{"1", "1"},
		{"9223372036854775807", "9223372036854775807"},
		{"9223372036854775808", "9223372036854775808"},
		{"0", "0"},
		{"-1", "-1"},
		{"1.5", "1.5"},
		{"many", `"many"`},
		{"", `""`},
	}
	sizes := append([]value{
		{"64k", "65536"},
		{"1M", "1048576"},
		{"0k", "0"},
		{"9007199254740991k", "9223372036854774784"},
		{"9007199254740992k", "9223372036854775808"},
	}, counts...)
	algorithms := []value{
		{"ed25519; web_bot_auth_algorithms ml-dsa-44", `["ed25519","ml-dsa-44"]`},
		{"ed25519 ed25519", `["ed25519","ed25519"]`},
		{"ed25519; web_bot_auth_algorithms ed25519", `["ed25519","ed25519"]`},
		{"Ed25519", `["Ed25519"]`},
		{"ed25519 hmac-sha256", `["ed25519","hmac-sha256"]`},
		{"ed2551", `["ed2551"]`},
		{"", `[""]`},
	}
	names := goAlgorithms(t)
	algorithms = append(algorithms, value{strings.Join(names, " "), `["` + strings.Join(names, `","`) + `"]`})
	for _, name := range names {
		algorithms = append(algorithms, value{name, `["` + name + `"]`})
	}
	rows := []struct {
		name   string
		values []value
	}{
		{"allowed_hosts", []value{
			{"example.com", `["example.com"]`},
			{"example.com:8443 a.example", `["example.com:8443","a.example"]`},
			{"example.com example.com", `["example.com","example.com"]`},
			{"example.com; web_bot_auth_allowed_hosts a.example", `["example.com","a.example"]`},
			{"", `[""]`},
			{`a\"b`, `["a\"b"]`},
		}},
		{"fetch_timeout", durations},
		{"max_directory_size", sizes},
		{"ttl", durations},
		{"min_ttl", durations},
		{"max_ttl", durations},
		{"negative_ttl", durations},
		{"max_cache_entries", counts},
		{"max_concurrent_fetches", counts},
		{"max_validity", durations},
		{"clock_skew", durations},
		{"max_signatures", counts},
		{"algorithms", algorithms},
		{"max_nonces", counts},
	}

	tested := make(map[string]bool)
	for _, row := range rows {
		tested[row.name] = true
		directive := "web_bot_auth_" + row.name
		for _, v := range row.values {
			argument := v.nginx
			if argument == "" || row.name != "allowed_hosts" && row.name != "algorithms" {
				argument = strconv.Quote(argument)
			}
			t.Run(row.name+" "+v.nginx, func(t *testing.T) {
				t.Parallel()
				output, ok := configTest(t, "shipped", siteConf(directive+" "+argument+";"))
				err := goRefuses(row.name, v.json)
				if ok != (err == nil) {
					t.Fatalf("nginx accepts it = %t, but Go says %v for %s:\n%s", ok, err, v.json, output)
				}
				if !ok && !strings.Contains(refusal(t, output), `"`+directive+`"`) {
					t.Errorf("the refusal does not name %s:\n%s", directive, output)
				}
			})
		}
	}
	settings := reflect.TypeFor[check.Settings]()
	for i := range settings.NumField() {
		if name := settings.Field(i).Tag.Get("json"); !tested[name] {
			t.Errorf("the setting %q has no row", name)
		}
	}
}

func TestRefusedConfig(t *testing.T) {
	t.Parallel()
	// The first line of conf is line 1 of nginx.conf, and %%INCLUDED%% is the path
	// of a file with the text of included.
	for _, tt := range []struct {
		name     string
		conf     string
		included string
		want     string
		at       string // the file and line, or empty when the message has none
	}{
		{
			name: "unknown mode",
			conf: "http {\n server {\n  web_bot_auth on;\n } }",
			want: `invalid value "on" in "web_bot_auth" directive, it must be "off", "observe", "enforce" or "require"`,
			at:   "nginx.conf:3",
		},
		{
			name: "mode in capitals",
			conf: "http {\n web_bot_auth Enforce;\n}",
			want: `invalid value "Enforce" in "web_bot_auth" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "mode twice in http",
			conf: "http {\n web_bot_auth observe;\n web_bot_auth observe;\n}",
			want: `"web_bot_auth" directive is duplicate`,
			at:   "nginx.conf:3",
		},
		{
			name: "mode twice in server",
			conf: "http { server {\n web_bot_auth off;\n web_bot_auth observe;\n} }",
			want: `"web_bot_auth" directive is duplicate`,
			at:   "nginx.conf:3",
		},
		{
			name: "mode twice in location",
			conf: "http { server { location / {\n web_bot_auth off;\n web_bot_auth off;\n} } }",
			want: `"web_bot_auth" directive is duplicate`,
			at:   "nginx.conf:3",
		},
		{
			name: "mode in if",
			conf: "http { server { location / { if ($arg_a) {\n web_bot_auth off;\n} } } }",
			want: `"web_bot_auth" directive is not allowed here`,
			at:   "nginx.conf:2",
		},
		{
			name: "setting in location",
			conf: "http { server { location / {\n web_bot_auth_ttl 1h;\n} } }",
			want: `"web_bot_auth_ttl" directive is not allowed here`,
			at:   "nginx.conf:2",
		},
		{
			name: "location weaker than server",
			conf: "http { server {\n web_bot_auth require;\n location / {\n web_bot_auth enforce;\n }\n} }",
			want: `"web_bot_auth enforce" is weaker than "web_bot_auth require" of the block around it, a location can only be stricter`,
			at:   "nginx.conf:4",
		},
		{
			name: "location weaker than http",
			conf: "http {\n web_bot_auth enforce;\n server { location ~ ^/a {\n web_bot_auth observe;\n }\n} }",
			want: `"web_bot_auth observe" is weaker than "web_bot_auth enforce" of the block around it`,
			at:   "nginx.conf:4",
		},
		{
			name: "location off in a site that is on",
			conf: "http { server {\n web_bot_auth observe;\n location / {\n web_bot_auth off;\n }\n} }",
			want: `"web_bot_auth off" is weaker than "web_bot_auth observe" of the block around it`,
			at:   "nginx.conf:4",
		},
		{
			name: "nested location weaker than the outer one",
			conf: "http { server {\n web_bot_auth observe;\n location / {\n web_bot_auth require;\n location /a {\n web_bot_auth enforce;\n } }\n} }",
			want: `"web_bot_auth enforce" is weaker than "web_bot_auth require" of the block around it`,
			at:   "nginx.conf:6",
		},
		{
			name: "nested location weaker than what the outer one inherits",
			conf: "http { server {\n web_bot_auth enforce;\n location / {\n location /a {\n web_bot_auth observe;\n } }\n} }",
			want: `"web_bot_auth observe" is weaker than "web_bot_auth enforce" of the block around it`,
			at:   "nginx.conf:5",
		},
		{
			name:     "weaker location in an included file",
			conf:     "http { server {\n web_bot_auth enforce;\n include %%INCLUDED%%;\n} }",
			included: "location / {\n\n web_bot_auth observe;\n}\n",
			want:     `"web_bot_auth observe" is weaker than "web_bot_auth enforce" of the block around it`,
			at:       "included.conf:3",
		},
		{
			name:     "weaker location in a file included by a pattern",
			conf:     "http { server {\n web_bot_auth enforce;\n include %%INCLUDED%%*;\n} }",
			included: "location / {\n web_bot_auth observe;\n}\n",
			want:     `"web_bot_auth observe" is weaker than "web_bot_auth enforce" of the block around it`,
			at:       "included.conf:2",
		},
		{
			name: "observe in a location of an off site",
			conf: "http { web_bot_auth enforce; server {\n web_bot_auth off;\n location / {\n web_bot_auth observe;\n }\n} }",
			want: `"web_bot_auth observe" has no effect in a location of a site that is off, "web_bot_auth" can only be "off" there`,
			at:   "nginx.conf:4",
		},
		{
			name: "enforce in a location of an off site",
			conf: "http { server { location / {\n web_bot_auth enforce;\n } } }",
			want: `"web_bot_auth enforce" has no effect in a location of a site that is off`,
			at:   "nginx.conf:2",
		},
		{
			name: "require in a nested location of an off site",
			conf: "http { server { location / {\n web_bot_auth off;\n location /a {\n web_bot_auth require;\n } } } }",
			want: `"web_bot_auth require" has no effect in a location of a site that is off`,
			at:   "nginx.conf:4",
		},
		{
			name: "duration of 0",
			conf: "http {\n web_bot_auth_clock_skew 0;\n}",
			want: `invalid value "0" in "web_bot_auth_clock_skew" directive, it must be a time from 1ms to 9223372036854ms, such as "30s"`,
			at:   "nginx.conf:2",
		},
		{
			name: "duration too long for Go",
			conf: "http { server {\n web_bot_auth_max_validity 106752d;\n} }",
			want: `invalid value "106752d" in "web_bot_auth_max_validity" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "size of 0",
			conf: "http {\n web_bot_auth_max_directory_size 0k;\n}",
			want: `invalid value "0k" in "web_bot_auth_max_directory_size" directive, it must be a size from 1 to 9223372036854775807 bytes, such as "64k"`,
			at:   "nginx.conf:2",
		},
		{
			name: "negative number",
			conf: "http {\n web_bot_auth_max_nonces -1;\n}",
			want: `invalid value "-1" in "web_bot_auth_max_nonces" directive, it must be a number from 1 to 9223372036854775807`,
			at:   "nginx.conf:2",
		},
		{
			name:     "wrong value in an included file",
			conf:     "http {\n include %%INCLUDED%%;\n}",
			included: "\n\nweb_bot_auth_max_signatures 0;\n",
			want:     `invalid value "0" in "web_bot_auth_max_signatures" directive`,
			at:       "included.conf:3",
		},
		{
			name: "wrong value on an off site",
			conf: "http { server {\n web_bot_auth off;\n web_bot_auth_ttl 0;\n} }",
			want: `invalid value "0" in "web_bot_auth_ttl" directive`,
			at:   "nginx.conf:3",
		},
		{
			name: "setting twice",
			conf: "http {\n web_bot_auth_ttl 1h;\n web_bot_auth_ttl 1h;\n}",
			want: `"web_bot_auth_ttl" directive is duplicate`,
			at:   "nginx.conf:3",
		},
		{
			name: "setting without a value",
			conf: "http {\n web_bot_auth_allowed_hosts;\n}",
			want: `invalid number of arguments in "web_bot_auth_allowed_hosts" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "unknown algorithm",
			conf: "http {\n web_bot_auth_algorithms ed25519 hmac-sha256;\n}",
			want: `invalid value "hmac-sha256" in "web_bot_auth_algorithms" directive, it must be among ml-dsa-44, ed25519, rsa-pss-sha512, ecdsa-p256-sha256 and ecdsa-p384-sha384`,
			at:   "nginx.conf:2",
		},
		{
			name: "repeated algorithm",
			conf: "http {\n web_bot_auth_algorithms ed25519 ml-dsa-44;\n web_bot_auth_algorithms ed25519;\n}",
			want: `"web_bot_auth_algorithms" directive names "ed25519" twice`,
			at:   "nginx.conf:3",
		},
		{
			name: "min_ttl over max_ttl",
			conf: "http { server {\n web_bot_auth observe;\n web_bot_auth_min_ttl 2h;\n web_bot_auth_max_ttl 1h;\n} }",
			want: `nginx.conf:3 is greater than "web_bot_auth_max_ttl"`,
			at:   "nginx.conf:4",
		},
		{
			name: "min_ttl in http over max_ttl in server",
			conf: "http {\n web_bot_auth_min_ttl 2h;\n server { web_bot_auth observe;\n web_bot_auth_max_ttl 1h;\n} }",
			want: `nginx.conf:2 is greater than "web_bot_auth_max_ttl"`,
			at:   "nginx.conf:4",
		},
		{
			name: "min_ttl over the default max_ttl",
			conf: "http { server {\n web_bot_auth observe;\n web_bot_auth_min_ttl 86400001ms;\n} }",
			want: `"web_bot_auth_min_ttl" is greater than 86400s, the default of "web_bot_auth_max_ttl",`,
			at:   "nginx.conf:3",
		},
		{
			name:     "max_ttl under the default min_ttl",
			conf:     "http {\n include %%INCLUDED%%;\n server { web_bot_auth observe; }\n}",
			included: "\nweb_bot_auth_max_ttl 59999ms;\n",
			want:     `"web_bot_auth_max_ttl" is less than 60s, the default of "web_bot_auth_min_ttl",`,
			at:       "included.conf:2",
		},
		{
			name: "identity header twice",
			conf: "http {\n web_bot_auth_identity_header A;\n web_bot_auth_identity_header A;\n}",
			want: `"web_bot_auth_identity_header" directive is duplicate`,
			at:   "nginx.conf:3",
		},
		{
			name: "identity header with a space",
			conf: "http {\n web_bot_auth_identity_header \"Web Agent\";\n}",
			want: `invalid value "Web Agent" in "web_bot_auth_identity_header" directive, it must be a header name such as "Web-Bot-Auth-Agent"`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header with a colon",
			conf: "http {\n web_bot_auth_identity_header Agent:;\n}",
			want: `invalid value "Agent:" in "web_bot_auth_identity_header" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header with a letter outside ASCII",
			conf: "http {\n web_bot_auth_identity_header Agént;\n}",
			want: `invalid value "Agént" in "web_bot_auth_identity_header" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "empty identity header",
			conf: "http {\n web_bot_auth_identity_header \"\";\n}",
			want: `invalid value "" in "web_bot_auth_identity_header" directive`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Host",
			conf: "http { server {\n web_bot_auth_identity_header Host;\n} }",
			want: `"web_bot_auth_identity_header" cannot be "Host", nginx or Aegis reads the header "Host" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Content_Length",
			conf: "http {\n web_bot_auth_identity_header Content_Length;\n}",
			want: `"web_bot_auth_identity_header" cannot be "Content_Length", nginx or Aegis reads the header "Content-Length" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header x.forwarded-FOR",
			conf: "http {\n web_bot_auth_identity_header x.forwarded-FOR;\n}",
			want: `reads the header "X-Forwarded-For" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Cookie, the last one in nginx's table",
			conf: "http {\n web_bot_auth_identity_header Cookie;\n}",
			want: `reads the header "Cookie" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Signature",
			conf: "http {\n web_bot_auth_identity_header signature;\n}",
			want: `reads the header "Signature" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Signature_Input",
			conf: "http {\n web_bot_auth_identity_header Signature_Input;\n}",
			want: `reads the header "Signature-Input" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header Signature-Agent",
			conf: "http {\n web_bot_auth_identity_header Signature-Agent;\n}",
			want: `reads the header "Signature-Agent" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "identity header X_Forwarded_Proto",
			conf: "http {\n web_bot_auth_identity_header X_Forwarded_Proto;\n}",
			want: `reads the header "X-Forwarded-Proto" itself`,
			at:   "nginx.conf:2",
		},
		{
			name: "trusted proxy with a host name",
			conf: "http {\n web_bot_auth_trusted_proxy 10.0.0.1 localhost;\n}",
			want: `invalid value "localhost" in "web_bot_auth_trusted_proxy" directive, it must be an IP address, a network such as "10.0.0.0/8", or "unix:"`,
			at:   "nginx.conf:2",
		},
		{
			name: "trusted proxy with a wrong mask",
			conf: "http {\n web_bot_auth_trusted_proxy 10.0.0.0/33;\n}",
			want: `invalid value "10.0.0.0/33" in "web_bot_auth_trusted_proxy" directive`,
			at:   "nginx.conf:2",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conf := tt.conf
			if tt.included != "" {
				path := filepath.Join(t.TempDir(), "included.conf")
				if err := os.WriteFile(path, []byte(tt.included), 0o644); err != nil {
					t.Fatal(err)
				}
				conf = strings.ReplaceAll(conf, "%%INCLUDED%%", path)
			}
			output, ok := configTest(t, "shipped", conf)
			if ok {
				t.Fatalf("nginx -t accepts it:\n%s", output)
			}
			if line := refusal(t, output); !strings.Contains(line, tt.want) || !strings.HasSuffix(line, "/"+tt.at) {
				t.Errorf("the refusal is\n%s\nwant %s\nin %s", line, tt.want, tt.at)
			}
		})
	}
}

// longHosts returns n allowed hosts of 1,000 bytes that start with prefix.
func longHosts(prefix string, n int) []string {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("%s%d.", prefix, i)
		hosts[i] += strings.Repeat("a", 1000-len(hosts[i]))
	}
	return hosts
}

func hostsDirective(hosts []string) string {
	return "web_bot_auth_allowed_hosts " + strings.Join(hosts, " ") + ";\n"
}

// TestHelloSize compares the length that the module counts for its hello with
// that of the same settings encoded by Go.
func TestHelloSize(t *testing.T) {
	t.Parallel()
	helloSize := func(sites ...map[string]any) int {
		b, err := json.Marshal(map[string]any{"version": "test", "sites": sites})
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	site := func(name, mode, directives string) string {
		return "server { %%HTTP%% server_name " + name + "; web_bot_auth " + mode + "; " + directives + "}\n"
	}
	a, b := longHosts("a", 110), longHosts("b", 110)

	// The last host fills the hello up to the limit. It has bytes that JSON
	// escapes.
	const escaped = "\"\\\x01\x1f\n\t"
	full := append(longHosts("c", 203), escaped)
	missing := maxHello - helloSize(map[string]any{"allowed_hosts": full, "ttl": 5_000_000_000})
	full[len(full)-1] += strings.Repeat("d", missing)
	quoted := append([]string(nil), full...)
	// nginx reads \", \\, \n and \t in a config as JSON does, and the other two
	// bytes as they are.
	quoted[len(quoted)-1] = `"\"\\` + "\x01\x1f" + `\n\t` + strings.Repeat("d", missing) + `"`

	for _, tt := range []struct {
		name  string
		sites string
		size  int // the refused length, or 0 when nginx accepts the config
	}{
		{name: "as long as allowed", sites: site("a.example", "observe", hostsDirective(quoted)+"web_bot_auth_ttl 5s;")},
		{
			name:  "one byte longer",
			sites: site("a.example", "observe", hostsDirective(quoted)+"web_bot_auth_ttl 50s;"),
			size:  maxHello + 1,
		},
		{
			name:  "two sites",
			sites: site("a.example", "observe", hostsDirective(a)) + site("b.example", "require", hostsDirective(b)+"web_bot_auth_max_nonces 7;"),
			size:  helloSize(map[string]any{"allowed_hosts": a}, map[string]any{"allowed_hosts": b, "max_nonces": 7}),
		},
		{
			name:  "two sites with the same settings",
			sites: site("a.example", "observe", hostsDirective(a)) + site("b.example", "require", hostsDirective(a)),
		},
		{
			name:  "two sites, one of them off",
			sites: site("a.example", "observe", hostsDirective(a)) + site("b.example", "off", hostsDirective(b)),
		},
		{
			name:  "every setting",
			sites: site("a.example", "observe", hostsDirective(append(a, b...))+everySetting),
			size: helloSize(map[string]any{
				"allowed_hosts": append(a, b...), "fetch_timeout": 1_000_000, "max_directory_size": 65536, "ttl": 1_000_000_000,
				"min_ttl": 60_000_000_000, "max_ttl": 3_600_000_000_000, "negative_ttl": 86_400_000_000_000, "max_cache_entries": 1,
				"max_concurrent_fetches": 22, "max_validity": 9_223_372_036_854_000_000, "clock_skew": 5_000_000_000,
				"max_signatures": 333, "algorithms": []string{"ed25519", "ml-dsa-44"}, "max_nonces": 9_223_372_036_854_775_807,
			}),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			output, ok := configTest(t, "shipped", "http {\n"+tt.sites+"}")
			if tt.size == 0 {
				if !ok {
					t.Errorf("nginx -t refuses it:\n%s", output)
				}
				return
			}
			if ok {
				t.Fatal("nginx -t accepts it")
			}
			want := fmt.Sprintf(`the "web_bot_auth_*" settings of all sites need %d bytes together, and %d are allowed`, tt.size, maxHello)
			if line := refusal(t, output); !strings.HasSuffix(line, want) {
				t.Errorf("the refusal is\n%s\nwant %s\nat its end", line, want)
			}
		})
	}
}

const everySetting = `
web_bot_auth_fetch_timeout 1ms;
web_bot_auth_max_directory_size 64k;
web_bot_auth_ttl 1s;
web_bot_auth_min_ttl 1m;
web_bot_auth_max_ttl 1h;
web_bot_auth_negative_ttl 1d;
web_bot_auth_max_cache_entries 1;
web_bot_auth_max_concurrent_fetches 22;
web_bot_auth_max_validity 9223372036854ms;
web_bot_auth_clock_skew 5s;
web_bot_auth_max_signatures 333;
web_bot_auth_algorithms ed25519 ml-dsa-44;
web_bot_auth_max_nonces 9223372036854775807;
`

// TestProgramFile has the path of the variant missing for itself, because the
// parallel tests start after it.
func TestProgramFile(t *testing.T) {
	const program = built + "/missing"
	conf := siteConf("")
	check := func(want string) {
		t.Helper()
		output, ok := configTest(t, "missing", conf)
		if want == "" {
			if !ok {
				t.Errorf("nginx -t refuses the program:\n%s", output)
			}
			return
		}
		if ok {
			t.Fatalf("nginx -t accepts the program, want %s", want)
		}
		if line := refusal(t, output); !strings.HasSuffix(line, want) {
			t.Errorf("the refusal is\n%s\nwant %s\nat its end", line, want)
		}
	}
	prefix := `"web_bot_auth" needs the program "` + program + `", `
	check(prefix + "which cannot be found (2: No such file or directory)")

	t.Cleanup(func() { _ = os.Remove(program) })
	if err := os.Mkdir(program, 0o755); err != nil {
		t.Fatal(err)
	}
	check(prefix + "which is not a regular file")

	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	check(prefix + "which cannot be executed (13: Permission denied)")

	if err := os.Chmod(program, 0o755); err != nil {
		t.Fatal(err)
	}
	check("")

	// The master may execute it, but the user of the program may not.
	if err := os.Chmod(program, 0o700); err != nil {
		t.Fatal(err)
	}
	s := start(t, "missing", programConf)
	want := `aegis-verifier: cannot start "` + program + `", execve() failed (13: Permission denied)`
	s.wait("the failed start in the log", func() bool { return slices.Contains(s.programLines(), want) })
	s.page()
	s.reload()
	s.page()
}

const specConf = `
http {
    web_bot_auth observe;                                # every site

    server {
        %%HTTPS%%
        server_name example.com;
        web_bot_auth_identity_header Web-Bot-Auth-Agent;

        location / { proxy_pass http://127.0.0.1:8080; }
        location /api/ {
            web_bot_auth require;                        # stricter on this path
            proxy_pass http://127.0.0.1:8081;
        }
    }
    server {
        server_name internal.example;
        web_bot_auth off;                                # this site opts out
    }
}`

func TestAcceptedConfig(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		module string // shipped when empty
		conf   string
	}{
		{name: "example of the spec", conf: specConf},
		{name: "off in a server under observe in http", conf: "http { web_bot_auth observe; server { %%HTTP%% web_bot_auth off; } }"},
		{name: "off in a location of an off site", conf: "http { web_bot_auth enforce; server { %%HTTP%% web_bot_auth off; location / { web_bot_auth off; location /a { web_bot_auth off; } } } }"},
		{name: "observe, enforce, require", conf: siteConf("location / { web_bot_auth enforce; location /a { web_bot_auth require; } }")},
		{name: "observe, require", conf: siteConf("location / { location /a { web_bot_auth require; } }")},
		{name: "the same mode again", conf: siteConf("location / { web_bot_auth observe; location /a { web_bot_auth observe; } }")},
		{name: "server weaker than http", conf: "http { web_bot_auth require; server { %%HTTP%% server_name a.example; web_bot_auth observe; location / { web_bot_auth enforce; } } }"},
		{name: "blocks that inherit", conf: siteConf("location / { if ($arg_a) { return 204; } limit_except GET { deny all; } }")},
		{name: "identity header with other marks", conf: siteConf("web_bot_auth_identity_header X_Agent.Name;")},
		{name: "identity header in both levels", conf: "http { web_bot_auth_identity_header A; server { %%HTTP%% server_name a.example; web_bot_auth observe; web_bot_auth_identity_header B; } }"},
		{name: "every kind of trusted proxy", conf: siteConf("web_bot_auth_trusted_proxy 10.0.0.1 10.0.0.0/8; web_bot_auth_trusted_proxy ::1 fd00::/8 unix:;")},
		{name: "every setting", conf: siteConf(everySetting)},
		{name: "min_ttl equal to max_ttl", conf: siteConf("web_bot_auth_min_ttl 1h; web_bot_auth_max_ttl 60m;")},
		{name: "min_ttl equal to the default max_ttl", conf: siteConf("web_bot_auth_min_ttl 24h;")},
		{name: "max_ttl equal to the default min_ttl", conf: siteConf("web_bot_auth_max_ttl 1m;")},
		{name: "a server that mends the max_ttl of http", conf: "http { web_bot_auth_max_ttl 1s; server { %%HTTP%% server_name a.example; web_bot_auth observe; web_bot_auth_max_ttl 1h; } }"},
		{name: "min_ttl over max_ttl on an off site", conf: "http { server { %%HTTP%% web_bot_auth_min_ttl 2h; web_bot_auth_max_ttl 1h; } }"},
		{name: "a server with other algorithms than http", conf: "http { web_bot_auth_algorithms ed25519; server { %%HTTP%% server_name a.example; web_bot_auth observe; web_bot_auth_algorithms ed25519; } }"},
		{name: "no program and no directive", module: "missing", conf: "http { server { %%HTTP%% } }"},
		{name: "no program and only off", module: "missing", conf: "http { web_bot_auth observe; web_bot_auth_ttl 1h; server { %%HTTP%% web_bot_auth off; } }"},
		{name: "no program and no server", module: "missing", conf: "http { web_bot_auth observe; }"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			module := tt.module
			if module == "" {
				module = "shipped"
			}
			if output, ok := configTest(t, module, tt.conf); !ok || strings.Contains(output, "[warn]") {
				t.Errorf("accepted = %t, want true and no warning:\n%s", ok, output)
			}
		})
	}
}

func TestServerNameWarning(t *testing.T) {
	t.Parallel()
	const warning = `"web_bot_auth" can only verify requests for a "server_name" such as "example.com", and this server has none in `
	for _, tt := range []struct {
		names string
		mode  string
		warns bool
	}{
		{names: "", mode: "observe", warns: true},
		{names: `server_name "";`, mode: "observe", warns: true},
		{names: "server_name _;", mode: "require", warns: true},
		{names: `server_name _ ""; server_name _;`, mode: "enforce", warns: true},
		{names: "server_name _;", mode: "off"},
		{names: "server_name example.com;", mode: "observe"},
		{names: "server_name _ example.com;", mode: "observe"},
		{names: "server_name *.a.com;", mode: "observe"},
		{names: "server_name .a.com;", mode: "observe"},
		{names: "server_name ~^a;", mode: "observe"},
		{names: "server_name ~_;", mode: "observe"},
	} {
		t.Run(tt.mode+" "+tt.names, func(t *testing.T) {
			t.Parallel()
			output, ok := configTest(t, "shipped", "http {\n web_bot_auth "+tt.mode+";\n server {\n%%HTTP%%\n"+tt.names+"\n}\n}")
			if !ok {
				t.Fatalf("nginx -t refuses it:\n%s", output)
			}
			n := 0
			for line := range strings.Lines(output) {
				if strings.Contains(line, warning) && strings.HasSuffix(line, "nginx.conf:3\n") {
					n++
				}
			}
			want := 0
			if tt.warns {
				want = 1
			}
			if n != want || strings.Count(output, "[warn]") != want {
				t.Errorf("the output has the warning %d times, want %d and no other:\n%s", n, want, output)
			}
		})
	}
}

func TestIdentityHeaderWarning(t *testing.T) {
	t.Parallel()
	const (
		warning = `"web_bot_auth_identity_header" has no effect in a server where "web_bot_auth" is off, and the application behind it must not trust this header in `
		header  = "web_bot_auth_identity_header Web-Bot-Auth-Agent;"
	)
	for _, tt := range []struct {
		name string
		// The servers are in lines 3 and 6.
		http, first, second string
		lines               []int
	}{
		{name: "header in http, one server off", http: "web_bot_auth observe; " + header, second: "web_bot_auth off;", lines: []int{6}},
		{name: "header in http, both servers off", http: "web_bot_auth off; " + header, lines: []int{3, 6}},
		{name: "header in http, no web_bot_auth", http: header, lines: []int{3, 6}},
		{name: "header in the server that is off", http: "web_bot_auth observe;", first: "web_bot_auth off; " + header, lines: []int{3}},
		{name: "header in a server, no web_bot_auth", second: header, lines: []int{6}},
		{name: "header in both levels", http: header, first: header + " web_bot_auth off;", second: "web_bot_auth require;", lines: []int{3}},
		{name: "header in http, both servers on", http: "web_bot_auth observe; " + header, second: "web_bot_auth enforce;"},
		{name: "header only in the server that is on", first: "web_bot_auth observe; " + header, second: "web_bot_auth off;"},
		{name: "no header, one server off", http: "web_bot_auth observe;", second: "web_bot_auth off;"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			output, ok := configTest(t, "shipped", "http {\n "+tt.http+"\n server {\n%%HTTP%% server_name a.example; "+tt.first+"\n}\n server {\n%%HTTP%% server_name b.example; "+tt.second+"\n}\n}")
			if !ok {
				t.Fatalf("nginx -t refuses it:\n%s", output)
			}
			var lines []int
			for line := range strings.Lines(output) {
				_, place, found := strings.Cut(line, warning)
				if !found {
					continue
				}
				_, number, _ := strings.Cut(strings.TrimSpace(place), "nginx.conf:")
				n, err := strconv.Atoi(number)
				if err != nil {
					t.Errorf("the warning has no line in %q", line)
				}
				lines = append(lines, n)
			}
			if !slices.Equal(lines, tt.lines) || strings.Count(output, "[warn]") != len(tt.lines) {
				t.Errorf("the output has the warning for the lines %d, want %d and no other:\n%s", lines, tt.lines, output)
			}
		})
	}
}

func TestDefaultsMatchGo(t *testing.T) {
	t.Parallel()
	header, err := os.ReadFile("../ngx_http_web_bot_auth_module.h")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]time.Duration{
		"FETCH_TIMEOUT": wba.DefaultFetchTimeout,
		"MIN_TTL":       wba.DefaultMinTTL,
		"MAX_TTL":       wba.DefaultMaxTTL,
	} {
		m := regexp.MustCompile(`(?m)^#define NGX_HTTP_WBA_DEFAULT_` + name + ` +(\d+)$`).FindSubmatch(header)
		if m == nil {
			t.Errorf("the header has no default for %s", name)
			continue
		}
		if ms, _ := strconv.Atoi(string(m[1])); time.Duration(ms)*time.Millisecond != want {
			t.Errorf("the default for %s is %d ms, want %s", name, ms, want)
		}
	}
}
