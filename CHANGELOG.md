# Changelog

All notable changes to Aegis are documented in this file. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Aegis adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each entry is one line that ends with a link to the pull request that made the
change. To release, run `go run ./scripts/changelog <version>` from the
repository root in a pull request: it moves the entries under Unreleased into a
section for that version. Merging the pull request tags the release.

## [Unreleased]

### Added

### Changed

### Deprecated

### Fixed

## [0.4.1] - 2026-12-28

### Changed

- Versions up to v0.4.0 are now retracted, so Go warns about them and picks v0.4.1 or later when a build names no version. Aegis itself works as in v0.4.0. [#59](https://github.com/0x686921/aegis/pull/59)

## [0.4.0] - 2026-12-28

### Changed

- The module path is now `github.com/0x686921/aegis`, because the GitHub account has a new name. Build Caddy with `xcaddy build --with github.com/0x686921/aegis`; the old path works only for versions up to v0.3.3. [#57](https://github.com/0x686921/aegis/pull/57)

## [0.3.3] - 2026-12-27

### Changed

- A signature that has more than 128 parameters, or whose covered components read more than 64 KiB in total, no longer verifies. It gets `invalid` with reason `profile`, which `enforce` and `require` block with `403`. The agent has to cover fewer or shorter values, or send fewer parameters. [#49](https://github.com/0x686921/aegis/pull/49)

### Fixed

- Aegis now keeps at most 64 MiB of key directories in its cache, also when `max_cache_entries` allows more, and over that limit first drops `Signature-Agent` values whose downloads have only failed, then the largest key directories; it used to limit only their number, so key directories with many large keys could take gigabytes of memory. A dropped value is downloaded again when a signed request names it, also before the wait after a failed download has passed. [#49](https://github.com/0x686921/aegis/pull/49)
- Without `nonce_store`, Aegis now keeps a SHA-256 digest of each nonce together with the URL of its key directory, and each host name once; it used to keep the whole URL with every nonce, so nonces of agents with long URLs took more memory. Which requests get `replay` does not change. [#49](https://github.com/0x686921/aegis/pull/49)

## [0.3.2] - 2026-12-26

### Changed

- A signed request whose `Signature-Agent` holds a URL longer than 2048 bytes, or one whose host is longer than 253 bytes, now gets `invalid` with reason `malformed`, which `enforce` and `require` block with `400`; a longer URL used to verify. The agent has to name its key directory with a shorter URL. [#47](https://github.com/0x686921/aegis/pull/47)
- Aegis now ignores an RSA key with more than 8192 bits in a key directory, so a signature made with it gets `unverified` with reason `key_unknown`, which only `require` blocks, with a challenge; it used to verify where `algorithms` lists `rsa-pss-sha512`. The agent has to sign with a key of 2048 to 8192 bits. [#47](https://github.com/0x686921/aegis/pull/47)
- A `nonce_store` module now gets the SHA-256 digest of each nonce, always 64 lowercase hex characters; it used to get the nonce as the agent sent it. Neither version recognises the nonces that the other recorded in a shared store, so both while instances of both versions run and after every instance is upgraded, a replay of a request that the other version verified gets `verified` once, until that signature's `expires` plus `clock_skew`. [#47](https://github.com/0x686921/aegis/pull/47)
- When Aegis remembers `max_nonces` nonces, each new one now makes it forget the soonest-expiring nonce of the host with the most nonces, counting all key directory URLs on one host name together, whatever their port; it used to count each URL on its own. Agents on one host now share that count. [#47](https://github.com/0x686921/aegis/pull/47)
- A signed request now waits at most `fetch_timeout` for the lookup of its key directory to start when too many others are running; it used to wait without a limit. When that time runs out, an agent whose cached key directory is stale is checked against that directory, and a new agent gets `unverified` with reason `discovery_failed`, which only `require` blocks, with a challenge. A request from an agent whose host `allowed_hosts` refuses, or whose lookup waits after a failed download, now gets its answer at once, also while too many lookups are running. [#47](https://github.com/0x686921/aegis/pull/47)
- One host name, whatever the port, now gets at most a quarter of `max_concurrent_fetches`, rounded down, and at least one, so 16 lookups at once by default; it used to get all of them. Further lookups on that host wait, and those on other hosts can go ahead. Raise `max_concurrent_fetches` if many agents share one host. [#47](https://github.com/0x686921/aegis/pull/47)

### Fixed

- Aegis now keeps only the key material of a key directory in its cache; it used to keep every other member of each key too, such as a certificate chain in `x5c`, which took memory for nothing. [#47](https://github.com/0x686921/aegis/pull/47)
- Aegis now keeps at most 256 bytes of the error message of a failed key directory download, and no longer keeps the errors about single keys that it ignored in a directory; it used to keep both in full, which took memory for nothing. [#47](https://github.com/0x686921/aegis/pull/47)
- Aegis now ignores an `ETag` or `Last-Modified` longer than 256 bytes in the response with a key directory; it used to keep it and send it back. A server that sends only such values gets no conditional request, so it has to send the whole directory again once that is stale. [#47](https://github.com/0x686921/aegis/pull/47)
- When the key directory cache is full, Aegis now first drops a `Signature-Agent` value whose downloads have only failed; it could drop a stale key directory instead, and an agent whose server was down at that moment then got `unverified` with reason `discovery_failed` instead of `verified`. [#47](https://github.com/0x686921/aegis/pull/47)
- Aegis now closes the connection to a key directory server after each download; it used to keep it open for up to 90 seconds. [#47](https://github.com/0x686921/aegis/pull/47)
- Aegis no longer connects to addresses in `fec0::/10`, the deprecated site-local range, or in `2001::/32`, the Teredo range, to download a key directory; an agent whose key directory is only there now gets `unverified` with reason `discovery_failed`. [#47](https://github.com/0x686921/aegis/pull/47)
- `identity_header` now also removes client copies whose names have any other punctuation in place of its own, such as `Web~Bot~Auth~Agent` for `Web-Bot-Auth-Agent`, which some CGI servers read as the same header; it used to remove only those with `-`, `_` or `.`. [#47](https://github.com/0x686921/aegis/pull/47)
- A verified request whose `Connection` header names the `identity_header` now reaches the app with that header; `reverse_proxy` used to remove it. Aegis removes the name from `Connection` after the signature check and leaves its other options as sent. [#47](https://github.com/0x686921/aegis/pull/47)

## [0.3.1] - 2026-12-23

### Added

- The documentation is a site at `https://0x686921.github.io/aegis/`, with a Markdown version of every page and an `llms.txt` index for AI agents; the README keeps the install steps and the minimal Caddyfile. [#36](https://github.com/0x686921/aegis/pull/36)

### Changed

- A request sent with characters outside ASCII unencoded in its query, such as `?q=café`, now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`, when its signature covers `@query`, `@target-uri` or `@request-target`; it used to verify. The agent has to percent-encode the query and sign it as sent. [#40](https://github.com/0x686921/aegis/pull/40)
- Signatures are now checked with version 0.7.1 of the `httpsign` library instead of 0.6.1, which follows RFC 9421 more closely. If the access log shows `bad_signature` for an agent that verified before, the other entries of this version say what that agent has to change. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers `@authority` now verifies only when the agent signed the host in lowercase and without an empty or default port, `443` for `https` and `80` for `http`; for a request with `Host: EXAMPLE.com`, `Host: example.com:443` or `Host: example.com:`, an agent that signs that value as sent used to verify and now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`, and one that signs `example.com` used to get that and now verifies. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers `@request-target` now verifies for a path with percent-encoding when the agent signed the path as sent, such as `/a%20b`, which used to get `invalid` with reason `bad_signature`; an agent that signs the decoded path, such as `/a b`, or only the path of a request sent with the full URL in its request line, used to verify and now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`. The agent has to sign the request target exactly as it sends it. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers `@path` for a request sent with characters such as `{` or `|` unencoded in the path now verifies when the agent signed the path as sent, which used to get `invalid` with reason `bad_signature`; an agent that sends `/a{b` and signs `/a%7Bb` used to verify and now gets that, which `enforce` and `require` block with `403`. [#40](https://github.com/0x686921/aegis/pull/40)
- A request sent with characters outside ASCII unencoded in its path, when its signature covers `@path` or `@request-target`, or in the value of a header its signature covers, now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`; it used to verify. The agent has to encode the path or leave the header out of the signature. [#40](https://github.com/0x686921/aegis/pull/40)
- A request sent with characters that a URL has to percent-encode, such as `{`, `|`, `#` or characters outside ASCII, unencoded in its path now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`, when its signature covers `@target-uri`; it used to verify when the agent signed the path encoded, such as `/a%7Bb` for a request sent to `/a{b`. The agent has to percent-encode the path and sign it as sent. [#41](https://github.com/0x686921/aegis/pull/41)
- A signature that covers a query parameter with `"@query-param"` now verifies when the agent signed `*` as `*` and `~` as `%7E`, which used to get `invalid` with reason `bad_signature`; an agent that signs `*` as `%2A`, `~` as `~` or bytes that are not UTF-8 as sent, or covers a parameter whose name occurs twice in the query, used to verify and now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers a header with the `sf` parameter, such as `"content-digest";sf`, now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`; it used to verify when the header was a dictionary. The agent has to cover the header without `sf`. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers one member of a dictionary header, as `"x";key="a"`, now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`, when a quoted string in that member is split over two header lines; it used to verify. The agent has to send the string on one line. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature on a request whose query holds `;` or an invalid percent-encoding such as `%zz` now verifies; it used to get `invalid` with reason `bad_signature` whatever it covered. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers more than 64 components now gets `invalid` with reason `profile`, which `enforce` and `require` block with `403`; it used to verify. The agent has to cover fewer components. [#40](https://github.com/0x686921/aegis/pull/40)

### Fixed

- A signature that covers `@request-target` for `/files/a/b`, `/a?b=1` or `/a` no longer verifies for a request sent to `/files/a%2Fb`, `/a%3Fb=1` or `/a?`; such a request now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers `@path` for `/a%23b/c` no longer verifies for a request sent to `/a#b%2Fc`; such a request now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`. [#40](https://github.com/0x686921/aegis/pull/40)
- A signature that covers `@target-uri` for `https://example.com/a%23b/c` no longer verifies for a request sent to `/a#b%2Fc`; such a request now gets `invalid` with reason `bad_signature`, which `enforce` and `require` block with `403`. [#41](https://github.com/0x686921/aegis/pull/41)

## [0.3.0] - 2026-12-22

### Added

- A `Signature-Agent` value with a path is the URL of a JWK Set, as `draft-ietf-webbotauth-httpsig-protocol-01` defines it: Aegis downloads it as sent, with any media type and with `kid` ignored, and `{web_bot_auth.agent}` is that URL without its query; such values used to get `unverified` with reason `key_unknown`. [#26](https://github.com/0x686921/aegis/pull/26)
- A dictionary `Signature-Agent` member that names only an origin falls back to the origin itself when the origin's well-known key directory answers `404` or `410`; it used to get `unverified` with reason `discovery_failed`. [#26](https://github.com/0x686921/aegis/pull/26)
- A `Signature-Agent` value with an uppercase host, a `:443` port or, on an origin, a query now verifies, with the host lowercased and `:443` dropped in `{web_bot_auth.agent}`; it used to get `unverified` with reason `key_unknown`. [#26](https://github.com/0x686921/aegis/pull/26)
- A signature that covers two `Signature-Agent` members is attributed to the one named like its label; it used to get `invalid` with reason `profile`. [#26](https://github.com/0x686921/aegis/pull/26)
- A bare `"signature-agent"` component verifies when the header holds one member without a parameter; it used to get `invalid` with reason `profile`. [#26](https://github.com/0x686921/aegis/pull/26)
- Signatures with `alg="ml-dsa-44"` verify against ML-DSA-44 keys, published as JWKs with `"kty":"AKP"` and `"alg":"ML-DSA-44"`; such signatures used to get `unverified` with reason `key_unknown`. [#27](https://github.com/0x686921/aegis/pull/27)
- `algorithms` setting: the signature algorithms accepted, most preferred first, from `ml-dsa-44`, `ed25519`, `rsa-pss-sha512`, `ecdsa-p256-sha256` and `ecdsa-p384-sha384`; the default is `ml-dsa-44 ed25519`, as in Cloudflare's `web-bot-auth` crate 0.9.0. Directives with different `algorithms` still share key directories and nonces, but can check different signatures of the same request, so a replay sent to one of them can be checked by a signature whose nonce was never remembered. [#28](https://github.com/0x686921/aegis/pull/28)
- A signature without an `alg` parameter verifies with its key's algorithm; it used to get `invalid` with reason `bad_signature`. [#28](https://github.com/0x686921/aegis/pull/28)

### Changed

- `allowed_hosts` now admits a key directory at any URL on a listed host, because draft -01 lets an agent name any URL as its key directory; it used to admit only the host's well-known key directory. A setup that relies on `allowed_hosts` to let only some agents in, `require` included, has to match the full `{web_bot_auth.agent}` of each agent in routes instead. [#26](https://github.com/0x686921/aegis/pull/26)
- A request whose signature does not cover its `Signature-Agent` header now gets `invalid` with reason `profile`, which `enforce` and `require` block with `403`; it used to get `unverified` with reason `key_unknown`. The agent has to cover `signature-agent` in its signature or leave the header out. [#26](https://github.com/0x686921/aegis/pull/26)
- A `Signature-Agent` member with any parameter, `;type=directory` included, is now ignored as draft -01 requires, so a request whose signature covers it gets `unverified` with reason `key_unknown`, which `require` blocks; a member with `;type=directory` or an unknown parameter used to verify. The agent has to send the member without parameters. [#26](https://github.com/0x686921/aegis/pull/26)
- A `Signature-Agent` header that is empty, has a member that is not a String, has a member without a parameter that is not an `https` URL with a host, or puts a parameter on the single-string form now gets `invalid` with reason `malformed`, which `enforce` and `require` block with `400`; it used to get `unverified` with `key_unknown`, `invalid` with `profile`, or for a parameter on the single string, `verified`. The agent has to fix the header. [#26](https://github.com/0x686921/aegis/pull/26)
- The single-string `Signature-Agent` covered as `"signature-agent";key=...` now gets `unverified` with reason `key_unknown` instead of `invalid` with `profile`, so `enforce` no longer blocks it. [#26](https://github.com/0x686921/aegis/pull/26)
- The single-string `Signature-Agent` sent on several header lines and covered as `"signature-agent"` now gets `invalid` with reason `profile` instead of `malformed`, blocked with `403` instead of `400`. [#26](https://github.com/0x686921/aegis/pull/26)
- A signature that gets `profile` for its `Signature-Agent` coverage, such as a header it does not cover or a covered member the header does not have, and is also expired, not yet valid or valid for too long, now gets reason `profile` instead of `expired`, `not_yet_valid` or `validity_too_long`, because the coverage is checked first, as in Cloudflare's crate. [#26](https://github.com/0x686921/aegis/pull/26)
- Aegis checks signatures with its own code in `internal/wba`, copied from samesame v1.0.0 and changed as the other entries of this version say, instead of importing samesame. [#24](https://github.com/0x686921/aegis/pull/24)
- A request that repeats a signature label in `Signature-Input` or `Signature`, on one line or across lines, or whose signature covers the same component twice, now gets `invalid` with reason `malformed`, so `enforce` and `require` block it with `400`; Aegis used to check only the last instance of a repeated label and accepted a repeated component. If the access log shows `malformed` for an agent that verified before, that agent has to fix its signatures. [#25](https://github.com/0x686921/aegis/pull/25)
- Signatures made with RSA-PSS or ECDSA keys no longer verify by default: they get `unverified` with reason `unsupported_algorithm`, which `require` blocks with a challenge. To keep accepting them, list their algorithm in `algorithms`, for example `algorithms ml-dsa-44 ed25519 rsa-pss-sha512`. [#28](https://github.com/0x686921/aegis/pull/28)
- A request with several Web Bot Auth signatures is no longer `verified` by whichever signature passes: Aegis checks the one whose `alg` comes first in `algorithms` and gives the request its outcome, and a request whose signatures cannot be told apart, because one of them has no `alg` or two share the best algorithm, gets `invalid` with reason `ambiguous`, which `enforce` and `require` block with `403`. If the access log shows `ambiguous` for an agent, that agent has to give each of its signatures an `alg` of its own. [#28](https://github.com/0x686921/aegis/pull/28)
- New reason codes `ambiguous` and `unsupported_algorithm`. Routes and log filters that match on `{web_bot_auth.reason}` have to know the new codes. [#28](https://github.com/0x686921/aegis/pull/28)
- A signature whose `alg` names no algorithm Aegis verifies, such as `hmac-sha256`, an unknown name or an empty string, now gets `unverified` with `unsupported_algorithm` instead of `invalid` with `bad_signature`, so `enforce` no longer blocks it. [#28](https://github.com/0x686921/aegis/pull/28)
- A signature whose `alg` names an algorithm in `algorithms` other than its key's, when its key's algorithm is also in `algorithms`, now gets `invalid` with reason `profile` instead of `bad_signature`. [#28](https://github.com/0x686921/aegis/pull/28)
- A signature that covers `@authority` or `@target-uri` only with a parameter, such as `"@authority";req`, now gets `invalid` with reason `profile` instead of `bad_signature`, and one that covers another signature as `"signature";key="x"` without also covering `"signature-input";key="x"` and every component of `x` now gets `invalid` with reason `profile` where it used to verify. The agent has to cover those components. [#28](https://github.com/0x686921/aegis/pull/28)

## [0.2.0] - 2026-11-23

### Added

- Each request's entry in Caddy's access log carries a `web_bot_auth` object with `outcome`, `signed`, `reason`, `agent`, `keyid` and `label`, also when the client breaks off the response, which drops the fields that `log_append` adds; read `web_bot_auth.*` instead of the README's former `wba_*` fields and delete their `log_append` lines. [#8](https://github.com/0x686921/aegis/pull/8)
- `nonce_store` keeps the nonces in a module of the new `http.web_bot_auth.nonce_stores` namespace, which several Caddy instances can share, so a replay gets `replay` on any of them; `nonce_store_timeout`, `250ms` by default, limits each check, and while the store fails, correctly signed requests with a nonce get `unverified` with reason `nonce_store`. [#12](https://github.com/0x686921/aegis/pull/12)

### Fixed

- The README's plain-HTTP front server setups and `examples/front-server.caddyfile` set `trusted_proxies_strict` beside `trusted_proxies`, and the nginx and HAProxy setups add the client's address at the end of `X-Forwarded-For`, so Caddy's client IP is no longer an address the client chooses. [#8](https://github.com/0x686921/aegis/pull/8)

## [0.1.1] - 2026-10-27

### Changed

- Aegis needs Caddy v2.11.4 or later, down from v2.11.7, so that caddyserver.com can list it; its package scanner rejects Caddy v2.11.5 and later. [#6](https://github.com/0x686921/aegis/pull/6)

## [0.1.0] - 2026-10-25

### Added

- `web_bot_auth` directive: checks the Web Bot Auth signature of each request and writes the outcome to `{web_bot_auth.outcome}`. [#1](https://github.com/0x686921/aegis/pull/1)
- Placeholders `{web_bot_auth.signed}`, `{web_bot_auth.reason}`, `{web_bot_auth.agent}`, `{web_bot_auth.keyid}` and `{web_bot_auth.label}`. [#1](https://github.com/0x686921/aegis/pull/1)
- The `debug` log line of each signed request carries the outcome, reason, agent, key ID, label, signed flag and remote IP. [#1](https://github.com/0x686921/aegis/pull/1)
- `web_bot_auth` checks signatures against the method and URL the request arrived with, so `method`, `rewrite`, `uri`, `try_files` and `handle_path` do not break them. [#1](https://github.com/0x686921/aegis/pull/1)
- Optional settings for key discovery and signature checks, passed to samesame: `allowed_hosts`, `fetch_timeout`, `max_directory_size`, `ttl`, `min_ttl`, `max_ttl`, `negative_ttl`, `max_cache_entries`, `max_concurrent_fetches`, `max_validity`, `clock_skew` and `max_signatures`. [#1](https://github.com/0x686921/aegis/pull/1)
- `mode` setting: `observe`, the default, never blocks; `enforce` blocks invalid requests with the status code samesame suggests; `require` also blocks unverified requests with a `403` and an `Accept-Signature` challenge. [#1](https://github.com/0x686921/aegis/pull/1)
- Replay protection, always on: a request whose signature repeats the nonce of a verified signature from the same agent gets `invalid` with reason `replay`; the `max_nonces` setting sets how many nonces are remembered. [#1](https://github.com/0x686921/aegis/pull/1)
- `identity_header` setting: names a request header that `web_bot_auth` removes from every request it handles and, on a verified request, sets to the agent's key directory URL, so the app behind Caddy knows which agent sent the request and no client can fake it. [#1](https://github.com/0x686921/aegis/pull/1)
- Signatures verify behind a front server that ends TLS and sends plain HTTP, when Caddy's `trusted_proxies` holds it: `web_bot_auth` then takes the scheme from `X-Forwarded-Proto`, and the first `insecure_transport` outcome after each config load logs a warning that names the fix. [#1](https://github.com/0x686921/aegis/pull/1)
- `web_bot_auth` directives with the same key discovery settings share their downloaded key directories, and those with the same `max_nonces` share their nonces, also across config reloads, where an absent setting counts as different from one set to samesame's default: a reload that keeps those settings makes no agent wait for a download, and a replay gets `replay` at each directive that shares the nonces. [#1](https://github.com/0x686921/aegis/pull/1)
- Example Caddyfiles in `examples/`: `observe` with routing to Anubis, `enforce`, `require` on an API path only, and Caddy behind a front server. [#1](https://github.com/0x686921/aegis/pull/1)
- A lookup of an agent whose key directory has not been downloaded waits for one of `max_concurrent_fetches` slots only while a request waits for it, so signed requests that name new agents and then disconnect cannot pile up waiting key directory downloads until Caddy runs out of memory. [#1](https://github.com/0x686921/aegis/pull/1)
- The README's minimal Caddyfile routes on one agent's `{web_bot_auth.agent}` instead of the `verified` outcome alone, which anyone who serves a key directory over HTTPS can get. [#1](https://github.com/0x686921/aegis/pull/1)
- `identity_header` also removes client copies whose names differ only in case, `-`, `_` or `.`, which CGI apps, such as a PHP app behind `php_fastcgi`, read as the same header. [#1](https://github.com/0x686921/aegis/pull/1)
- The README's minimal Caddyfile passes the client's IP to Anubis in `X-Real-IP`, as Anubis's Caddy docs show; without it, Anubis by default answers requests from clients on private, loopback or CGNAT addresses with an error. [#1](https://github.com/0x686921/aegis/pull/1)
