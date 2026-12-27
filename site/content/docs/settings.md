---
title: "Settings"
description: "Every web_bot_auth setting with its default, and how key directories are downloaded and cached."
weight: 110
params:
  group: "Reference"
---

Every setting is optional. `mode` is described in [Modes](../modes/),
`identity_header` in [Identity header](../identity-header/), and `nonce_store`
and `nonce_store_timeout` in [Shared nonce store](../shared-nonce-store/).
`nonce_store_timeout` is applied by Aegis, with a default of its own, `250ms`,
and `algorithms`, described in
[Signatures and algorithms](../signatures-and-algorithms/), has a default of its
own too, `ml-dsa-44 ed25519`. The others go to the code that checks the
signatures, which Aegis copied from
[samesame](https://github.com/TecharoHQ/samesame) v1.0.0 together with its
defaults, and an absent one keeps the default in the table below.

```caddyfile
web_bot_auth {
	mode                   observe|enforce|require
	identity_header        <name>
	allowed_hosts          <host...>
	fetch_timeout          <duration>
	max_directory_size     <size>
	ttl                    <duration>
	min_ttl                <duration>
	max_ttl                <duration>
	negative_ttl           <duration>
	max_cache_entries      <n>
	max_concurrent_fetches <n>
	max_validity           <duration>
	clock_skew             <duration>
	max_signatures         <n>
	algorithms             <name...>
	max_nonces             <n>
	nonce_store            <name> { ... }
	nonce_store_timeout    <duration>
}
```

| Setting | What it sets | Default |
|---|---|---|
| `allowed_hosts` | the only hosts that key directories are downloaded from, at any URL on them | any host |
| `fetch_timeout` | how long one key directory download may take, and how long a request waits for the lookup of its key directory to start | `5s` |
| `max_directory_size` | the largest key directory accepted, after decompression | `64KiB`; Aegis also accepts at most 32 keys |
| `ttl` | how long a downloaded key directory stays fresh when its response sets no cache lifetime | `1h`; a response with `no-store` or `no-cache` stays fresh for `min_ttl` |
| `min_ttl`, `max_ttl` | the shortest and longest time a downloaded key directory stays fresh, whatever its response or `ttl` says | `1m`, `24h` |
| `negative_ttl` | the base of the wait after a failed download before the next one | `30s`: the first failure waits 15s to 30s, each further failure doubles the wait, a `Retry-After` raises it, and it never exceeds 5m |
| `max_cache_entries` | the most key directories cached at once, counting those whose download failed; Aegis also keeps at most 64 MiB of them | `10000` |
| `max_concurrent_fetches` | the most key directory downloads in flight at once, across all agents; one host name, whatever the port, gets at most a quarter of them, rounded down, and at least one | `64`, so `16` per host name |
| `max_validity` | the longest time from `created` to `expires` accepted in a signature | `24h` |
| `clock_skew` | the tolerance applied to `created` and `expires` | `1m` |
| `max_signatures` | the most signatures one request may carry; a request with more gets `invalid` | `4` |
| `algorithms` | the signature algorithms accepted, most preferred first; see [Signatures and algorithms](../signatures-and-algorithms/) | `ml-dsa-44 ed25519`, set by Aegis |
| `max_nonces` | the most nonces remembered at once to detect replays, across all agents | `65536` |
| `nonce_store` | the module that keeps the nonces in place of this instance's memory; see [Shared nonce store](../shared-nonce-store/) | memory |
| `nonce_store_timeout` | how long one `nonce_store` check may take; needs `nonce_store` | `250ms`, set by Aegis |

Durations take Caddy's units, such as `30s`, `1h` or `2d`, and sizes take
units such as `64KiB` or `1MB`. Zero and negative values fail config load, and
so does a `min_ttl` greater than `max_ttl`, where an absent one counts as
its default, and an `algorithms` that is empty or has a name it does
not know or names twice. In JSON config, the settings are fields of the
`web_bot_auth` handler with the same names; `max_directory_size` is in bytes,
`algorithms` is a list of strings, and `nonce_store` is an object that names the module in `store`, next to the
module's own settings: `"nonce_store": {"store": "<name>", ...}`.

A stale key directory is downloaded again when a signed request names it.
While those downloads fail or cannot start, Aegis keeps using the stale
directory, so `max_ttl` does not limit how long a key keeps verifying.

Aegis remembers up to `max_cache_entries` agents, or fewer when they reach the
64 MiB limit described below, and a signed request that
names one whose key directory is fresh, or one that waits after a failed
download, is answered from the cache. A request that needs a download, such as
one that names a new agent or one whose key directory is stale, waits while
`max_concurrent_fetches` lookups are running, or while the lookups on the same
host name use up its quarter of that number. Requests that name the same agent
share one lookup.

In each `web_bot_auth` that checks it, a request waits at most `fetch_timeout`
for its lookup to start. When that time runs out, a request from an agent with a
stale key directory is checked against that directory, and one from an agent
without a cached key directory, such as a new agent, gets `unverified` with
reason `discovery_failed`. Once the lookup has started, the request waits for
its result, which takes at most `fetch_timeout` for each download. A request
also stops waiting when its client disconnects, and a lookup that no request
waits for any more is dropped before it starts. A started lookup counts until
it is answered, also once no request waits for it.

With a `max_concurrent_fetches` of 2 or more, the quarter per host name keeps
one slow host from holding up the lookups on other hosts. Lookups on many hosts
can still fill all of `max_concurrent_fetches`, and other requests that need a
download then wait as described above.

All `web_bot_auth` directives with the same key discovery settings, in any
site, share one cache of downloaded key directories. Those settings are
`allowed_hosts`, `fetch_timeout`, `max_directory_size`, `ttl`, `min_ttl`,
`max_ttl`, `negative_ttl`, `max_cache_entries` and `max_concurrent_fetches`.
`algorithms` is not one of them and does not keep directives from sharing
nonces either. An agent's key directory is then downloaded once for all of them, and
`max_cache_entries` and `max_concurrent_fetches` limit them together. A config
reload keeps the cache when a directive of the new config has the same
settings, so the reload makes no agent wait for a new download. Settings are
the same only when written the same: an absent setting differs from one set to
its default, so a directive without `fetch_timeout` and one with
`fetch_timeout 5s` use separate caches, and a reload that adds
`fetch_timeout 5s` starts a new cache.

Discovery is open by default: Aegis downloads the key directory of any agent
that signs a request. Aegis downloads only over HTTPS, follows no
redirects, and connects only to public addresses; no setting changes that.
Anyone who serves a key directory from a public HTTPS host can therefore sign
requests that get `verified`. To trust only some agents, match the full
`{web_bot_auth.agent}` in routes.

Each distinct key URL that agents name costs a download. Aegis caches each
`Signature-Agent` value it has looked up as an entry of its own, so the same
value is downloaded again only once its key directory goes stale or, after a
failure, once the wait that `negative_ttl` sets has passed, and two values
that differ in path or query are downloaded separately. A value that names
only an origin can cost two downloads, of the well-known URL and then of the
origin itself, and its well-known URL is downloaded once for each query such a
value carries. One host can therefore receive as many downloads as distinct
URLs are named on it. In all, at most `max_concurrent_fetches` downloads run
at once and at most `max_cache_entries` values are cached; when the cache is
full, each new value pushes out another, preferring one whose downloads have
only failed, then one that is stale and not waiting after a failure. Each
cache also holds at most 64 MiB, by an estimate of what each key directory takes
in memory. Caddy's memory can grow by more than twice that, because Go frees
memory with a delay. When the cache goes over the limit, Aegis first drops values
whose downloads have only failed, then the largest key directories, so agents
with many or large keys push out each other. An
agent with one Ed25519 key counts as about 2 KiB, and one with 32 ML-DSA-44 keys
as about 185 KiB. No setting changes this limit. A value dropped from a full
cache is downloaded again when a signed request names it, also before the wait
after a failure has passed.
`allowed_hosts` is the setting that limits which hosts Aegis contacts.

`allowed_hosts` limits discovery to the listed hosts. A correctly signed
request from an agent on any other host gets `unverified` with reason
`discovery_failed`, and Aegis never contacts that host. On a listed host, a
key directory at any URL counts, because an agent may name any URL as its key
directory, also a path where the host's users publish files: `allowed_hosts
chatgpt.com` admits more than ChatGPT's agent. To pin an agent, match its full
`{web_bot_auth.agent}` in routes. That value has no query, so key directories
on one host and path that differ only in the query have the same value, and a
match admits all of them. Write each host of the agent's
`Signature-Agent` value in lowercase, with the port only when it is not 443.

```caddyfile
web_bot_auth {
	allowed_hosts chatgpt.com
}
```
