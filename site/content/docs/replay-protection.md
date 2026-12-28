---
title: "Replay protection"
description: "How web_bot_auth detects a replayed signature by its nonce, and what to set."
weight: 120
params:
  group: "Operations"
---

A signature stays valid until its `expires` time, so anyone with a copy of a
signed request can send it again: a replay. A nonce is a random value that the
agent puts into one signature only. When a signature with a nonce verifies,
`web_bot_auth` remembers the nonce. A later request whose signature is correct
but has a nonce that `web_bot_auth` remembers for the same agent gets `invalid`
with reason `replay`, which `enforce` and `require` block with a `429`. Replay
protection is always on.

The nonces are kept in memory by default, which supports one Caddy instance.
**With several instances, such as behind a load balancer, use `nonce_store`**
([Shared nonce store](../shared-nonce-store/)). Aegis cannot see other
instances, so it loads a config without `nonce_store` and does not warn.

`verified` says which agent signed a request, not that the request is new.
Where a request must take effect only once, such as an order, the app has to
make sure of that itself.

All `web_bot_auth` directives without `nonce_store` and with the same
`max_nonces`, in any site, share the nonces they remember. Every route needs
one: a site-wide `web_bot_auth`, or one in each `handle` block, as in the
`require` example under [Modes](../modes/). The directive on `/feed/` there also
knows the nonces remembered on the other paths, and `require` blocks a later
request that repeats one of them. A request that several directives check, such
as a site-wide `web_bot_auth` and one inside a `handle` block, is not a replay
of itself: each of them can verify it.

`max_nonces` sets how many nonces the directives with that value remember at
once, together and across all agents. A nonce counts until the `expires` of its
signature plus `clock_skew`. `max_validity`, `24h` by default, limits how far
away that is. Set `max_nonces` well above the number of signed requests that
you expect in that time: for 1,000 an hour and the default `max_validity`, well
above 24,000. The default is `65536`.

A config reload keeps the nonces in memory when a directive of the new config
has the same `max_nonces`. An absent `max_nonces` counts as a value of its own,
different from `max_nonces 65536`, the default.

What to set:

- `nonce_store`: with several Caddy instances side by side, use the same store on all of them. In a chain of instances, each tier needs its own, as [Shared nonce store](../shared-nonce-store/) says. Within one instance, use the same store in all `web_bot_auth` directives, or none in any of them.
- `max_nonces`: without `nonce_store`, use the same value in all directives, or leave it out of all of them. Keep it as it is across config reloads unless it is too small.
- `clock_skew`: use the same value in all directives, and on all instances that share a store.
- `algorithms`: use the same list in the same order in all directives, and on all instances that share a store.
