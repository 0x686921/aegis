---
title: "Signatures and algorithms"
description: "The algorithms setting, and which signature Aegis checks when a request carries several."
weight: 80
params:
  group: "Reference"
---

`algorithms` lists the signature algorithms Aegis accepts, most preferred
first. The names are `ml-dsa-44`, `ed25519`, `rsa-pss-sha512`,
`ecdsa-p256-sha256` and `ecdsa-p384-sha384`, and the default is
`ml-dsa-44 ed25519`, the default of Cloudflare's `web-bot-auth` crate 0.9.0.
An agent that signs with RSA-PSS or ECDSA verifies only where its algorithm is
listed:

```caddyfile
web_bot_auth {
	algorithms ml-dsa-44 ed25519 rsa-pss-sha512
}
```

An RSA key must have 2048 to 8192 bits. Aegis ignores any other RSA key in a
key directory.

A request can carry several Web Bot Auth signatures, for example an ML-DSA-44
and an Ed25519 one from an agent that moves to ML-DSA-44. Aegis checks
exactly one of them, chosen as the crate chooses, and the request gets that
signature's outcome:

- A signature whose `alg` parameter names an algorithm that `algorithms` does not list is left out.
- When one signature is left, Aegis checks it, with or without `alg`.
- When several are left, Aegis checks the one whose `alg` comes first in `algorithms`. If any of them has no `alg`, or two share that first algorithm, the request gets `invalid` with reason `ambiguous`, which `enforce` and `require` block with `403`.
- When none is left, the request gets `unverified` with reason `unsupported_algorithm`, which only `require` blocks, with a challenge.

`max_signatures` counts the signatures before one is chosen. The others are
never checked, so one that is broken in itself, such as one that covers a
component twice, does not change the outcome. Problems in the signature
headers as a whole still make the request `malformed`, whichever signature
they are in: headers that do not parse, a label repeated in `Signature-Input`
or `Signature`, a label missing from `Signature`, and an `alg` or `keyid`
that is not a String.

`alg` is optional: without it, the key's algorithm decides. A signature whose
`alg` differs from its key's algorithm gets `invalid` with reason `profile`.
A signature whose key's algorithm `algorithms` does not list gets
`unverified` with reason `unsupported_algorithm`.

The checked signature must cover `"@authority"` or `"@target-uri"` without
parameters. A signature that covers another one, as `"signature";key="x"`,
must also cover `"signature-input";key="x"` and every component that `x`
covers. Otherwise it gets `invalid` with reason `profile`. A signature also
gets `invalid` with reason `profile` when it:

- covers more than 64 components,
- has more than 128 parameters, its own and those of its components together, or
- covers components that read more than 64 KiB in total.

For the 64 KiB, Aegis adds up what the components read:

- A header counts in full for each component that names it, also when `key` picks one member. Each header line adds two bytes, and with `bs` it counts in its longer base64 form.
- `"@query-param"` counts the whole query once, however many different parameters the signature covers. When it covers one parameter several times, the query counts that many times.
- `"@method"` counts the method and `"@authority"` the host. Every other name that starts with `@`, such as `"@path"`, counts the method, the host and the whole URL each time.

Each byte of the host counts as three. For `"@query-param"`, the query counts
in its longest percent-encoded form, up to nine bytes for a byte.
