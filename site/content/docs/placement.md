---
title: "Placement"
description: "Where web_bot_auth runs among Caddy's directives, and what that means for signed methods, URLs, headers and bodies."
weight: 50
params:
  group: "Reference"
---

`web_bot_auth` checks each signature against the method and URL the request
arrived with, so `method`, `rewrite`, `uri`, `try_files` and `handle_path` do
not break signatures, even when they run first.

Headers are checked as they are when `web_bot_auth` runs, so a directive that
changes a header the signature covers before then breaks the signature. For
example, `request_header` setting `Host` makes the outcome `invalid`.

`web_bot_auth` never checks the request body, so `verified` says nothing about
it. An app that relies on the body has to check that the signature named by
`{web_bot_auth.label}` covers `content-digest` in `Signature-Input`, and that
the digest matches the body. Pass that [placeholder](../placeholders/) to the
app with `header_up Web-Bot-Auth-Label {web_bot_auth.label}` in
`reverse_proxy`, which replaces a value that the client sends. A signature that
covers a trailer field gets `invalid` with reason `bad_signature`.

In Caddy's default directive order, `web_bot_auth` runs before `method`, so
before `rewrite`, `uri`, `try_files`, `request_header` and `handle_path`.
Inside a `route` block, directives run in the order they are written, so put
`web_bot_auth` first there.
