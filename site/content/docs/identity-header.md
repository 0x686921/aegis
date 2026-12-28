---
title: "Identity header"
description: "The identity_header setting, a request header that tells the app which agent sent each verified request."
weight: 100
params:
  group: "Reference"
---

`identity_header` names a request header that tells the app behind Caddy
which agent sent each verified request:

```caddyfile
web_bot_auth {
	identity_header Web-Bot-Auth-Agent
}
```

On a `verified` request, the header holds the full URL of the agent's key
directory, the value of `{web_bot_auth.agent}`.

`web_bot_auth` first removes any copy of the header that the client sent,
from every request it handles, whatever the outcome. Without that, any client
could send the header itself and pass as a verified agent. Blocked requests
lose it too, because `handle_errors` routes can still send them to the app.
Copies whose names differ only in case or in which punctuation they have, such
as `Web.Bot.Auth.Agent`, go too, because CGI-style apps, such as a PHP app
behind `php_fastcgi`, can read them as one variable: for `Web_Bot_Auth_Agent`,
the client's `Web-Bot-Auth-Agent` would otherwise reach the app as
`HTTP_WEB_BOT_AUTH_AGENT`.

Every route that reaches the app needs a `web_bot_auth` with `identity_header`
and no matcher: a site-wide one, or one in each `handle` block. One in a
`handle` block covers only that block, so in the `require` example under
[Modes](../modes/), both `web_bot_auth` directives need `identity_header`.

That includes `handle_errors`. A `handle_errors` block that proxies to the app
needs its own `web_bot_auth` with `identity_header` and with the site's other
settings, such as `allowed_hosts`, `max_nonces` or `nonce_store`. Keep the
requests that the site blocked away from the app with a matcher on
`{web_bot_auth.outcome}` at the block's `reverse_proxy`. Setting the site's
`mode` there does that too, but a blocked request then gets only the status
code and no page from the block.

The header is removed before the signature is checked, so a signature that
covers it never verifies. Pick a name that agents do not send, never
`Signature`, `Signature-Input` or `Signature-Agent`.

Without `identity_header`, `web_bot_auth` neither removes nor sets any request
header.
