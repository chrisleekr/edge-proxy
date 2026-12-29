# Expressions

An expression decides which requests a rule matches. The UI's rule builder and the text form are two views of the same stored tree; admin converts between them.

## Syntax

```text
starts_with(http.request.uri.path, "/api/") and http.request.method in {"POST" "PUT"}
ip.src in {"10.0.0.0/8" 2001:db8::/32}
ssl and (http.host eq "a.example.com" or http.host eq "b.example.com")
http.request.headers["x-tenant"] eq "acme"
not http.request.jwt.claims["role"] in {"admin" "staff"}
true
```

| Element | Form |
|---|---|
| Combine | `and` binds tighter than `or`; `not`; parentheses |
| Compare | `field operator value` |
| Functions | `starts_with(field, "v")`, `ends_with(field, "v")` |
| Keyed fields | `field["key"]`, key quoted |
| Strings | `"..."`, escapes `\"` and `\\` only. Bare words work for simple values |
| Lists | `{a "b c" d}`, space-separated |
| Value lists | `$name`, a [value list](#value-lists) in place of a value or a list. A quoted `"$name"` is a literal |
| Booleans | `ssl` alone means true; `not ssl` means false |
| Match all | `true` |

## Fields

| Field | Type | Notes |
|---|---|---|
| `http.request.uri.path`, `http.request.uri.query` | string | The path is normalized; ambiguous encodings such as `%5C`, and `..` segments, are rejected with 400 before any rule runs. `%2F` stays encoded inside its segment, so match `group%2Fproject`; `%2F` hiding a `.` or `..` part (`..%2Fadmin`) is rejected. A path always starts with `/`, so `eq "search"` is rejected: use `eq "/search"`. The query is not decoded: match one argument's values on `http.request.uri.args`, or the whole query decoded on `http.request.uri.query.decoded` |
| `http.request.full_uri`, `http.request.uri` | string | Not normalized: the path usually keeps the client's percent-encoding, so `/%61dmin` does not match `"/admin"`. `full_uri` is `https://` when `ssl` is true, otherwise `http://`, then `http.host` (an IPv6 address in square brackets), then `http.request.uri`. A rule using them gets a warning; match on `http.request.uri.path` or `http.request.uri.args` |
| `http.request.uri.args["name"]` | list | Query arguments. Names and values are percent-decoded once, and `+` is a space. The name matches exactly, case included: `args["debug"]` does not match `?DEBUG=1`, which an upstream that ignores name case still reads. Pairs containing `;` or a malformed `%` escape are skipped, and are also dropped from the forwarded query |
| `http.request.uri.query.decoded` | string | The whole query as the upstream's parser reads it: every pair `http.request.uri.args` sees, in request order (an upstream behind a re-encoded query, one with `;` or a malformed `%`, sees them sorted by name), each name and value percent-decoded once with `+` as a space, written `name=value` and joined by `&`. A bare name is `name=`. Empty pairs are left out, and so are pairs containing `;` or a malformed `%` escape, as the forwarded query drops them. A query over Go's pair limit, 10,000 unless `GODEBUG=urlmaxqueryparams` changes it, is `""`, since the edge forwards none of them. Use it to find a token in any argument name or value, such as `wildcard "*pg_sleep*"`. A decoded value may itself hold `&` or `=`, so `starts_with` and `ends_with` see only the whole text |
| `http.request.body.json["path"]` | list | Values at a dotted path in a JSON body (`application/json` or a `+json` type, UTF-8). A string is its decoded value; a number is its JSON text as sent; `true`/`false`; `null` gives nothing. An array at the path gives its scalar elements, one level deep; an object gives nothing. Every duplicate key counts, so `{"role":"x","role":"y"}` gives both. A path step names an object key only; a key containing `.` can't be named. At most 8 parts. Not in the `request_headers` phase |
| `http.request.body.form["path"]` | list | Values of a `application/x-www-form-urlencoded` body field, percent-decoded once with `+` as a space. Bracket names map to the dotted path as the `qs` parser nests them: `user[role]` is `user.role`, and `role[]` or `role[0]` is `role`. Not in the `request_headers` phase |
| `http.request.body.decoded` | string | Every key and value of a body in state `ok`, decoded, as one text. A form is every non-empty pair, written `name=value` and joined by `&`, each part decoded as `http.request.body.form` decodes it. A JSON body is every object key and scalar at every depth, in body order, one per line: strings unescaped (`\u0070` is `p`), numbers as sent, `true`/`false`, and `null` adds nothing. `""` in any other state; see [Request body](#request-body). Not in the `request_headers` phase |
| `http.request.body.size` | int | Body bytes received. For an `oversize` body, the declared Content-Length, or more than the limit when none was sent. The access-log attribute of the same name is the declared length. Not in the `request_headers` phase |
| `http.request.body.state` | string | One of `ok`, `absent`, `oversize`, `unparsed`, `unsupported_encoding`, `unsupported_charset`; see [Request body](#request-body). Not in the `request_headers` phase |
| `http.host` | string | Lowercase |
| `http.request.method` | string | Uppercase |
| `http.request.headers["name"]` | list | Header name lowercase. A header in [`CDN_HEADERS`](../deploy/edge.md#cdn-headers) that the policy trusts (`global.cdn_trusted_headers`, or the deployment's default while it is unset) is the CDN's value, so a condition that excludes traffic on it gets no client-controlled warning; on any other a client can send the header itself. A source header can't be read; use its typed field |
| `http.request.cookies["name"]` | list | |
| `http.cookie`, `http.referer`, `http.user_agent`, `http.x_forwarded_for` | string | |
| `ip.src` | ip | The trusted client IP |
| `ip.src.country`, `ip.src.continent` | string | Uppercase. Needs a trusted viewer header |
| `ip.src.asnum` | int | Needs a trusted viewer header |
| `ssl`, `client_cert.verified` | bool | Need a trusted viewer header |
| `http.request.version` | string | `1.0`, `1.1`, `2.0` or `3.0` for every source, whatever form the CDN sends (`HTTP/2` becomes `2.0`); any other value is absent. A literal the edge maps the same way, such as `HTTP/2`, matches as that version with any operator; any other literal, or a pattern such as `HTTP/1` that names `HTTP`, gets a validation warning. Needs a trusted viewer header |
| `tls.client.ja4` | string | The client's [JA4](https://github.com/FoxIO-LLC/ja4) TLS fingerprint, such as `t13d1516h2_8daaf6152771_02713d6af862`. A header value of another shape is absent, and `eq` or `in` with a value of another shape is refused. Matched exactly, letter case included. Needs a trusted viewer header. With an `ssl` source, absent on a request that wasn't HTTPS, since TLS fingerprints exist only for TLS |
| `tls.client.ja3` | string | The client's [JA3](https://github.com/salesforce/ja3) TLS fingerprint, 32 lowercase hex characters, with the same rules as JA4, including absent on a request that wasn't HTTPS. Needs a trusted viewer header |
| `client.signals` | list | Names of the [client signals](#client-signals) the request shows. Only `eq`, `ne`, `in` and `not_in` apply, with signal names as values |
| `client.verified_bot` | bool | True when `ip.src` is in a crawler range admin fetched from `VERIFIED_BOT_SOURCES`. Needs `VERIFIED_BOT_SOURCES` on admin, or validation refuses the rule; false until admin's first fetch succeeds |
| `client.ip_lists` | list | Names of the [IP lists](../use/ip-lists.md) that hold `ip.src`, from the lists admin serves to edges. Only `eq`, `ne`, `in` and `not_in` apply, with list names as values: 1 to 63 lowercase letters, digits and hyphens, not starting with a hyphen. A name is checked for its form only, since which lists exist is admin state, not config, so the editor warns about a name that matches no one. Empty until the edge's first poll after it starts, as `client.verified_bot` is false until admin's first fetch |
| `client.denylisted` | bool | True when any [IP list](../use/ip-lists.md) that is on holds `ip.src`, provider, crawler and monitor lists included. Kept for policies written before `client.ip_lists`; saving warns on a rule that reads it. Use `client.ip_lists` |
| `http.request.jwt.claims["name"]` | list | Verified claims only. Not in the `config` phase |
| `edge.locale` | string | The detected locale. Not in the `config` phase; values must be in the supported list |

A field marked "needs a trusted viewer header" is refused by validation unless the deployment's CDN preset or `VIEWER_HEADERS` provides it.

## Client signals

`client.signals` lists what a request shows of automation, computed by the edge from the request's headers, viewer fields and the CDN headers that are in `CDN_HEADERS` and trusted. A signal is a hint, not proof: match it in a rule set to log only first, and combine it with other conditions. [Bot detection](../use/bots.md) has recipes.

| Signal | When | Needs |
|---|---|---|
| `ua_missing` | No `User-Agent`, or an empty one. Then no `User-Agent` signal is set; `cdn_likely_automated` and `cdn_tor` still can be | |
| `ua_tool` | The `User-Agent` names an HTTP library, a command-line tool or a scanner, such as `curl/`, `python-requests/`, `sqlmap` or `nuclei`. Scanners come from the OWASP Core Rule Set's [scanner list](https://github.com/coreruleset/coreruleset/blob/main/rules/scanners-user-agents.data). Only the first 512 bytes are read | |
| `ua_headless` | The `User-Agent` says `HeadlessChrome`, `PhantomJS` or `Lightpanda` (its default is `Lightpanda/1.0`) | |
| `browser_no_accept_language` | A modern browser without `Accept-Language` | |
| `browser_no_sec_fetch` | A modern browser over HTTPS without `Sec-Fetch-Mode` | `ssl` |
| `chromium_no_client_hints` | Chrome 89 or later over HTTPS without `Sec-CH-UA` | `ssl` |
| `client_hints_mismatch` | A Chromium browser over HTTPS whose `Sec-CH-UA` "Chromium" or "Google Chrome" version differs from its `User-Agent`; or a modern Firefox or Safari `User-Agent` that sends any `Sec-CH-UA`, since only Chromium sends it. The Firefox and Safari case doesn't read `ssl`, but a rule naming the signal still needs an `ssl` source | `ssl` |
| `browser_http1` | A modern browser over HTTPS with HTTP/1.0 or HTTP/1.1, since browsers negotiate HTTP/2 only over TLS. Never on a WebSocket handshake (`Upgrade: websocket`, `Connection: upgrade` and `Sec-WebSocket-Key`). The handshake headers come from the client, so a client that adds them skips these checks; the exemption exists because browsers open WebSockets over HTTP/1.1. | `ssl`, `http.request.version` |
| `browser_tls_mismatch` | A modern browser whose JA4 is not TLS 1.3, or negotiated neither `h2` nor `h3`. On a WebSocket handshake only the TLS version is checked. The handshake headers come from the client, so a client that adds them skips these checks; the exemption exists because browsers open WebSockets over HTTP/1.1. | `tls.client.ja4` |
| `browser_outdated` | A Chrome (or other Chromium) or Firefox `User-Agent` whose major version is below `global.browser_floor` for that browser, including versions too old to count as modern. Safari has no floor. Validation refuses a rule naming it while no floor is set | `global.browser_floor` |
| `cdn_likely_automated` | `Cf-Bot-Score` is 1 to 29 and `Cf-Verified-Bot` is not `true`, whatever the `User-Agent` says. Cloudflare scores 1 as automated and 2 to 29 as [likely automated](https://developers.cloudflare.com/bots/concepts/bot-score/). Cloudflare sends both headers only with Enterprise Bot Management: without it the signal is accepted but never fires | `cf-bot-score` and `cf-verified-bot` trusted |
| `crawler_impersonated` | The `User-Agent` names `googlebot`, `bingbot`, `applebot`, `duckduckbot`, `yandexbot` or `baiduspider` and `Cf-Verified-Bot` is `false`, so Cloudflare did not verify the crawler. A request without `Cf-Verified-Bot` never sets it, so it needs Bot Management to ever fire. Known false positive: a real crawler on an address Cloudflare doesn't yet verify | `cf-verified-bot` trusted |
| `cdn_tor` | `ip.src.country` is `T1`, the code Cloudflare uses for Tor. Set only when `cf-ipcountry` is listed in `CDN_HEADERS` and is the `ip.src.country` header, as on the `cloudflare` preset; a listed source header is always trusted. A fact about the address, not a verdict on the client. `T1` is not an ISO 3166 country code | `cf-ipcountry` listed and the `ip.src.country` header |
| `browser_tls_old` | A modern browser whose `CloudFront-Viewer-TLS` doesn't start with `TLSv1.3:`, since modern browsers negotiate TLS 1.3 and [CloudFront offers it](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html). Not set on a request the CDN saw as plain HTTP when `ssl` is mapped, like the TLS fingerprints. Known false positive: a corporate TLS-inspecting proxy that only speaks TLS 1.2 | `cloudfront-viewer-tls` trusted |

A modern browser is one whose `User-Agent` claims a version that sends `Sec-Fetch-Mode`, from [MDN's compatibility data](https://github.com/mdn/browser-compat-data/blob/main/http/headers/Sec-Fetch-Mode.json): Chrome 76 (and Edge, Opera and other Chromium browsers, which report a `Chrome/` version), Firefox 90 and Safari 16.4.

- Chrome, Firefox and Edge on iOS are never counted, since they send what Safari sends.
- Browsers send `Sec-Fetch-*` and client hints only over HTTPS, so those signals need an `ssl` source.
- A signal whose source field isn't configured or whose CDN header isn't [trusted](../deploy/edge.md#cdn-headers), or `browser_outdated` without a floor, can never fire, and validation refuses a rule that names it.
- A config naming any of the four CDN signals needs schema 8 edges: admin waits for them.

## Request body

The body fields (`http.request.body.json`, `.form`, `.decoded`, `.size` and `.state`) read the request body. The edge reads it only on a request where a rule actually reaches a body condition. Conditions run in the order written and stop at the first that fails, so put the path and other cheap conditions first: `http.request.uri.path eq "/login" and http.request.body.json["role"] eq "x"` reads no body on other paths, which keep streaming to the upstream as before. A rate-limit rule that [counts by a body field](../use/rate-limiting.md#count-by-a-body-field) reads the body too, on the requests its expression matches.

On that first read the edge reads the whole body into memory, at most the request's `body_limit` within `global.defaults.body_read_timeout`, parses it once for every body condition and every rate-limit rule that counts by a body field, and then forwards exactly the bytes it received, framing included (a chunked request stays chunked). A body that takes longer than the timeout is refused with 400, and one past the limit with 413, unless a rule blocks it first. When the budget of buffered bodies fills mid-read, the rest of the body streams to the upstream, whose answer can reach the client before the edge finds the body too large.

| State | When | JSON, form and decoded values |
|---|---|---|
| `ok` | The body was parsed | The values at each path, and the decoded text |
| `absent` | No body, or an empty one | None |
| `oversize` | Larger than `body_limit` (the edge stops reading at the limit, or reads nothing when `Content-Length` says so), or the edge's budget of buffered bodies (a quarter of `GOMEMLIMIT`, or 256 MiB without it) filled while reading it or could not also hold the values rules read from it and, for a body parsed as `ok` when any rule in the policy reads `http.request.body.decoded`, the room for its decoded text and a copy of it. The budget is counted as bytes arrive, so a sender that has sent nothing holds one step of 64 KiB | None. A body over `body_limit` is refused with 413 unless a rule blocks it first or the budget filled before the limit was reached. When the budget fills mid-read, the bytes read so far and the rest of the body are forwarded, and when it can't also hold the values and decoded text, the whole body, already read, is forwarded, unless a rule refuses it |
| `unparsed` | Malformed JSON or form, a missing or malformed `Content-Type`, a media type other than JSON or form, or a body the client stopped sending | None |
| `unsupported_encoding` | A `Content-Encoding` other than `identity`, such as `gzip`, `deflate` or `br`. The edge never decompresses | None |
| `unsupported_charset` | A `charset` other than `utf-8`, such as `utf-16` or `utf8` | None |

Every state but `ok` leaves the JSON, form and decoded fields empty, including a multipart, compressed or non-UTF-8 body and an `unparsed` one in which conditions record more than 1,000 values, so a condition that needs a value doesn't match those requests, and a negated one does. The edge refuses a body it finds over the limit with 413 itself, so only `unparsed`, `unsupported_encoding` and `unsupported_charset` bodies (and `oversize` ones when the budget fills, while reading or when holding the values and decoded text) are forwarded with no values. An upstream such as Express `body-parser` inflates `gzip`, `deflate` and `br`, and reads any `utf-*` charset, so a client can hide a value that way. Group the state check with the body condition to refuse those requests too, as in [Block privileged sign-in from outside allowed countries](../use/cases/access.md#block-privileged-sign-in-from-outside-allowed-countries):

```text
(http.request.body.json["role"] in {"x"} or http.request.body.state in {"oversize" "unparsed" "unsupported_encoding" "unsupported_charset"})
```

When any rule in the policy reads `http.request.body.decoded`, every body the edge parses as `ok`, on any route, reserves twice the text's largest size along with the values rules read: once for the text and once for the copy a `wildcard` on it makes. That size is the body size, plus 2 bytes for each invalid UTF-8 byte in a JSON body (it becomes the 3-byte U+FFFD), or the body size plus one byte per form pair. If the budget can't hold that, the body is `oversize` with no values and the whole body is forwarded. The text is built only when a rule evaluates the field on that request. Before the request is forwarded, the text is dropped and its room returned, built or not, since no rule reads the body after that. A key or value may itself hold `&`, `=` or a newline, so `starts_with` and `ends_with` see only the whole text. `contains` is case-sensitive; use `wildcard "*token*"` to match a token in any ASCII case.

Saving warns on a rule that reads `http.request.body.json`, `http.request.body.form` or `http.request.body.decoded` without a `http.request.body.state` condition. It also warns on a rate-limit rule that such a body isn't counted by, when no access rule reads the state: see [What a rule needs](../use/rate-limiting.md#count-by-a-body-field).

How the edge reads a body, so a value can't hide in a difference from the upstream's parser:

- **Content types:** JSON for `application/json` and any `+json` type, form for `application/x-www-form-urlencoded`, both UTF-8. Anything else is `unparsed`, not empty. An upstream that parses other types as JSON (`express.json({type: '*/*'})`, or `JSON.parse` of a `text/plain` body) would read a role the edge doesn't see, which is why the state condition includes `unparsed`. The state check and `http.request.body.decoded` match the upstream only when it parses each body by its `Content-Type`: an upstream that parses JSON whatever the type also reads a JSON body sent as a form, which the edge reads as an `ok` form, so neither the decoded text nor the state check sees its escapes.
- **Content-Type** is read with a real media type parser, and the edge decodes only UTF-8: any other `charset` is `unsupported_charset`. A `Content-Type` containing `*` anywhere is `unparsed`, since Go and Node read RFC 2231 extended parameters differently.
- **JSON:** escapes are decoded in keys and values, every duplicate key counts (`JSON.parse` keeps the last), a number matches only as written, not by numeric value (a client can write the same number several ways, so match a string field instead), and data after the value makes the body `unparsed`. A leading UTF-8 byte order mark is skipped, for form bodies too.
- **Form:** names and values are percent-decoded once with `+` as a space. A `;`, a malformed `%` escape, or a name or value that decodes to invalid UTF-8 anywhere makes the body `unparsed`, since the upstream receives the bytes unchanged. So does a name used both as a value and as an object (`user=a&user[x]=1`), and so does a value that holds `]=` or `%5D=` as sent, where `qs` would end the name (browsers encode both characters). More than 1,000 recorded values in one body, JSON or form, do the same. Bracket names nest as `qs` (Express `urlencoded({extended: true})`) nests them: `user[role]` is `user.role`, and `role[]` and `role[0]` are `role`. A name that uses brackets any other way, or has more than 8 name parts (the deepest path a rule can read), makes the body `unparsed`.
- **Phases:** access rules and rate-limit rules can read the body. Request header rules can't: they run while the edge is already sending the body upstream. An access rule that reads the body can't also set `body_limit`, because the edge works out the request's `body_limit` before it reads the body.
- **Cost:** a body read on the request path holds the bytes it has received, never more than `body_limit` plus one byte, until the upstream has read them, or until the request ends when it is not forwarded, so a long response does not hold them. The bytes of the values rules read are the exception: they are held until the request ends and are counted in the budget on top of the buffer. When a rule in the policy reads `http.request.body.decoded`, the room for its text (above) is reserved too, until the request is forwarded. Building the text makes short-lived copies outside the budget: for JSON the decoder's buffer (about twice the largest key or value) and each string it unescapes, for a form one copy of the body. A `wildcard` or `strict_wildcard` on a value over 512 bytes copies it on each evaluation: the reserved room covers the copy of the decoded text, and copies of other long values are outside the budget; `contains` and `matches` don't copy. So while rules run, a request with a decoded-body rule can briefly hold several times `body_limit`: the buffer (up to `body_limit`), the room for the text and a copy of it (up to 6 times the body) and the build copies. While the buffer grows the old and new buffers are briefly both live, so a read can peak at about twice `body_limit`; the budget counts the final capacity only. The budget is counted as bytes arrive, so an idle sender holds at most one step. When it fills mid-read, the rules see `oversize` and the bytes read so far plus the rest are forwarded; when it can't also hold the values and decoded text, they see `oversize` and the whole body is forwarded. The worst case is `body_limit` times the requests in flight on routes that read it, so a low per-route `body_limit` bounds what each request can hold: size `body_limit` with that peak in mind. Access rules run before the local backstop, so a flood of large bodies on such a route is read before the per-IP limit applies. Keep `body_limit` low on those routes with a separate access rule.
- **Access log:** a request that read its body carries `edge.body_state` and `edge.body_fields` (the body fields rules read, such as `http.request.body.json["role"]`), never a body value. Fields that rate-limit rules count by are listed too.
- **Counting by a field:** a rate-limit key takes one value, not a list. [How the value is read](../use/rate-limiting.md#how-the-value-is-read) explains which, and differs from conditions for repeated fields, numbers and letter case. A body that is `unparsed` only because conditions record more than 1,000 values from it still has its value counted.
- A config that reads a body field needs schema 15 edges, one that counts by a body field needs schema 17 edges, and one with a rule or value list on `http.request.uri.query.decoded` or `http.request.body.decoded` needs schema 18 edges: admin waits for them.

## Operators

| Operator | Types | Text form |
|---|---|---|
| `eq`, `ne` | string, ip, int | `eq`, `ne` |
| `contains`, `starts_with`, `ends_with` | string | `contains`, functions |
| `wildcard`, `strict_wildcard` | string | `wildcard "*.example.com"` (ASCII case-insensitive), `strict wildcard` (case-sensitive) |
| `in`, `not_in` | string, ip (CIDRs allowed; an IPv4-mapped IPv6 range must be `/96` or longer, so write a shorter one as the IPv4 range), int | `in {...}`, `not ... in {...}` |
| `gt`, `ge`, `lt`, `le` | int | |
| `matches` | string | RE2 regex. Only when the deployment sets `ALLOW_REGEX=true` |
| `is_true`, `is_false` | bool | bare field, `not field` |

`not_contains`, `not_starts_with`, `not_ends_with` and `not_in` are written with a leading `not`, for example `not http.host contains "x"`.

On a list field (headers, cookies, query args, body values, claims), a condition matches if **any** value matches. A negated condition means **no** value matches.

In wildcards, `*` matches any characters and the pattern must match the whole value. `\*` and `\\` are the only escapes, and `**` is rejected as a likely typo. `wildcard` folds case for ASCII letters only; other letters must match exactly.

## Value lists

A condition names a [value list](../use/value-lists.md) with `$name` where a value or a list would go, such as `http.user_agent contains $bad-agents`. A value list replaces the whole set, so a bare `$name` inside `{...}` is a syntax error; quote it for a literal. Kinds, operators, limits and how to manage them are in [Value lists](../use/value-lists.md).

## Limits

| Limit | Value |
|---|---|
| Text length | 4000 bytes |
| Conditions | 32. With a pattern operator, each value of a value list counts as one; `in $name` counts once |
| Nesting depth | 8 |
| A literal value | 4096 bytes |
| A regex | 1024 bytes |
| Value lists | 100, each of 1 to 10,000 values |
| Value list values across every use | 200,000, since each use is compiled on its own |
