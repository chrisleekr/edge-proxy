# Admin settings

Environment variables only. The image's commands:

| Command | Does |
|---|---|
| `serve` (default) | Runs the API and UI on `LISTEN_ADDR`, and `/metrics` on `ADMIN_INTERNAL_ADDR` |
| `migrate` | Applies database migrations and grants the runtime role. Needs `MIGRATION_DATABASE_URL` and `DB_RUNTIME_ROLE` |
| `create-user <name> <role> [role ...]` | Creates a user; the password is the first line of stdin. Needs every `serve` variable |

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Postgres URL for the runtime role. With `sslmode=verify-ca`, set `sslrootcert` too: without it, [the host name must match the certificate](https://github.com/jackc/pgx/security/advisories/GHSA-w722-7wvf-5whx), as with `verify-full` |
| `AUDIT_HMAC_KEY_ID` | required | Name of the current audit key, recorded on every audit row |
| `AUDIT_HMAC_KEY` | required | Base64, at least 32 bytes. Keep it in a secret store, never in Postgres |
| `AUDIT_HMAC_PREVIOUS_KEYS` | none | `id=base64,...` of retired keys, so older rows still verify |
| `LISTEN_ADDR` | `:8081` | |
| `ADMIN_INTERNAL_ADDR` | `:9091` | Serves only `GET /metrics` ([Admin metrics](../operate/monitoring.md#admin-metrics)), with no authentication. Never expose it publicly; let only your metrics scraper reach it. Admin exits at start if it can't listen here |
| `DRAIN_DELAY` | `5s` | After SIGTERM, how long admin keeps serving before it stops accepting connections, so whatever routes to it (a Service, a load balancer) stops sending new ones first. Edge polls that land on a closed listener fail. Must be above zero |
| `SESSION_IDLE_TIMEOUT` | `30m` | Sign-out after inactivity |
| `SESSION_MAX_AGE` | `12h` | Sign-out regardless of activity |
| `PASSWORD_BLOCKLIST_PATH` | none | File of refused passwords, one per line, matched case-insensitively |
| `JWKS_ALLOWED_HOSTS` | none | Same as the edge's: JWKS hosts allowed to resolve to private addresses. Admin also fetches the [IP lists](../use/ip-lists.md) added in the UI through this guard, so a list served from a private host needs its host here |
| `VERIFIED_BOT_SOURCES` | none | Comma-separated `https` URLs, at most 16, of crawler IP range lists in the JSON format Google publishes. No query, credentials or fragment. See below |
| `ADMIN_TRUSTED_PROXIES` | none | CIDRs or IPs of admin's own HTTPS proxy. Login throttling and audit then use the rightmost `X-Forwarded-For` address it didn't add; without it every user shares the proxy's login budget |
| `ADMIN_PUBLIC_URL` | none | The origin people type to reach admin, such as `https://admin.example.com`: `https` with no path, or `http://localhost` and `http://127.0.0.1` (any port) for a local demo. Sign-in providers return people to `<ADMIN_PUBLIC_URL>/api/auth/oidc/<id>/callback`. Never taken from the request's `Host`. Set it together with `OIDC_PROVIDERS_FILE` |
| `OIDC_PROVIDERS_FILE` | none | JSON file of the sign-in providers, 1 to 8. See [Single sign-on](#single-sign-on). Set it together with `ADMIN_PUBLIC_URL` |
| `PASSWORD_SIGN_IN` | `true` | `false` hides the password form and answers `POST /api/auth/login` with 404, so people sign in only through a provider. Refused without `OIDC_PROVIDERS_FILE`. To get back in if the provider is lost, set it to `true` and restart. A user can link a provider only from a session, so with `false` a user added later can't sign in until it is `true` again |
| `INSTANCE` | hostname | Replica name |
| `LOG_SEARCH_URL` | none | Your log store's search, as an http or https URL template with no credentials, such as `https://logs.example.com/search?q=status:{status}%20host:{host}&from={from}&to={to}`. **Stats**, **Dashboard**, a route and an anomaly then link their counts to the matching access lines there; admin stores counts only. See below |
| `ALERTMANAGER_URL` | none | Alertmanager's base URL, such as `http://alertmanager.monitoring.svc:9093`. Admin posts [anomaly notifications](../operate/notifications.md) to its `/api/v2/alerts`. Without it, anomalies are only shown in admin |
| `CLIENT_IP_SOURCE`, `VIEWER_HEADERS`, `CDN_HEADERS`, `ALLOW_REGEX`, `INGRESS_SECRET_HEADER` | as the edge | Must match the edges, so admin validates policy against the real deployment (for example, that a rule's viewer field has a trusted source, or that a CDN signal's headers are listed and trusted). With `CDN_HEADERS`, **Fleet** shows the list and the rule builder suggests the names rules can read. Publishing returns 409 while a live edge reports different values. Admin doesn't need `UPSTREAM_URL` |
| `LOG_INGEST_TOKEN_FILE` | none | File holding the log shipper's token, at least 32 characters. It may only post edge access lines to `/v1/logs/access`, from which admin builds **Routes**. It must differ from the `EDGE_SERVICE_TOKEN_FILE` token; admin refuses to start otherwise |
| `AUTOPILOT_TOKEN_FILE` | none | File holding the [autopilot](../use/autopilot.md) runner's token, at least 32 characters. It holds only `autopilot.agent`: claim cases, report results and call the MCP tools, as actor `deployment:autopilot`. It must differ from the `EDGE_SERVICE_TOKEN_FILE` and `LOG_INGEST_TOKEN_FILE` tokens; admin refuses to start otherwise. Give the [autopilot runner](autopilot.md) the same token. Unset, no runner can connect |
| `PROMETHEUS_URL` | none | Prometheus's base URL, such as `http://prometheus:9090`, for the autopilot's `prom_query` and `prom_query_range` [tools](../reference/api.md#mcp-tools). http or https with a host, and no credentials, query or fragment; a path is allowed, such as Grafana Cloud's `/api/prom`. Unset, the tools are not listed. See [Connectors](#connectors) |
| `PROMETHEUS_TOKEN_FILE` | none | File holding a bearer token for `PROMETHEUS_URL`. Set it only with `PROMETHEUS_URL` |
| `GRAFANA_URL`, `GRAFANA_TOKEN_FILE` | none | Grafana's base URL, with the same rules as `PROMETHEUS_URL`, and a file holding a service account token, for the `grafana_annotations` and `grafana_dashboards` tools. Set both or neither |
| `DATADOG_SITE` | none | Your Datadog [site](https://docs.datadoghq.com/getting_started/site/), for the `dd_query_metrics` and `dd_search_logs` tools: `datadoghq.com`, `us3.datadoghq.com`, `us5.datadoghq.com`, `datadoghq.eu`, `ap1.datadoghq.com`, `ap2.datadoghq.com`, `uk1.datadoghq.com`, `ddog-gov.com` or `us2.ddog-gov.com`. Admin calls `https://api.<site>` |
| `DATADOG_API_KEY_FILE`, `DATADOG_APP_KEY_FILE` | none | Files holding a Datadog API key and application key. Both are required with `DATADOG_SITE`, and refused without it. They also let the autopilot's model search every log the key can read, so [limit them to the edges' logs](#connectors) |
| `DATADOG_EDGE_LOGS_QUERY` | none | The Datadog search that finds the edges' access logs and nothing else, such as `service:edge-proxy env:prod`. With it, a rule's page can [check a rule on past requests](../use/policy.md#check-a-rule-on-past-requests), and people with `config.publish` and `stats.read` see whole lines there, with every attribute your pipeline adds. Refused without `DATADOG_SITE` |
| `METRICS_LINK_URL` | none | A link template for a Prometheus query a person can open, such as Prometheus's own `https://prometheus.example.com/query?g0.expr={query}&g0.tab=graph&g0.range_input=1h`: http or https, no credentials, and it must contain `{query}`. Needs `PROMETHEUS_URL`. See below |
| `EDGE_SERVICE_TOKEN_FILE` | none | File holding an edge token defined by the deployment, at least 32 characters: give the edges the same file and they need no token created in the UI. It cannot be revoked in admin, and rotates by changing the file and restarting admin and the edges |
| `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_PASSWORD_FILE` | none | Set both to create this user with the `admin` role at start when no user exists yet. The password is the file's first line and must pass the password rules. Once any user exists, nothing changes |
| `BOOTSTRAP_PUBLISH_DEFAULT` | `false` | `true` publishes the starter policy at start when no version has ever been published, so edges on a fresh install load a policy and become ready. It has no rules, so every request goes to `UPSTREAM_URL`, with a per-IP backstop of 100 requests a second (burst 200) |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, `TRACE_SAMPLE_RATE`, `TRACE_MAX_PER_SECOND`, `TRACE_SHUTDOWN_TIMEOUT` | as the edge | [Tracing](edge.md#tracing), off unless an endpoint is set. Admin traces `/api/` requests, with a span per Postgres query. See below |
| `OTEL_SERVICE_NAME` | `edge-proxy-admin` | `service.name` on admin's spans |
| `MIGRATION_DATABASE_URL` | `migrate` only | Postgres URL for the owner role. `sslmode` works as for `DATABASE_URL` |
| `DB_RUNTIME_ROLE` | `migrate` only | The role `DATABASE_URL` connects as |

**`VERIFIED_BOT_SOURCES`:**

- For Google use only `https://developers.google.com/static/crawling/ipranges/common-crawlers.json` and `https://developers.google.com/static/crawling/ipranges/special-crawlers.json` (see [verifying Googlebot](https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot)). Never add the user-triggered fetcher lists: they cover fetches other people control, such as Google Cloud customers' fetchers, so they must not exempt anyone.
- The leader fetches each every 10 minutes through the same SSRF guard as JWKS, so `JWKS_ALLOWED_HOSTS` applies. A list may be 512 KiB with 1 to 2,000 prefixes.
- A changed list is stored and audited as `verified_bots.changed`. A failed fetch keeps the last good list. A URL removed from the variable is dropped and audited as `verified_bots.removed`.
- Each source's last attempt, last success and failures in a row show on **Fleet** (`GET /api/verified-bots`). The `verified_bots_stale` [notification](../operate/notifications.md#signals) trips after 3 failed refreshes in a row by default, then fires per the notification settings.
- Without this variable, validation refuses any rule that reads `client.verified_bot`. With it, the field is false until the first fetch succeeds. Edges get the ranges only while the active or canary version reads `client.verified_bot`.

**`LOG_SEARCH_URL` placeholders:**

- `{from}` and `{to}` (RFC 3339), `{from_ms}` and `{to_ms}` (Unix milliseconds), `{status}`, `{host}` and `{country}` (a viewer country code, from the war room's country detail), each URL-encoded.
- A link is shown only where every placeholder the template uses has a value. An anomaly has a time range but no status, host or country. The war room's country detail fills only the time range and the country, never the status or host.
- A template that uses `{country}` and also `{status}` or `{host}` therefore links from no page; use `{country}` alone for the war room. The country link is not offered for **Country not known** or **Other countries**.
- The template is returned to every user with `stats.read`, so no token or key may appear anywhere in it; links rely on the user's own sign-in to the log store.

**`EDGE_SERVICE_TOKEN_FILE`:** it is accepted alongside tokens created in admin.

**`METRICS_LINK_URL`:** `{query}`, `{from_ms}` and `{to_ms}` (Unix milliseconds) are URL-encoded. Prometheus's own UI takes no Unix milliseconds, so its link shows the range ending when it is opened, not the window the tool queried. The Prometheus tools answer it as `link`; unset, `link` is `null`.

**Tracing on admin:** `TRACE_SHUTDOWN_TIMEOUT` bounds only the final flush, and a caller's sampled flag is followed only from `ADMIN_TRUSTED_PROXIES`; see [Monitoring](../operate/monitoring.md#admin-traces).

## Single sign-on

Admin can sign people in through any OpenID Connect provider (Auth0, Okta, Entra, Google, Keycloak), alongside passwords. Providers are deployment config, never the UI, so an admin user can't add an identity provider they control. Roles stay on the Users page; groups from the provider are not mapped.

`OIDC_PROVIDERS_FILE` holds client secrets, so mount it from a secret. It is a JSON array of 1 to 8 providers, at most 64 KiB, and unknown fields are refused:

```json
[{"id": "auth0", "name": "Auth0", "issuer": "https://dev-xxxx.us.auth0.com/", "client_id": "...", "client_secret": "..."}]
```

- `id`: 1 to 32 lowercase letters, digits or `-`, unique. It appears in the callback URL.
- `name`: the label on the sign-in page's "Continue with" button.
- `issuer`: an `https` URL that must equal the `issuer` in the provider's discovery document exactly, including a trailing slash.
- `client_id` and `client_secret`: required.

Admin uses authorization code flow with PKCE, `state` and `nonce`, and asks for the `openid email profile` scopes. A person's identity is the issuer and the `sub` claim, never the email. There is no automatic sign-up and no linking by email: a provider account nobody linked is refused and the attempt is audited.

**Linking.** A signed-in user links a provider on **Account**, after entering their current password. The provider then asks them to sign in again, and on return admin stores the issuer, `sub` and email (shown as "linked as", never matched on). A provider account can be linked to one user, and a user can link one account per provider. Linking needs a session, so a new user signs in with their password first, while `PASSWORD_SIGN_IN` is `true`. Unlinking is also on Account. Both are audited (`auth.identity.link` and `auth.identity.unlink`), and each sign-in records its `method`.

**Availability.** Admin starts and serves with the provider down. It contacts the provider when someone first signs in or links, and after a failure doesn't try again for 30 seconds; people see "the provider isn't answering" and can use their password. Admin calls providers without the private-address guard, because the file is deployment config, and follows no redirects. A private CA is trusted through `SSL_CERT_FILE`.

**Break-glass.** Every user keeps a password, because creating one requires it. With `PASSWORD_SIGN_IN=false`, set it back to `true` and restart to sign in with a password again. Admin refuses to start when `OIDC_PROVIDERS_FILE` is missing, unreadable or invalid, whatever `PASSWORD_SIGN_IN` says: repair the file, or unset both `OIDC_PROVIDERS_FILE` and `ADMIN_PUBLIC_URL`, and restart.

**Auth0.**

1. Create an application of type **Regular Web Application**.
2. Add `https://<host>/api/auth/oidc/auth0/callback` to **Allowed Callback URLs**, with `<host>` the host in `ADMIN_PUBLIC_URL`. Allowed Logout URLs are not needed.
3. Use `https://<tenant>.auth0.com/` as the issuer, with the trailing slash, and the application's client ID and secret.

## Connectors

The Prometheus, Grafana and Datadog connectors let [autopilot](../use/autopilot.md#external-metrics-and-logs) runs read your own metrics, dashboards and logs. Each is optional, and its tools are listed only when it is set. Admin calls them directly with the deployment's credentials, from the URL you set, so they don't go through the SSRF guard.

The model chooses the queries, so it can read whatever the credentials can, and each answer is kept in the run's record. Give each connector read-only credentials scoped to what the autopilot needs:

- **Prometheus:** a token that can only query, or none where Prometheus is reachable only from admin.
- **Grafana:** a [service account](https://grafana.com/docs/grafana/latest/administration/service-accounts/) with the `Viewer` role.
- **Datadog:** an application key [scoped](https://docs.datadoghq.com/account_management/api-app-keys/#scope-application-keys) to `timeseries_query` and `logs_read_data`, the permissions of the [metrics query](https://docs.datadoghq.com/api/latest/metrics/#query-timeseries-points) and [log search](https://docs.datadoghq.com/api/latest/logs/#search-logs-post) endpoints. That scope says what the key may do, not which logs it reads: once the keys are set, the autopilot's model can search every log the key can read. So create the key for a user or service account whose role has a [restriction query](https://docs.datadoghq.com/logs/guide/logs-rbac/) for the edges' logs only, then sign in as it, or search with the key, and check that no other logs show. A role on Datadog's Unrestricted Access list reads all logs whatever its query says.

Admin sends the `PROMETHEUS_TOKEN_FILE` and `GRAFANA_TOKEN_FILE` tokens as bearer tokens over whatever scheme `PROMETHEUS_URL` and `GRAFANA_URL` name. Use https, or plain http only on a network path with equivalent protection, such as mesh mTLS: a bearer token is usable by whoever reads it, so [RFC 6750 section 5.3](https://www.rfc-editor.org/rfc/rfc6750#section-5.3) requires TLS or equivalent. Datadog is always called over https.

A token file holds one token of printable ASCII with no spaces; surrounding whitespace is trimmed. Admin refuses to start when a file can't be read, is empty or holds anything else, and its messages never repeat a token.

Each call has 10 seconds and reads at most 256 KiB of the answer. A redirect is an error, so a token is never sent to another host. A non-2xx answer becomes a tool error with its status and the first 200 bytes of the body, with anything that looks like a credential redacted. Every result is counted in [`admin_connector_requests_total`](../operate/monitoring.md#admin-metrics).

## Fixed behaviour

These are not configurable:

| What | Value |
|---|---|
| Sign-in throttle | 10 sign-in attempts per 15 minutes per user and IP; 100 per user; 100 per IP. An IP the user signed in from in the last 30 days (remembered in memory by each admin replica) skips the per-user budget, so attackers can't lock users out |
| User token lifetime | At most 365 days |
| Background jobs | Run on one replica, chosen by a Postgres advisory lock. A second replica takes over within about 10 seconds after the leader's database connection closes. The leader pings Postgres every 5 seconds and stops its jobs when a ping fails or gets no answer within 5 seconds |
| JWKS refresh | Every 10 minutes |
| Shutdown | On SIGTERM admin keeps serving for `DRAIN_DELAY` (5s), then in-flight requests get up to 10 seconds and buffered stats up to 5 seconds to be written. Set the termination grace period above the sum, plus `TRACE_SHUTDOWN_TIMEOUT` (5s) with tracing on |
| Audit verification | Incremental every 5 minutes, full every 24 hours |
| Anomaly checks | Every minute |
| Retention | 30 days of per-minute stats, **Routes** hours and resolved anomalies. Edges in **Fleet** and routes not seen for 30 days are removed |

Guard settings are changed in the UI (**Settings → Rollback guard**), notification settings on **Notifications → Settings**. A change to `evaluate_every` takes effect when leadership next changes, for example on the next admin restart.
