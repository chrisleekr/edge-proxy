<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Edge Proxy: check every request before your gateway. Rate limits, JWT checks, CORS and header rules, published from one admin UI to every replica. Example: the demo policy allows two requests and blocks one with 429 for the login rate limit and one with 401 for a missing JWT.">

[Documentation](https://chrisleekr.github.io/edge-proxy/) · [Try the demo](https://chrisleekr.github.io/edge-proxy/demo/) · [Quick start](#quick-start) · [Deploy with Helm](docs/deploy/kubernetes.md)

[![CI](https://img.shields.io/github/actions/workflow/status/chrisleekr/edge-proxy/ci.yml?branch=main&label=CI)](https://github.com/chrisleekr/edge-proxy/actions/workflows/ci.yml) [![Docs](https://img.shields.io/github/actions/workflow/status/chrisleekr/edge-proxy/docs.yml?branch=main&label=docs)](https://chrisleekr.github.io/edge-proxy/) [![Release](https://img.shields.io/github/v/release/chrisleekr/edge-proxy?sort=semver)](https://github.com/chrisleekr/edge-proxy/releases)

<img src="docs/assets/screenshots/dashboard.png" alt="Admin dashboard with traffic, outcomes and the rules that acted" width="900" />

</div>

## How it works

Every request passes through the edge, which applies your policy and forwards what it allows, Host unchanged, to the one load balancer or gateway that routes your services. Policy lives in admin, which validates it and publishes it as versions the edges load in seconds.

```mermaid
flowchart LR
    Client["Client"]:::ext --> CDN["CDN / WAF"]:::ext
    CDN --> Edge["Edge Proxy<br/>stateless replicas"]:::edge
    Edge -->|"rate-limit counters"| Valkey["Valkey"]:::dep
    Edge -->|"allowed requests"| LB["Your load balancer<br/>or gateway"]:::ext
    Edge -.->|"loads policy, sends stats"| Admin["Admin + UI<br/>off the request path"]:::edge
    Admin --> Postgres["Postgres"]:::dep
    MCP["Your AI assistant"]:::ext -.->|"MCP, read-only"| Admin

    classDef edge fill:#2c3e50,color:#ffffff
    classDef dep fill:#ecf0f1,color:#2c3e50
    classDef ext fill:#ffffff,color:#2c3e50
```

- **Exact limits, everywhere.** Each limit is counted once across every replica, in one Valkey round trip per request, keyed on the client IP, a verified JWT claim such as a user or tenant ID, or other request values.
- **Safe changes.** Every save is validated, policy tests must pass to publish, a canary takes a share of traffic first, and a version that raises errors rolls back on its own. Every change lands in a tamper-evident audit log.
- **Keeps serving.** If admin, Postgres or the identity provider goes down, the edge keeps its policy. If Valkey goes down, each limit lets traffic through, returns `503` or counts per replica, as you choose.

## What you can do

### Write rules without code

Build a match from conditions, test it, and see how much traffic it matched and blocked. A rule is an expression plus an action: block, ban, allow, limit, require a JWT, set headers or answer CORS.

<img src="docs/assets/screenshots/rule-editor.png" alt="Rule editor with conditions, the expression they make and the rule's matched and blocked counts" width="900" />

### See what the policy does to each route

Every route the edges served, with its traffic and what each rule did to its requests, step by step.

<img src="docs/assets/screenshots/route-detail.png" alt="Route detail showing traffic and the policy steps applied to its requests" width="900" />

### Respond to an incident

The War room is one screen for an incident: what needs a person, requests by outcome, and where they come from. An optional autopilot adds short-lived rate limits during an attack, each checked by admin and run log-only before it blocks.

<img src="docs/assets/screenshots/warroom.png" alt="War room with requests by outcome and a map of where requests come from" width="900" />

### Ask your AI assistant

Admin is a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server. Connect any MCP client with a read-only token and ask "why did 429s jump on /login?" or "what was published today?". See [Ask admin from an AI assistant](docs/use/mcp.md).

## Why not the CDN or gateway alone

CDN rate limits are counted per location, NGINX counts per server, and gateways such as Envoy, APISIX, Kong and Traefik each fall short somewhere: a fixed algorithm, one Redis call per limit, or blocked traffic when Redis is down. Edge Proxy is not a WAF, CDN or router: keep those for attack rules, bot scores, DDoS absorption and routing. See [Why a custom proxy](docs/why-custom-proxy.md).

## Quick start

Needs Docker with Compose v2 and `make`.

```bash
make demo
```

Then hit the login limit through the edge, with `curl` standing in for the CDN:

```bash
for i in $(seq 1 5); do curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: api.example.com' -H 'CloudFront-Viewer-Address: 203.0.113.9:443' http://127.0.0.1:8080/login; done | sort | uniq -c
```

You should see two `200`s and three `429`s. The admin UI is at `http://127.0.0.1:8081` (user `admin`, password `local-dev-login`), and `make demo-down` removes everything. The demo trusts any peer so `curl` can send the CDN's header; [Get started](docs/get-started.md) explains that and continues with a Valkey outage and a publish and revert.

## Documentation

The full guide is at **<https://chrisleekr.github.io/edge-proxy/>**:

| Section | What's there |
|---|---|
| [**Get started**](docs/get-started.md) | The local demo, the hosted demo and a tour of the admin UI |
| [**Use**](docs/use/cases/index.md) | Use cases, rules, rate limiting, tokens, bots, autopilot, MCP, publishing |
| [**Deploy**](docs/deploy/index.md) | Edge and admin settings, Kubernetes with Helm, capacity planning |
| [**Operate**](docs/operate/monitoring.md) | Monitoring, notifications, runbooks |
| [**Reference**](docs/reference/api.md) | Admin API, expressions, policy fields, glossary |
| [**Build**](docs/build/development.md) | Development, CI and releases, and the full design |

## Develop

```bash
make test   # tests against real Valkey and Postgres, plus the 100% edge coverage gate
make ci     # every gate CI runs
```

`make` lists every target. See [Development](docs/build/development.md).
