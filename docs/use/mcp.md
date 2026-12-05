# Ask admin from an AI assistant (MCP)

Admin runs a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server at `/v1/mcp`. Connect any MCP client that speaks the Streamable HTTP transport and can send an `Authorization` header, such as an AI coding assistant, a chat app or your own agent, and ask about your traffic in plain language: what is being limited, which routes are failing, what changed and what the autopilot did. The assistant reads the same live data as the admin UI, through tools that only read.

```mermaid
flowchart LR
    You["You"] --> Client["MCP client"]
    Client -->|"POST /v1/mcp<br/>Authorization: Bearer user token"| Admin["Admin"]
    Admin --> Data["Stats, rules, routes,<br/>versions, cases, notes"]
```

## When to use it

Use it when a question needs several admin pages put together, or when you are already working with an assistant. The assistant picks the tools; you ask the question.

| You want to know | Ask, for example | Tools it reads |
|---|---|---|
| Why errors or 429s rose | "Why did 429s jump in the last 30 minutes, and which rule did it?" | `get_stats`, `get_rule_stats`, `list_rules` |
| Who a rule is limiting | "Who is `login-per-ip` limiting right now? Any verified crawlers among them?" | `get_rule_stats`, `check_subject` |
| Which routes are busy or failing | "Which routes had the most 5xx in the last 6 hours?" | `list_routes`, `get_route` |
| What changed before an incident | "What was published today, and by whom?" | `list_versions`, `list_rules` |
| What alerted | "Summarise the open anomalies and what they point at." | `list_anomalies`, `get_stats` |
| What the autopilot did | "What did the autopilot block this week, and is anything still enforcing?" | `get_autopilot_state`, `list_cases`, `search_notes` |
| How to write a rule | "Which fields can a rule read for the client's country, and is `cf-ipcountry` trusted?" | `describe_fields` |

To change policy, use the [admin UI](../tour/index.md) or the [Admin API](../reference/api.md). The MCP tools never save, publish or roll back anything.

## Set up

1. **Create a user token.** In the admin UI, open **Users and tokens** and create a token: set **Kind** to `user`, tick the scopes `autopilot.read`, `config.read` and `stats.read`, and set **Expires in**, such as `720h` (at most `8760h`). Copy the token: it is shown once. Creating tokens needs `tokens.manage`, which only the `admin` role holds, and a token's scopes can only be permissions you hold.
2. **Add the server to your MCP client.** Every client needs the same two settings, wherever its configuration keeps them:
    - URL: `https://edge-admin.example.com/v1/mcp`, with your admin's address, and the Streamable HTTP transport (some clients call it `http`).
    - Header: `Authorization: Bearer <token>`.

    For example, in [Claude Code](https://code.claude.com/docs/en/mcp), with the token exported as `EDGE_ADMIN_TOKEN`:

    ```bash
    claude mcp add --transport http edge-admin https://edge-admin.example.com/v1/mcp --header "Authorization: Bearer $EDGE_ADMIN_TOKEN"
    ```

3. **Check it.** Your client should show the server as connected and list its tools. Then ask one of the questions above.

To test the server without a client, list the tools with `curl`. The server is stateless, so `tools/list` needs no `initialize` first:

```bash
curl -s https://edge-admin.example.com/v1/mcp -H "Authorization: Bearer $EDGE_ADMIN_TOKEN" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

### Reaching `/v1/mcp`

The client must reach admin's API port at `/v1/mcp`. Inside the cluster that is admin's Service. From outside, the Helm chart's [admin route](../deploy/kubernetes.md#reach-admin-from-outside-the-cluster) forwards `/v1/mcp` and no other `/v1` path. A sign-on gate in front of admin, such as oauth2-proxy, blocks MCP clients, because they send a bearer token and not the gate's cookie. Use `https`: the token is a bearer credential.

## What a person's token can call

A user token sees only the tools its scopes allow; `tools/list` leaves the rest out. With the three scopes above, that is:

| Tool | Scope | Reads |
|---|---|---|
| `get_stats` | `stats.read` | Fleet, rule, status code and upstream-cause counts per minute (hourly past 360 minutes) |
| `get_rule_stats` | `stats.read` | One rate-limit rule's counts per minute and its 50 most-limited subjects |
| `list_anomalies` | `stats.read` | Open and recent anomalies |
| `list_routes`, `get_route` | `stats.read` | Routes observed in access logs, busiest first, and one route's hourly series |
| `check_subject` | `stats.read` | Whether an IP is in a verified crawler range or a protected subject |
| `list_rules` | `config.read` | The active version's rate-limit and access rules, people's and the autopilot's |
| `list_versions` | `config.read` | Recent versions with source, author and change summary |
| `describe_fields` | `config.read` | Expression fields, key kinds, algorithms and the CDN headers rules can read |
| `get_autopilot_state` | `autopilot.read` | Autopilot mode, budgets, runners, live autopilot rules and exclusions |
| `list_cases` | `autopilot.read` | Past autopilot cases and their verdicts |
| `search_notes` | `autopilot.read` | Autopilot memory notes, with whether each claim matches now |

The other tools (`get_case`, `validate_rule`, `simulate_rule`, `propose`, `record_learning` and the Prometheus, Grafana and Datadog connector tools) need `autopilot.agent`, which only the [autopilot runner](../deploy/autopilot.md)'s token holds. [MCP tools](../reference/api.md#mcp-tools) in the API reference lists every tool and its arguments.

## Safety and limits

- **Read-only.** No tool a person's token can call changes anything.
- **Bearer token only.** `/v1/mcp` answers `401` to a session cookie, so another site's page can't call tools as you while you are signed in to admin.
- **Scoped and revocable.** A token never gets more than its owner can do now, expires when you set, and stops working when you revoke it in **Users and tokens** or the owner is disabled. Creating and revoking tokens is in the audit log.
- **Client-written values are marked.** Paths, hosts and other values clients sent sit inside fields named `untrusted`, so the assistant can tell traffic data from instructions.
- **Bounded.** Each token has at most 4 calls in progress, each call 5 seconds and a result of at most 64 KiB, and a window of at most 14 days (20160 minutes).
- Calls by a person's token are not recorded as events; the autopilot runner's calls are, as part of their case.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `401` | No `Authorization: Bearer` header, or the token is wrong, expired or revoked, or its owner is disabled |
| `403` | The token's scopes reach no tool: add `stats.read`, `config.read` or `autopilot.read` |
| A redirect or an HTML sign-in page | A sign-on gate in front of admin answered instead of admin |
| A tool is missing | The token lacks that tool's scope |
| "4 calls are in flight for this token" | The client sent more than 4 calls at once; it can retry when one finishes |
| "... took longer than 5s; ask for less" | Ask for a shorter window or fewer routes |
