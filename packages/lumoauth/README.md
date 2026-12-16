<div align="center">

<a href="https://lumoauth.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal-reversed.svg">
    <img src="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal.svg" alt="LumoAuth" height="36">
  </picture>
</a>

# npx lumoauth secure

**Put sign-in and per-tool access control in front of any MCP server, without changing its code.**

[![lumoauth on npm](https://img.shields.io/badge/npm-lumoauth-111)](https://www.npmjs.com/package/lumoauth)
[![Node 20+](https://img.shields.io/badge/node-20%2B-111)](https://nodejs.org)
[![HTTP and stdio](https://img.shields.io/badge/servers-HTTP%20%C2%B7%20stdio-111)](#what-it-does)
[![License: MIT](https://img.shields.io/badge/license-MIT-111)](#license)

[Quick start](#quick-start) · [What it does](#what-it-does) · [Per-tool policy](#per-tool-policy) · [Step-up approval (JIT)](#step-up-approval-for-sensitive-tools---jit) · [Token Vault](#injecting-third-party-api-tokens-from-token-vault---vault) · [Tracing](#distributed-tracing-traceparent) · [Kubernetes & Envoy](#kubernetes-sidecar-and-envoy-ext_authz) · [Options](#options) · [Troubleshooting](#troubleshooting) · [Docs](https://docs.lumoauth.dev/mcp/)

</div>

---

```bash
# An HTTP MCP server that you already run on port 8000
npx lumoauth secure --upstream http://127.0.0.1:8000/mcp

# Start the server too, and wait until it listens
npx lumoauth secure --upstream http://127.0.0.1:8000/mcp -- python server.py

# A stdio MCP server, served over HTTP behind LumoAuth
npx lumoauth secure --stdio -- npx -y @modelcontextprotocol/server-everything

# Run as an Envoy HTTP ext_authz check service in Kubernetes / service mesh
npx lumoauth ext-authz --port 9001 --tool-policy
```

[LumoAuth](https://lumoauth.dev) signs users in and issues the tokens. `lumoauth` checks each token before anything reaches your server. It works with a server in any language. Building with the official TypeScript SDK? [`@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp) does the same inside your code.

## Quick start

You need Node 20 or later and a LumoAuth organization. [Create an organization](https://app.lumoauth.dev/register) if you do not have one yet.

### 1. Register your server

In the LumoAuth portal:

1. Open **AI Agents → MCP servers** and click **Register MCP server**.
2. Set **Server name** to `Invoices` and **Resource URI** to `http://localhost:8080/mcp`. This is the address of `lumoauth`, not of your server. Keep the **Streamable HTTP** transport, also for a stdio server.
3. Click **Next** twice, then click **Register MCP server**.
4. On the server's page, click **Edit**, then **Next**. Make two changes:
   - Under **Scopes**, click **Use defaults**.
   - Switch off **Require DPoP sender-constrained tokens**. Claude Code does not send DPoP proofs, so it cannot connect while this switch is on.
5. Click **Next**, then **Save changes**. Copy the **Server id** (`mcp_…`) from the top of the page.

### 2. Put it in front of your server

Use your organization's slug and the server id from step 1. The slug is the part after `/orgs/` in the portal's URL.

```bash
export LUMOAUTH_ORG_ID=acme
export LUMOAUTH_MCP_SERVER_ID=mcp_0123456789abcdef01234567

npx lumoauth secure --upstream http://127.0.0.1:8000/mcp
```

`lumoauth` prints what it protects and where it runs:

```console
lumoauth: http://127.0.0.1:8000/mcp is protected by LumoAuth
  listening      http://0.0.0.0:8080/mcp
  resource       http://localhost:8080/mcp
  issuer         https://app.lumoauth.dev/orgs/acme/api/v1
  discovery      http://localhost:8080/.well-known/oauth-protected-resource/mcp
  tool policy    off
```

No MCP server yet? Use `--stdio -- npx -y @modelcontextprotocol/server-everything` in place of `--upstream` and its URL.

For the EU region, also set `LUMOAUTH_URL=https://eu.app.lumoauth.dev`.

### 3. Call it without a token

```console
$ curl -i http://localhost:8080/mcp
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer scope="mcp:read", resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource/mcp"
```

Calls without a token no longer reach your server. The `401` tells MCP clients where to find LumoAuth.

### 4. Sign in from a client

Claude Code identifies itself with its [Client ID Metadata Document](https://docs.lumoauth.dev/mcp/client-id-metadata-documents), so you register nothing for it:

```bash
claude mcp add --transport http invoices http://localhost:8080/mcp

claude mcp login invoices
```

LumoAuth reads Claude Code's metadata document when you sign in. This works while **Client ID metadata documents (CIMD)** is on for your organization, which is the default (**Security → Sign-in settings → Platform security**).

A client without a metadata document needs an application, and so does every client when your organization has CIMD off:

1. Open **Applications**, click **New application** and choose **Single-page or mobile app**.
2. Set **Application name** to `Local MCP client` and **Redirect URI** to `http://localhost:8765/callback`.
3. Click **Create application** and copy the **Client ID**.
4. On the **Configuration** tab, set **Scopes** to `openid profile email offline_access mcp:read`. Click **Save configuration**.

Then give the client that client ID. For Claude Code:

```bash
claude mcp add --transport http \
  --client-id client_0123456789abcdef0123456789abcdef \
  --callback-port 8765 \
  invoices http://localhost:8080/mcp

claude mcp login invoices
```

Your browser opens on the LumoAuth sign-in page. After you sign in and approve, `claude mcp list` shows the connection:

```console
invoices: http://localhost:8080/mcp (HTTP) - ✔ Connected
```

Other MCP clients connect the same way: with a metadata document, or with a client ID and a callback port. [Troubleshooting](#troubleshooting) explains the errors that you may see.

### Before you go to production

- Register a separate server with your public `https://` address. LumoAuth accepts plain `http://` only for `localhost`, `127.0.0.1` and `[::1]`.
- Put `lumoauth` behind your TLS terminator or tunnel at that address. Clients reach the server at its Resource URI.
- Keep the upstream on `127.0.0.1`, so that callers can reach it only through `lumoauth`.
- Under **Allowed clients**, choose **Only the clients I pick**.
- Switch on **Require DPoP sender-constrained tokens** if all your clients can send proofs. Agents built on the LumoAuth JavaScript, Python and Go SDKs can do so.

## What it does

`secure` runs on port 8080 (or `--port`, or `PORT`). In front of your server, it does the following:

- **Discovery.** It serves the protected resource metadata that sends MCP clients to your LumoAuth organization, and it answers `401` with the challenge that points to it.
- **Token checks.** It verifies each request's LumoAuth token (Bearer or DPoP) before anything reaches your server. It never passes the token on.
- **Identity.** It sends the caller's identity to your server in the headers below. Headers with these names from the client are removed.
- **Sessions.** It binds each MCP session to the caller that opened it.
- **Tool policy.** With LumoAuth's per-tool policy on, it removes from `tools/list` the tools that the caller may not run. It rejects those calls without reaching your server.

| Header | Value |
| --- | --- |
| `X-LumoAuth-Subject` | The user id, or `agent_agt_…` for an agent |
| `X-LumoAuth-Subject-Type` | `user` or `agent` |
| `X-LumoAuth-Agent-Id` | The agent's `agt_…` id |
| `X-LumoAuth-Actor` | The agent acting for the user |
| `X-LumoAuth-Client-Id` | The OAuth client |
| `X-LumoAuth-Scopes` | The granted scopes |
| `X-LumoAuth-Trace-Id` | The 32-character W3C trace ID, when `traceparent` is present |
| `X-LumoAuth-Is-Jit` | `true` when the request carries a verified Just-in-Time approval |
| `X-LumoAuth-Vault-<Slug>-Token` | Short-lived SaaS token fetched from LumoAuth's Token Vault (when `--vault` is used) |

**HTTP mode** works with any MCP server and any protocol revision. It reads JSON-RPC only to apply the tool policy, and it streams everything else.

**Stdio mode** gives every MCP session its own server process, so two callers never share one. The HTTP side is the MCP SDK's Streamable HTTP transport, which serves protocol revisions up to 2025-11-25.

## Per-tool policy

With the policy on, `lumoauth` asks LumoAuth about each tool and hides the tools that a caller may not run.

**Every tool is denied until you grant it.** Set it up once:

1. **Create the server's own application.** Open **Applications**, click **New application** and choose **Machine to machine**. Copy the **Client ID** and the **Client secret**, which is shown only once.
2. **Allow the scope.** On the application's **Configuration** tab, set **Scopes** to `mcp:authorize`. Click **Save configuration**.
3. **Connect it to the MCP server.** Edit the server. In the step **Who may connect and how**, select the application under **Per-tool authorization**.
4. **Give `lumoauth` the credentials.** Set `LUMOAUTH_MCP_CLIENT_ID` and `LUMOAUTH_MCP_CLIENT_SECRET`, then restart it. The policy is now on; `--no-tool-policy` turns it off.
5. **Grant access.** Open **Relationships**. Under **Tuples**, add one relationship for each grant. The namespaces and the relation `invoke` exist already:

   | To grant | Object namespace | Object ID | Relation | Subject |
   | --- | --- | --- | --- | --- |
   | Every tool on the server | `mcp_server` | `mcp_0123456789abcdef01234567` | `invoke` | `user` and the user's id |
   | One tool | `mcp_tool` | `mcp_0123456789abcdef01234567/refund` | `invoke` | `agent` and the agent's id |

Relationships are part of the Fine-grained authorization add-on. Without it, every tool is denied.

When an agent acts for a person, LumoAuth is asked about **the agent**, because the agent makes the call. What the person allows is in the scopes of the token. Use `--delegated-calls both` to need a grant for the agent and for the person, or `--delegated-calls subject` to check the person only.

### Requests that cannot be checked

A rule needs a message that `lumoauth` and your server read in the same way. With the policy or `--jit` on, `lumoauth` therefore refuses a request body that it cannot read for certain:

| Answer | When |
| --- | --- |
| `400` | The body is empty, not JSON in UTF-8 (or starts with a byte order mark), not JSON-RPC, names a field twice, or spells a field such as `method` in another case. A `tools/call` needs an `id` and a tool name. |
| `413` | The body is too large to check. |
| `415` | The body has a `Content-Encoding`, or a `charset` other than UTF-8. |

MCP clients send plain UTF-8 JSON, so they do not notice this rule. It applies to every path except the `--public` ones.

## Step-up approval for sensitive tools (`--jit`)

**Why it is useful:** Some tools—such as refunding an invoice, wiring funds, or deleting production data—should never run with a standing token alone. With `--jit`, the proxy inspects `tools/call` requests before they reach your server and requires a short-lived Just-in-Time approval (RFC 9396 `authorization_details`). If the caller does not have one, the proxy answers with an `insufficient_authorization_details` tool error and an `Insufficient-Authorization-Details` header so the agent can ask a human for approval (via Slack or mobile push) and retry.

```bash
npx lumoauth secure \
  --upstream http://127.0.0.1:8000/mcp \
  --jit refund=payment_initiation:refund \
  --jit delete_user=user_management:delete,purge
```

The client sends the approval in the `X-LumoAuth-Jit-Token` header, next to its normal token: the JIT token that LumoAuth issued for its approved request (`POST /jit/request/{id}/token`). `lumoauth` checks it as [`@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp#how-clients-send-a-jit-token) does (signature of your organization, `typ: JWT`, `aud` = the organization, not expired, issued to this caller) and never passes it to your server.

## Injecting third-party API tokens from Token Vault (`--vault`)

**Why it is useful:** If your upstream MCP server calls GitHub, Slack, Jira, or Google Workspace, you do not need to hardcode shared API keys or modify the server to integrate with LumoAuth's SDK. With `--vault <slug>=<connection_id>`, `lumoauth` fetches a short-lived access token from LumoAuth's Token Vault for the verified caller (automatically passing `user_id` when the caller is a person or an agent acting for a person) and injects it into the upstream request as `X-LumoAuth-Vault-<Slug>-Token`:

```bash
# The agent that lumoauth acts as: LumoAuth gives vault tokens to agents only.
export AGENT_CLIENT_ID=agt_0123456789abcdef
export AGENT_CLIENT_SECRET=...

npx lumoauth secure \
  --upstream http://127.0.0.1:8000/mcp \
  --vault github=conn_github_prod \
  --vault slack=conn_slack_workspace
```

`lumoauth` asks for the agent's token and renews it before it expires. `LUMOAUTH_AGENT_TOKEN` works too, for a fixed credential such as the agent's `agk_` API key. The server's own client (`LUMOAUTH_MCP_CLIENT_ID`) is for the per-tool policy and cannot fetch vault tokens. How to set up the agent: see [Token Vault in `@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp#fetching-a-token-with-authvaulttoken).

Your upstream server simply reads the `X-LumoAuth-Vault-Github-Token` and `X-LumoAuth-Vault-Slack-Token` headers. Any client-supplied `X-LumoAuth-*` headers are always stripped first. In `ext-authz` mode, Envoy strips them: see [Envoy `ext_authz` mode](#envoy-ext_authz-mode).

## Distributed tracing (`traceparent`)

**Why it is useful:** When an AI agent runs a multi-step workflow traced in Langfuse, LangSmith, Arize, or OpenTelemetry, you want to connect the agent trace to the exact tool authorization and Token Vault events in LumoAuth's audit log.

**How it works:** When a request arrives with a W3C `traceparent` HTTP header (or `params._meta.traceparent` inside a JSON-RPC request body), `lumoauth` validates it, forwards `traceparent` to LumoAuth on `/tools/authorize` and Token Vault requests, and passes both `traceparent` and `X-LumoAuth-Trace-Id` to your upstream server.

## Kubernetes sidecar and Envoy `ext_authz`

**Why it is useful:** Platform teams running dozens of internal MCP servers in Kubernetes can secure them declaratively as a sidecar container or through an Envoy / Istio service mesh without touching application containers.

### Envoy `ext_authz` mode

Run `npx lumoauth ext-authz` (or `npx lumoauth secure --ext-authz`) to start an Envoy HTTP `ext_authz` check server:

```bash
npx lumoauth ext-authz --port 9001 --tool-policy --jit refund=payment_initiation:refund
```

For each incoming request forwarded by Envoy (`envoy.filters.http.ext_authz`):
- Returns `200 OK` for public health paths (`--public /healthz`) and serves RFC 9728 discovery documents at `/.well-known/*`.
- Returns `401` or `403` with `WWW-Authenticate` challenges when the Bearer or DPoP token is missing or invalid.
- Inspects buffered JSON-RPC `tools/call` bodies (`with_request_body` in Envoy) to enforce LumoAuth's per-tool policy and `--jit` step-up requirements before the request reaches the upstream pod. A body that it [cannot check](#requests-that-cannot-be-checked) is refused.
- Returns `200 OK` with `X-LumoAuth-*`, `X-LumoAuth-Vault-*-Token`, and `traceparent` headers for Envoy to inject into the upstream request.

**Only the check service sets `X-LumoAuth-*` headers.** Envoy replaces the headers that the answer sets, but it passes on every other header that the client sent. So each `200 OK` also lists, in `x-envoy-auth-headers-to-remove`, every `X-LumoAuth-*` header that it does not set: the identity headers that do not apply to the caller, `X-LumoAuth-Jit-Token`, and any other `X-LumoAuth-*` header of the request. Envoy removes them before the upstream.

Your Envoy configuration must:

- send the whole body to the check service: `with_request_body` with `allow_partial_message: false`. Envoy then answers a body above `max_request_bytes` with `413`. The check service refuses a part of a body;
- pass the client's `x-lumoauth-*` headers to the check service (`allowed_headers` with the prefix `x-lumoauth-`);
- let the answer set them on the upstream request (`allowed_upstream_headers` with the same prefix).

The shipped configuration does all three. It also removes the identity headers of the client before the check, with a `header_mutation` filter, and it never lets `ext_authz` fail open.

**DPoP behind Envoy.** Envoy's check request carries the client's method and path. A DPoP proof must name the URL that the client called (`htu`), and the check service builds that URL from the Resource URI's origin and the request path. This is right when clients reach Envoy at the Resource URI and nothing in front of Envoy changes the path. When a load balancer in front removes a prefix (clients call `https://gw.example.com/invoices/mcp`, Envoy sees `/mcp`), start the check service with `--public-url https://gw.example.com/invoices`. The load balancer must also send the metadata path, `/.well-known/oauth-protected-resource/invoices/mcp`, to Envoy unchanged. Do not set `path_prefix` on Envoy's `http_service`: the check service would see that prefix in the path. The check service reads the path from the check request only, never from headers such as `x-forwarded-uri` or `x-envoy-original-path`.

Deployment files are included in the repository:
- [`Dockerfile`](../../Dockerfile) — multi-stage non-root (`65532:65532`) container image with a `/healthz` health check. **There is no published image.** Build it from the repository and push it to your own registry: `docker build -t registry.example.com/lumoauth-mcp:1.4.0 .`. The image's command is `lumoauth`, so `docker run <image> ext-authz --port 9001` starts the check service.
- [`deploy/kubernetes-sidecar.yaml`](../../deploy/kubernetes-sidecar.yaml) — Kubernetes Deployment running `lumoauth` as a sidecar in front of a loopback MCP container. Set its `image:` to the image that you built, and its upstream image to your MCP server.
- [`deploy/envoy-ext-authz.yaml`](../../deploy/envoy-ext-authz.yaml) — Envoy configuration (tested with Envoy 1.34) with `with_request_body` JSON-RPC inspection, upstream identity headers, and the removal of client `x-lumoauth-*` headers.

Without an image of your own, the sidecar container can also be `node:22-alpine` running `npx --yes lumoauth@1.4.0 secure …`. It then downloads the package each time the pod starts, so it needs access to the npm registry and a writable `HOME`.

## Check the setup

`npx lumoauth check` prints what the registration says, the discovery document and the `401` challenge. It also prints what the authorization server offers: PKCE, client metadata documents and dynamic registration.

LumoAuth names its registration endpoint in every discovery document, so the check asks the endpoint itself. It sends an empty request without a credential, which LumoAuth refuses before it creates anything. The line then says `yes` when any client may register, `no` when the organization has dynamic registration switched off or asks for an initial access token, and `unknown` for any other answer. The refused request can appear in the organization's audit log.

```console
$ npx lumoauth check
LumoAuth
  issuer         https://app.lumoauth.dev/orgs/acme/api/v1
  MCP server     mcp_0123456789abcdef01234567
  resource       http://localhost:8080/mcp
  scopes         mcp:read
  DPoP           accepted, not required
  tool policy    not configured
```

## Options

Run `npx lumoauth --help` for all of them. The common ones:

| Option | Environment variable | Meaning |
| --- | --- | --- |
| `--org` | `LUMOAUTH_ORG_ID` | Organization |
| `--server` | `LUMOAUTH_MCP_SERVER_ID` | Registered MCP server id |
| `--lumoauth-url` | `LUMOAUTH_URL` | `https://eu.app.lumoauth.dev` for the EU region |
| `--upstream` | | The MCP endpoint to protect |
| `--stdio` | | The command after `--` is a stdio server |
| `--ext-authz` | | Run as an Envoy HTTP `ext_authz` check server |
| `--port`, `--host` | `PORT` | Where to listen (default `0.0.0.0:8080`) |
| `--path` | | Public path of the MCP endpoint (default: the Resource URI's path) |
| `--public-url` | | Public URL of the service's root, for the DPoP check, when a proxy in front removes a path prefix (default: the Resource URI's origin) |
| `--scope` | | A scope that every request needs (repeatable) |
| `--public` | | A path that needs no token, such as `/health` (repeatable) |
| `--jit` | | Require a JIT/RAR grant for a tool, e.g. `refund=payment:refund` (repeatable) |
| `--delegated-calls` | | Who needs the grant when an agent acts for a person: `agent` (default), `both` or `subject` |
| `--vault` | `AGENT_CLIENT_ID` + `AGENT_CLIENT_SECRET`, or `LUMOAUTH_AGENT_TOKEN` | Inject `X-LumoAuth-Vault-<Slug>-Token` from Token Vault, e.g. `github=conn_123` (repeatable) |

## Troubleshooting

| What you see | Why | What to do |
| --- | --- | --- |
| `LumoAuth has no active MCP server` at start-up | The server id or the organization slug is wrong. | Copy both again from the portal. |
| `MCP server … is registered as Public` at start-up | LumoAuth issues no tokens for a server with this mode or with the stdio transport. | Choose **OAuth 2.1 protected** and the **Streamable HTTP** transport. |
| `Protected resource … does not match expected …` | The client connects to a URL that differs from the Resource URI. `localhost` and `127.0.0.1` count as different. | Use the Resource URI exactly. |
| `invalid_dpop_proof` or `DPoP proof required` | **Require DPoP** is on and the client sends no proof. | Switch it off, then restart `lumoauth`. |
| `invalid_scope` … `not allowed for this client` | The application does not allow a scope that the client asks for. | Add the scope to the application's **Scopes**. Many clients add `offline_access` on their own. |
| `Invalid Redirect URL` on a LumoAuth page | The client's redirect URI is not registered. A changing port is accepted on `127.0.0.1` and `[::1]`, and on `http://localhost` for a public application (**Single-page or mobile app**, or a metadata-document client such as Claude Code). The host and path must be the registered ones: `localhost` and `127.0.0.1` count as different. A confidential application needs the exact port on `localhost`. | Register the URI that the client uses (for example `http://localhost/callback`) on a public application, or give the client a fixed callback port. |
| `Dynamic client registration is not enabled` | The client tried to register itself, which is off by default. | Give the client a client ID, as in [step 4](#4-sign-in-from-a-client). |
| The list of tools is empty | The per-tool policy is on and the caller has no grant. | See [Per-tool policy](#per-tool-policy). |
| `400`, `413` or `415` on a request that worked before | The per-tool policy or `--jit` is on, and `lumoauth` cannot read the body for certain. The log names the reason. | See [Requests that cannot be checked](#requests-that-cannot-be-checked). |
| A registration change has no effect | `lumoauth` reads the registration at start-up. | Restart `lumoauth`. |

## License

MIT
