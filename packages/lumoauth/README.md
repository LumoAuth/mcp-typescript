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

[Quick start](#quick-start) · [By hand](#set-it-up-by-hand) · [What it does](#what-it-does) · [Server key](#the-server-key) · [Tool pinning](#tool-pinning) · [Stops](#how-fast-a-stop-takes-effect) · [Per-tool grants](#per-tool-grants) · [Step-up approval (JIT)](#step-up-approval-for-sensitive-tools---jit) · [Token Vault](#injecting-third-party-api-tokens-from-token-vault---vault) · [Tracing](#distributed-tracing-traceparent) · [Reports](#what-the-package-reports-to-lumoauth) · [Kubernetes & Envoy](#kubernetes-sidecar-and-envoy-ext_authz) · [Agent for an application](#give-an-application-an-agent-init) · [Options](#options) · [Troubleshooting](#troubleshooting) · [Docs](https://docs.lumoauth.dev/mcp/)

</div>

---

```bash
# Start here: sign in once, and a protected MCP server runs on this computer
npx lumoauth dev

# An HTTP MCP server that you already run on port 8000
npx lumoauth secure --upstream http://127.0.0.1:8000/mcp

# Start the server too, and wait until it listens
npx lumoauth secure --upstream http://127.0.0.1:8000/mcp -- python server.py

# A stdio MCP server, served over HTTP behind LumoAuth
npx lumoauth secure --stdio -- npx -y @modelcontextprotocol/server-everything

# Run as an Envoy HTTP ext_authz check service in Kubernetes / service mesh
npx lumoauth ext-authz --port 9001

# An application whose agent calls tools: give the project an agent in LumoAuth
npx lumoauth init
```

[LumoAuth](https://lumoauth.dev) signs users in and issues the tokens. `lumoauth` checks each token before anything reaches your server. It works with a server in any language.

With the server key in `LUMOAUTH_MCP_SERVER_KEY`, the same command does more, and it needs no extra flag. LumoAuth confirms each token before a tool runs, so a stopped agent loses access within seconds. A new or changed tool is withheld until an administrator approves it, and each tool runs only for the callers that hold a grant. Building with the official TypeScript SDK? [`@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp) does the same inside your code.

## Quick start

You need Node 20 or later.

```bash
npx lumoauth dev
```

Your browser opens. Sign in or sign up there, and approve the connection once. `lumoauth` then registers a server for `http://localhost:8080/mcp`, gets its key and starts it. Without more options it runs a small demo server with three tools. Everyone may use the first one, only you may use the second one, and the third one is blocked. The terminal shows each decision when a client calls a tool.

To protect your own server, give its address, or the command that starts it:

```bash
npx lumoauth dev --upstream http://127.0.0.1:8000/mcp
npx lumoauth dev --stdio -- npx -y @modelcontextprotocol/server-everything
```

Then connect a client, as in [step 4](#4-sign-in-from-a-client). On a localhost address you may call every tool at once, and an edited tool needs no approval. Agents and other people need a grant for a tool that changes something.

`lumoauth dev` stores the server id and the key in `~/.lumoauth/dev.json`, which only your user can read. The next run uses them and needs no browser. `LUMOAUTH_DEV_HOME` names another directory for the file.

`lumoauth dev` can also say why LumoAuth refused a request. Create an API key in the portal with the scope `admin:analytics:read`, and set it as `LUMOAUTH_API_KEY` before you start. After the start, and when a tool call is refused, the terminal then shows the cause and the fix in two lines:

```text
  LumoAuth: A connection to Local MCP server was refused: The client asked for a token for another address than the one that is registered.
  → Give the client the registered address. https://app.lumoauth.dev/orgs/acme/portal/mcp-servers/mcp_…
```

Each explanation is printed once per run. Without the key, `lumoauth dev` prints no explanation, and nothing else changes. The key is sent to LumoAuth only, and the MCP server that `lumoauth` starts does not get it. The portal shows the same explanation on its home page.

## Set it up by hand

For a public address, or to choose each setting, register the server yourself. You need a LumoAuth organization. [Create an organization](https://app.lumoauth.dev/register) if you do not have one yet.

### 1. Register your server

In the LumoAuth portal:

1. Open **AI Agents → MCP servers** and click **Register MCP server**.
2. Set **Server name** to `Invoices` and **Resource URI** to `http://localhost:8080/mcp`. This is the address of `lumoauth`, not of your server. Keep the **Streamable HTTP** transport, also for a stdio server. Click **Next**.
3. Under **Scopes**, click **Use defaults**. Under **Per-tool grants**, tick **Read-only tools for everyone who can sign in**.
4. Click **Next**, then click **Register MCP server**. LumoAuth opens the **Server key** page.
5. Click **Create server key**. Copy the line that starts with `export LUMOAUTH_MCP_SERVER_KEY=`. LumoAuth shows the key once.
6. Open the server's page and copy the **Server id** (`mcp_…`) from the top.

A newly registered server has **Per-tool grants** on, so the server key is part of the first run. Without the key, `lumoauth` cannot ask LumoAuth about a tool, and it rejects every tool call. [The server key](#the-server-key) explains what the key is for.

**Require DPoP** is off for a new MCP server on every path: the portal wizard, the Get started page, the Admin API and the CLI. Switch it on when every client that connects sends DPoP proofs. Claude Code sends none (tested with version 2.1.358), so a server that requires DPoP refuses it. [MCP client compatibility](https://docs.lumoauth.dev/cli/mcp-client-compatibility) lists what is known about other clients.

### 2. Put it in front of your server

Use your organization's slug, the server id and the server key from step 1. The slug is the part after `/orgs/` in the portal's URL. Paste the `export LUMOAUTH_MCP_SERVER_KEY=…` line that you copied.

```bash
export LUMOAUTH_ORG_ID=acme
export LUMOAUTH_MCP_SERVER_ID=mcp_0123456789abcdef01234567
export LUMOAUTH_MCP_SERVER_KEY=lmsk_…

npx lumoauth secure --upstream http://127.0.0.1:8000/mcp
```

`lumoauth` prints what it protects and where it runs. The last line states which protections are on:

```console
lumoauth: http://127.0.0.1:8000/mcp is protected by LumoAuth
  listening      http://0.0.0.0:8080/mcp
  resource       http://localhost:8080/mcp
  issuer         https://app.lumoauth.dev/orgs/acme/api/v1
  discovery      http://localhost:8080/.well-known/oauth-protected-resource/mcp
LumoAuth: server mcp_0123456789abcdef01234567 active; stop checks on (5 s / 60 s); tool pinning enforce (3 approved, 0 withheld); per-tool grants on
```

The server key is a secret. `lumoauth` reads it from the environment only. It has no flag for the key, because a flag shows in the process list of the machine.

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

The client lists the tools that you may run. Step 1 allowed the read-only tools for everyone who can sign in, so you see the tools whose definition has `readOnlyHint: true`. Every other tool needs a grant: see [Per-tool grants](#per-tool-grants).

Other MCP clients connect the same way: with a metadata document, or with a client ID and a callback port. [Troubleshooting](#troubleshooting) explains the errors that you may see.

### Before you go to production

- Register a separate server with your public `https://` address. LumoAuth accepts plain `http://` only for `localhost`, `127.0.0.1` and `[::1]`.
- Put `lumoauth` behind your TLS terminator or tunnel at that address. Clients reach the server at its Resource URI.
- Keep the upstream on `127.0.0.1`, so that callers can reach it only through `lumoauth`.
- Under **Allowed clients**, choose **Only the clients I pick**.
- Switch on **Require DPoP sender-constrained tokens** when every client that connects sends DPoP proofs. Agents built on the LumoAuth JavaScript, Python and Go SDKs send them.
- Give the production server its own server key, and pass it to `lumoauth` from your secrets manager.

## What it does

`secure` runs on port 8080 (or `--port`, or `PORT`). In front of your server, it does the following:

- **Discovery.** It serves the protected resource metadata that sends MCP clients to your LumoAuth organization, and it answers `401` with the challenge that points to it.
- **Token checks.** It verifies each request's LumoAuth token (Bearer or DPoP) before anything reaches your server. It never passes the token on.
- **Identity.** It sends the caller's identity to your server in the headers below. Headers with these names from the client are removed.
- **Sessions.** It binds each MCP session to the caller that opened it.
- **Stop checks.** With the server key, LumoAuth confirms each token before a tool runs. See [How fast a stop takes effect](#how-fast-a-stop-takes-effect).
- **Tool pinning.** With the server key, a new or changed tool is withheld until an administrator approves it. See [Tool pinning](#tool-pinning).
- **Per-tool grants.** It removes from `tools/list` the tools that the caller may not run. It rejects those calls without reaching your server. See [Per-tool grants](#per-tool-grants).
- **Limits and approvals.** It rejects a call above a limit that an administrator set in LumoAuth, and LumoAuth confirms a person's approval for each call. See [Limits](#limits) and [Step-up approval](#step-up-approval-for-sensitive-tools---jit).
- **Outcome reports.** With the server key, LumoAuth records whether an allowed call succeeded. See [What the package reports to LumoAuth](#what-the-package-reports-to-lumoauth).
- **The registration.** It reads the registration again every minute while requests arrive. A changed scope, a changed **Require DPoP** switch or a suspended server applies without a restart.

| Header | Value |
| --- | --- |
| `X-LumoAuth-Subject` | The user id, or `agent_agt_…` for an agent |
| `X-LumoAuth-Subject-Type` | `user` or `agent` |
| `X-LumoAuth-Agent-Id` | The agent's `agt_…` id |
| `X-LumoAuth-Actor` | The agent acting for the user |
| `X-LumoAuth-Client-Id` | The OAuth client |
| `X-LumoAuth-Scopes` | The granted scopes |
| `X-LumoAuth-Trace-Id` | The 32-character W3C trace ID of the request: the client's, or the one that `lumoauth` started |
| `X-LumoAuth-Is-Jit` | `true` when the request carries a verified JIT token in `X-LumoAuth-Jit-Token`: a person's approval |
| `X-LumoAuth-Vault-<Slug>-Token` | Short-lived SaaS token fetched from LumoAuth's Token Vault (when `--vault` is used) |

**HTTP mode** works with any MCP server and any protocol revision. Without a server key, it reads JSON-RPC only to apply the tool policy, and it streams everything else. With a server key, it reads every request and every answer of your server, JSON and event streams, so that no tool list passes unchecked.

**Stdio mode** gives every MCP session its own server process, so two callers never share one. The HTTP side is the MCP SDK's Streamable HTTP transport, which serves protocol revisions up to 2025-11-25.

## The server key

The server key is the credential with which `lumoauth` asks LumoAuth as the MCP server itself. Each MCP server has its own key. Create it on the server's page in the portal, under **Server key**, and set it as `LUMOAUTH_MCP_SERVER_KEY`.

`lumoauth` never sends the key. For each request to LumoAuth, it signs a new assertion with the key, and LumoAuth holds only the public half. An assertion is valid for 60 seconds and for one request. `lumoauth` never writes the key or an assertion to the log.

With the key, `secure` adds three protections without any flag: [stop checks](#how-fast-a-stop-takes-effect), [tool pinning](#tool-pinning) and [per-tool grants](#per-tool-grants). LumoAuth also records in the audit log which requests `lumoauth` refused, and what became of each call that it allowed. See [What the package reports to LumoAuth](#what-the-package-reports-to-lumoauth).

To replace a key, create a new one on the same page. The earlier key stays valid for a limited time, which the page states, so you can deploy the new key without a gap.

When the registration needs the key and `lumoauth` has none, it rejects every tool call with this text, and it writes the same text to the log at start-up:

```text
This MCP server's registration needs its server key, so tool calls are refused. Set LUMOAUTH_MCP_SERVER_KEY to the key from the MCP server's page in the LumoAuth portal ('Server key'), or switch off 'Per-tool grants' there.
```

A registration needs the key when **Per-tool grants** is on and the server has no OAuth client of the [earlier set-up](#the-earlier-set-up-client-credentials). It also needs the key from the first time that the server used its key, and the client credentials do not replace the key then. `tools/list` still answers in that state.

## Tool pinning

A tool's description and schema are instructions to the model. A server, or one of its dependencies, can change them after you reviewed the tool. Tool pinning makes such a change visible, and by default it withholds the tool.

`lumoauth` computes a SHA-256 hash of each tool definition and reports the tool list to LumoAuth. The hash covers the name, the title, the description, the input and output schemas and the annotations. `lumoauth` reads the list in three places:

- At start-up, `secure --upstream` connects to your server as an MCP client of its own and asks for `tools/list`. This request carries no token and no identity headers.
- It checks every `tools/list` answer that passes through, as JSON or in an event stream.
- When your server sends `notifications/tools/list_changed`, `lumoauth` asks for the list again itself, and it passes the notification on to the client.

With `--stdio`, `lumoauth` asks each new server process for its list after the handshake. The process does not get the credentials of `lumoauth` in its environment. A process of the same user can still read them from the system, so run a server that you do not trust as another user.

LumoAuth approves the first complete list as it is. Every later change needs an administrator's approval:

- A tool that is new, or whose definition changed, is removed from `tools/list`. A call to it gets the error `Tool '<name>' is not approved yet: its definition is new or changed. An administrator approves it in LumoAuth.` The call does not reach your server.
- The log of `lumoauth` names each withheld tool once, with the address of the review page.
- A tool name that LumoAuth can grant has at most 80 bytes of UTF-8 and holds none of `/`, `:`, `#` and `*`. It also holds no control character, such as a line feed or a tab. A tool with another name is still reported, and the log has one warning for it. LumoAuth never approves or grants such a tool, so rename it.
- The administrator approves the definition on the server's page, under **Tools**. The approval applies within about a minute, without a restart.
- A call to a tool name that was in no list is refused too. `lumoauth` first asks your server for its list, in case the tool is new.

The setting **When a tool is new or its definition changes** on the same page has two values. **Withhold it until an administrator approves it** is the behaviour above. With **Record changes only**, the tool stays available, and the change appears in the audit log.

A deployment that changes a tool therefore needs an approval before callers can use that tool. The tools that did not change stay available.

Tool pinning works when your server lists the same tools for every caller. A server that lists other tools for each caller makes the reported list change with each caller.

## How fast a stop takes effect

An access token stays valid until it expires. With the server key, `lumoauth` also asks LumoAuth whether the token is still active. LumoAuth answers "no" after you stop an agent, block a user or revoke a token.

| Request | A stop takes effect within |
| --- | --- |
| A call to a tool that can change something | 5 seconds |
| A call to a read-only tool, `tools/list` and every other request | 60 seconds |
| Any request, without a server key | the lifetime of the token: 10 minutes by default for a new server, 1 hour for a server registered earlier |

A tool counts as read-only when its definition says so with `readOnlyHint: true` and LumoAuth's kind for it is `read`. A tool of every other [kind](#per-tool-grants) counts as a tool that can change something. `lumoauth` reuses a positive answer for 5 seconds before a state-changing call and for 60 seconds otherwise, so most requests need no call to LumoAuth. A stopped token gets `401` with `The access token is no longer active`.

The caller's token goes to LumoAuth for this check and nowhere else. `lumoauth` never passes it to your server.

`--no-stop-checks` switches the checks off. `lumoauth` then states at start-up that a stopped caller keeps access until its token expires.

## When LumoAuth cannot be reached

The token check itself needs no call to LumoAuth: `lumoauth` verifies the signature with the organization's keys, which it caches. The other checks behave as follows during an outage.

| Check | During an outage |
| --- | --- |
| Stop check for a read-only tool, `tools/list` and other requests | The request passes on the local token check. |
| Stop check for a state-changing tool | The call passes for 30 seconds after LumoAuth last confirmed the same token. After that it is refused with `LumoAuth cannot be reached, so this tool is refused. Try again shortly.` |
| Per-tool grants | An answer from the last 30 seconds is reused. Without one, the tool is refused. |
| A tool that a limit counts | The tool is refused, because LumoAuth is asked before every call. |
| The confirmation of an approval | The tool is refused with `LumoAuth did not confirm the approval, so the tool was not run.` There is no grace time. |
| Outcome reports | A report is sent once more and then dropped. No tool call fails for it. |
| Tool pinning | Approved tools stay available. A new or changed tool stays withheld. |
| The registration | The last settings stay in force, and the log states the outage once. |

`--outage-grace <seconds>` (or `LUMOAUTH_MCP_OUTAGE_GRACE`) sets the 30 seconds. With `0`, a state-changing call is refused as soon as LumoAuth cannot confirm the token.

When `lumoauth` starts with a key and cannot read its settings from LumoAuth at all, it rejects tool calls and returns an empty tool list until the first successful read. The same applies when LumoAuth does not accept the key, and the log then says where to find the key.

<a id="per-tool-policy"></a>

## Per-tool grants

With **Per-tool grants** on, LumoAuth determines for each tool who may call it. `lumoauth` asks LumoAuth with the server key, and it hides the tools that a caller may not run. It asks as the MCP server itself and never forwards the caller's token.

**A tool that no rule and no grant allows is refused.** The switch is on for a newly registered server. You manage it on the server's page in the portal, under **Per-tool grants**, and `lumoauth` follows a change within about a minute. No flag is needed.

LumoAuth sorts every tool into one of six kinds:

| Kind | Tools of this kind |
| --- | --- |
| `read` | Tools that only read |
| `write` | Tools that create or change data |
| `execute` | Tools that run code or commands, and tools that are not recognised |
| `external` | Tools that send data out or act toward other people and systems |
| `destructive` | Tools that delete data or cannot be undone |
| `admin` | Tools that change settings, permissions or credentials |

LumoAuth suggests the kind from the tool's name and its annotations when an administrator approves the definition. A tool needs `readOnlyHint: true` for the kind `read`, and `destructiveHint: true` always gives the kind `destructive`. An administrator can set the kind of a tool in the portal.

Each kind has one rule on the server's page:

| Rule in the portal | Effect |
| --- | --- |
| **Needs a grant** | The caller needs a grant for the tool or for the whole server. Every kind starts with this rule. |
| **Everyone who can sign in** | Every caller with a valid token may run the tool. Only the kind `read` can have this rule. |
| **Asks a person** | An agent needs a person's approval for the call. A person who calls directly needs a grant. |
| **Blocked** | Nobody may run the tool. |

The kinds `execute`, `external` and `admin` use the rule for `write` until an administrator gives them their own rule. The registration form offers three starting rules. Its tick **Read-only tools for everyone who can sign in** gives the kind `read` the rule **Everyone who can sign in**.

**Asks a person** works on every plan. On the Business plan, which includes separation of duties for agent approvals, a person other than the agent's owner approves each call. On the Developer and Pro plans the owner of the agent may also decide a call, and needs the permission `jit.approve` for it. A call that waits for a person counts as one of the requests that the plan includes each month. See [Approval of MCP tool calls by the owner](https://docs.lumoauth.dev/agents/jit#owner-approval).

For everything else, grant tools to an agent or a person under **Grant tools to an agent or a person** on the same page. The list offers the tools that `lumoauth` reported. You can grant single tools, or every tool of the server. Per-tool grants are available on every plan.

A refused call becomes a tool error that the model can read: `LumoAuth policy does not allow this caller to run '<name>'. An administrator grants the tool in LumoAuth.` The call does not reach your server.

For a tool whose rule is **Asks a person**, an agent gets the error `insufficient_authorization_details` with a hint of type `mcp_tool`. The agent asks for that approval and sends it in the `X-LumoAuth-Jit-Token` header, as described in [Step-up approval for sensitive tools](#step-up-approval-for-sensitive-tools---jit).

When an agent acts for a person, LumoAuth is asked about **the agent**, because the agent makes the call. What the person allows is in the scopes of the token. Use `--delegated-calls both` to need a grant for the agent and for the person, or `--delegated-calls subject` to check the person only.

`--tool-policy` keeps the grants on whatever the switch of the registration says. `--no-tool-policy` applies only without a server key: with a key, the registration's switch stays in force.

### Limits

An administrator can limit how often a tool runs, for example five refunds in an hour for each agent. LumoAuth counts the calls, and `lumoauth` needs no flag for it. For a tool that a limit counts, `lumoauth` asks LumoAuth before every call and keeps no answer.

A call above the limit does not reach your server. The client receives a tool error with LumoAuth's sentence and the time to wait:

```text
Limit reached: At most 5 times mcp:mcp_billing:refund per hour for each agent. Used 5; this call asks for 1 more. Try again in 120 seconds.
```

The answer also has a `Retry-After` header, and the result carries `_meta` with `error: "limit_exceeded"`, `retry_after` and `limit_id`. `tools/list` still shows a tool whose limit is reached.

### The earlier set-up: client credentials

Before the server key, `lumoauth` asked LumoAuth with an OAuth client of the server. This set-up still works, and it does not change when you update the package. It gives per-tool grants only: stop checks, tool pinning, limits and outcome reports need the server key.

1. **Create the server's own application.** Open **Applications**, click **New application** and choose **Machine to machine**. Copy the **Client ID** and the **Client secret**, which is shown only once.
2. **Allow the scope.** On the application's **Configuration** tab, set **Scopes** to `mcp:authorize`. Click **Save configuration**.
3. **Connect it to the MCP server.** Edit the server. Under **Per-tool grants**, open **Earlier set-up: an OAuth client instead of the server key** and select the application.
4. **Give `lumoauth` the credentials.** Set `LUMOAUTH_MCP_CLIENT_ID` and `LUMOAUTH_MCP_CLIENT_SECRET`, then restart it. The policy is now on for every tool; `--no-tool-policy` turns it off.
5. **Grant access.** Grant the tools on the server's page, under **Per-tool grants**. LumoAuth stores each grant as a relationship with the relation `invoke`:

   | To grant | Object namespace | Object ID | Relation | Subject |
   | --- | --- | --- | --- | --- |
   | Every tool on the server | `mcp_server` | `mcp_0123456789abcdef01234567` | `invoke` | `user` and the user's id |
   | One tool | `mcp_tool` | `mcp_0123456789abcdef01234567/refund` | `invoke` | `agent` and the agent's id |

A direct grant works on every plan. A grant that follows from other relationships, such as a group of people, is part of the Fine-grained authorization add-on.

When both the server key and the client credentials are set, `lumoauth` uses the server key, and the policy stays on for every tool as before.

### Requests that cannot be checked

A rule needs a message that `lumoauth` and your server read in the same way. With a server key, the per-tool policy or `--jit`, `lumoauth` therefore rejects a request body that it cannot read for certain:

| Answer | When |
| --- | --- |
| `400` | The body is empty, not JSON in UTF-8 (or starts with a byte order mark), not JSON-RPC, names a field twice, or spells a field such as `method` or `arguments` in another case. A `tools/call` needs an `id` and a tool name. |
| `413` | The body is too large to check. |
| `415` | The body has a `Content-Encoding`, or a `charset` other than UTF-8. |

MCP clients send plain UTF-8 JSON, so they do not notice this rule. It applies to every request except a `GET` or `HEAD` of a `--public` path.

With a server key, the same care applies to the answers of your server, because a tool list can arrive in any of them. `lumoauth` answers `502` when your server sends a successful answer that claims to be JSON and is not. In an event stream, it drops a message that is not JSON and writes one line to the log.

## Step-up approval for sensitive tools (`--jit`)

**Why it is useful:** Some tools should never run with a standing token alone, such as a tool that refunds an invoice, sends money or deletes production data. With `--jit`, the proxy inspects `tools/call` requests before they reach your server and requires a short-lived Just-in-Time approval (RFC 9396 `authorization_details`). If the caller does not have one, the proxy answers with an `insufficient_authorization_details` tool error and an `Insufficient-Authorization-Details` header so the agent can ask a human for approval (via Slack or mobile push) and retry.

```bash
npx lumoauth secure \
  --upstream http://127.0.0.1:8000/mcp \
  --jit refund=payment_initiation:refund \
  --jit delete_user=user_management:delete,purge
```

The client sends the approval in the `X-LumoAuth-Jit-Token` header, next to its normal token: the JIT token that LumoAuth issued for its approved request (`POST /jit/request/{id}/token`). `lumoauth` checks it as [`@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp#how-clients-send-a-jit-token) does (signature of your organization, `typ: JWT`, `aud` = the organization, not expired, issued to this caller) and never passes it to your server.

**What counts as an approval.** An approval is a just-in-time grant that LumoAuth issued for one approved request, sent in `X-LumoAuth-Jit-Token`. Only that token satisfies `--jit` and the rule **Writes ask a person**. `authorization_details` in the access token itself do not: they are a consent from sign-in, and LumoAuth cannot bind them to one call. The caller then gets the same `insufficient_authorization_details` error as a caller without an approval.

**LumoAuth confirms the approval for each call.** Before a call reaches your server, `lumoauth` asks LumoAuth to redeem the approval for this exact call. It sends the JIT token to `POST {issuer}/jit/redeem`, with a SHA-256 digest of the tool name and the arguments as the client sent them. The arguments themselves are not sent. The call passes only after LumoAuth confirmed the approval. `lumoauth` makes one attempt and waits 5 seconds at most. The caller's access token is never sent to `jit/redeem`.

A person can approve one call, a number of uses, or an amount. LumoAuth therefore rejects a second use and a call with other arguments:

| The tool error starts with | Why |
| --- | --- |
| `This approval was used already.` | The approval has no use left. |
| `The approval is for another call` | The arguments differ from the approved ones. |
| `This approval is no longer active.` | The approval expired or was revoked. |
| `The approval does not cover the amount of this call` | The amount is above the approved one, or the currency differs. |
| `Limit reached: …` | The call is above a limit that an administrator set in LumoAuth. |
| `LumoAuth did not confirm the approval, so the tool was not run.` | LumoAuth gave no answer, or an answer that is not a confirmation. |

The first three errors carry the `authorization_details_hint` again, so the agent can ask for a new approval in the same way.

**The amount of a call (`--jit-amount`).** When an approval carries an amount, LumoAuth compares it with the amount of the call. Name the two arguments of the tool that hold the amount and the currency:

```bash
npx lumoauth secure \
  --upstream http://127.0.0.1:8000/mcp \
  --jit refund=payment_initiation:refund \
  --jit-amount refund=amount,currency
```

The amount is a decimal string such as `"50.00"`, or a number with at most four decimals. The currency is a three-letter code such as `"USD"`. `lumoauth` rejects a call that has only one of the two arguments, and a call whose amount it cannot read. The flag is repeatable, one tool each.

## Injecting third-party API tokens from Token Vault (`--vault`)

**Why it is useful:** If your upstream MCP server calls GitHub, Slack, Jira, or Google Workspace, you do not need to hardcode shared API keys or modify the server to integrate with LumoAuth's SDK. With `--vault <slug>=<connection_id>`, `lumoauth` fetches a short-lived access token from LumoAuth's Token Vault for the verified caller (automatically passing `user_id` when the caller is a person or an agent acting for a person) and injects it into the upstream request as `X-LumoAuth-Vault-<Slug>-Token`:

```bash
# The agent that lumoauth acts as: LumoAuth gives vault tokens to agents only.
export LUMOAUTH_AGENT_CLIENT_ID=agt_0123456789abcdef
export LUMOAUTH_AGENT_CLIENT_SECRET=...

npx lumoauth secure \
  --upstream http://127.0.0.1:8000/mcp \
  --vault github=conn_github_prod \
  --vault slack=conn_slack_workspace
```

`lumoauth` asks for the agent's token and renews it before it expires. The earlier names `AGENT_CLIENT_ID` and `AGENT_CLIENT_SECRET` still work: `lumoauth` reads them when the new names are not set. `LUMOAUTH_AGENT_TOKEN` works too, for a fixed credential such as the agent's `agk_` API key. The server key and the server's own client (`LUMOAUTH_MCP_CLIENT_ID`) are for the checks of `lumoauth` and cannot fetch vault tokens. How to set up the agent: see [Token Vault in `@lumoauth/mcp`](https://www.npmjs.com/package/@lumoauth/mcp#fetching-a-token-with-authvaulttoken).

Your upstream server reads the `X-LumoAuth-Vault-Github-Token` and `X-LumoAuth-Vault-Slack-Token` headers. Any client-supplied `X-LumoAuth-*` headers are always stripped first. In `ext-authz` mode, Envoy strips them: see [Envoy `ext_authz` mode](#envoy-ext_authz-mode).

## Distributed tracing (`traceparent`)

**Why it is useful:** When an AI agent runs a multi-step workflow traced in Langfuse, LangSmith, Arize, or OpenTelemetry, you want to connect the agent trace to the exact tool authorization and Token Vault events in LumoAuth's audit log.

**How it works:** Every request that `lumoauth` sends to LumoAuth for an incoming MCP request carries a W3C `traceparent` header. These are the stop check, the per-tool question, the confirmation of an approval and the request to Token Vault.

1. When the client sent a valid `traceparent` header, `lumoauth` keeps its trace ID and its flags, and it sets a new span ID.
2. Without that header, `lumoauth` uses `params._meta.traceparent` of the JSON-RPC request in the same way.
3. Without both, `lumoauth` starts a trace for the request.

Your upstream server receives the trace ID in `X-LumoAuth-Trace-Id`. A `traceparent` header of the client reaches your server unchanged. When the client sent none, your server receives the header that `lumoauth` sent to LumoAuth. The requests that `lumoauth` sends in the background carry no trace context.

## What the package reports to LumoAuth

With a server key, `lumoauth secure` tells LumoAuth what became of each tool call that LumoAuth allowed. It reads the outcome from the JSON-RPC answer of your server, in JSON and in event streams. The action records of your organization then show whether an allowed call ran, and for how long. A report has exactly these members:

| Member | Content |
| --- | --- |
| `type` | `tool_outcome` |
| `action_id` | The id of LumoAuth's own record of the decision |
| `tool` | The tool name |
| `outcome` | `succeeded`, `failed` or `not_run` |
| `duration_ms` | The time from sending the call to your server until its answer, in milliseconds; absent for `not_run` |
| `error_code` | A short class of the failure, or the refusal reason of a call that did not run |
| `traceparent` | The trace context of the request |

`lumoauth` never sends the arguments of a call, the result of a tool or the text of an error. It reports only a call for which LumoAuth returned a record id, so a server with **Per-tool grants** off reports nothing.

LumoAuth keeps one report for each of its decisions. `lumoauth` reuses an allowed answer for a short time, so a later call within that time has no decision of its own, and its report is not stored.

| Outcome | `error_code` | When |
| --- | --- | --- |
| `succeeded` | | Your server answered with a result that is not an error. |
| `failed` | `tool_error` | The result has `isError: true`. |
| `failed` | `jsonrpc_error` | Your server answered with a JSON-RPC error. |
| `failed` | `upstream_unreachable`, `timeout` | The connection to your server broke after the request was sent, so the tool may have run. |
| `failed` | `no_answer`, `http_error` | The answer of your server held no message for the call. |
| `not_run` | `upstream_unreachable` | No connection to your server could be made. |
| `not_run` | a refusal reason, such as `approval_used` | LumoAuth allowed the call, and `lumoauth` rejected it under a later rule. |
| `not_run` | `batch_refused` | Another call of the same batch was refused, and a batch is refused whole. |

When the client closes the connection before the answer, the outcome is unknown and `lumoauth` reports nothing for the call.

`lumoauth` holds the reports in memory and sends them in the background: every 5 seconds, sooner when it holds 100, and when it stops. A report never delays a tool call and never fails one. When LumoAuth cannot be reached, `lumoauth` sends a report once more and then drops it. It holds 1000 reports at most.

To switch the reports off, start `lumoauth` with `--no-outcome-reports`, or set `LUMOAUTH_MCP_REPORT_OUTCOMES=0`. `lumoauth` also sends counts of the rejected requests, by reason and tool name.

`lumoauth ext-authz` never receives the answers of your server. It reports `not_run` only.

## Kubernetes sidecar and Envoy `ext_authz`

**Why it is useful:** Platform teams running dozens of internal MCP servers in Kubernetes can secure them declaratively as a sidecar container or through an Envoy / Istio service mesh without touching application containers.

### Envoy `ext_authz` mode

Run `npx lumoauth ext-authz` (or `npx lumoauth secure --ext-authz`) to start an Envoy HTTP `ext_authz` check server:

```bash
npx lumoauth ext-authz --port 9001 --jit refund=payment_initiation:refund
```

For each incoming request forwarded by Envoy (`envoy.filters.http.ext_authz`):
- Returns `200 OK` for a `GET` or `HEAD` of a public health path (`--public`, default `/healthz` and `/readyz`). Another method, a request with a body, or a path such as `/mcp/../healthz` needs a token.
- Serves the RFC 9728 discovery documents. It answers every other path below `/.well-known/` with `404`.
- Returns `401` or `403` with `WWW-Authenticate` challenges when the Bearer or DPoP token is missing or invalid.
- Inspects buffered JSON-RPC `tools/call` bodies (`with_request_body` in Envoy) to enforce LumoAuth's per-tool grants and `--jit` step-up requirements before the request reaches the upstream pod. A body that it [cannot check](#requests-that-cannot-be-checked) is refused.
- With the server key, asks LumoAuth whether the token is still active ([stop checks](#how-fast-a-stop-takes-effect)), and follows the registration's **Per-tool grants** switch and its [limits](#limits).
- Asks LumoAuth to confirm a person's approval for the call, as `secure` does, before it answers `200 OK`. `--jit-amount` works in the same way.
- Returns `200 OK` with `X-LumoAuth-*` and `X-LumoAuth-Vault-*-Token` headers for Envoy to inject into the upstream request. It adds a `traceparent` header when the client sent none.

**An approval needs the whole request body.** The check service computes the digest of a call from the body that Envoy sends. It rejects a request whose body is missing, cut or too large, so a tool with an approval rule never passes with an approval that LumoAuth did not confirm. The body limit of the check service is 1 MiB.

**The check service reports no result of a tool.** It never receives the answers of the MCP server, so of the [outcome reports](#what-the-package-reports-to-lumoauth) it sends `not_run` only. Run `lumoauth secure` where you need the other outcomes.

**Tool pinning in this mode goes by the tool's name.** The check service receives requests only, never a tool list. While tool pinning withholds unapproved tools, it rejects a call to a tool name that has no approved definition at LumoAuth. It cannot report tools or notice a changed definition. Run `lumoauth secure` in front of the server, or use `@lumoauth/mcp` inside it, where you need that.

**Only the check service sets `X-LumoAuth-*` headers.** Envoy replaces the headers that the answer sets, but it passes on every other header that the client sent. So each `200 OK` also lists, in `x-envoy-auth-headers-to-remove`, every `X-LumoAuth-*` header that it does not set: the identity headers that do not apply to the caller, `X-LumoAuth-Jit-Token`, and any other `X-LumoAuth-*` header of the request. Envoy removes them before the upstream.

Your Envoy configuration must:

- send the whole body to the check service: `with_request_body` with `allow_partial_message: false`. Envoy then answers a body above `max_request_bytes` with `413`. The check service rejects a part of a body;
- pass the client's `x-lumoauth-*` headers to the check service (`allowed_headers` with the prefix `x-lumoauth-`);
- let the answer set them on the upstream request (`allowed_upstream_headers` with the same prefix);
- resolve the path before the check: `normalize_path: true`, `merge_slashes: true` and `path_with_escaped_slashes_action: REJECT_REQUEST`. The check service and your MCP server then read the same path;
- drop header names with an underscore (`headers_with_underscores_action: DROP_HEADER`), because some servers read `x_lumoauth_subject` as `x-lumoauth-subject`.

The included configuration does all five. It also removes the identity headers of the client before the check, with a `header_mutation` filter, and it never lets `ext_authz` fail open.

**Keep the check service private.** Its answers carry the identity headers and the Token Vault tokens for Envoy, so it listens on `127.0.0.1` by default. When Envoy runs in another pod or on another machine, start it with `--host 0.0.0.0` and let only Envoy reach the port, for example with a Kubernetes NetworkPolicy.

**DPoP behind Envoy.** Envoy's check request carries the client's method and path. A DPoP proof must name the URL that the client called (`htu`), and the check service builds that URL from the Resource URI's origin and the request path. This is right when clients reach Envoy at the Resource URI and nothing in front of Envoy changes the path. When a load balancer in front removes a prefix (clients call `https://gw.example.com/invoices/mcp`, Envoy sees `/mcp`), start the check service with `--public-url https://gw.example.com/invoices`. The load balancer must also send the metadata path, `/.well-known/oauth-protected-resource/invoices/mcp`, to Envoy unchanged. Do not set `path_prefix` on Envoy's `http_service`: the check service would see that prefix in the path. The check service reads the path from the check request only, never from headers such as `x-forwarded-uri` or `x-envoy-original-path`.

Deployment files are included in the repository:
- [`Dockerfile`](../../Dockerfile): multi-stage non-root (`65532:65532`) container image with a `/healthz` health check. **There is no published image.** Build it from the repository and push it to your own registry: `docker build -t registry.example.com/lumoauth-mcp:3.0.0 .`. The image's command is `lumoauth`, so `docker run <image> ext-authz --port 9001` starts the check service. Add `--host 0.0.0.0` when Envoy is outside the container's network.
- [`deploy/kubernetes-sidecar.yaml`](../../deploy/kubernetes-sidecar.yaml): Kubernetes Deployment running `lumoauth` as a sidecar in front of a loopback MCP container. It reads the server key from a Secret. Set its `image:` to the image that you built, and its upstream image to your MCP server.
- [`deploy/envoy-ext-authz.yaml`](../../deploy/envoy-ext-authz.yaml): Envoy configuration (tested with Envoy 1.34) with `with_request_body` JSON-RPC inspection, upstream identity headers, and the removal of client `x-lumoauth-*` headers.

Without an image of your own, the sidecar container can also be `node:22-alpine` running `npx --yes lumoauth@3.0.0 secure …`. It then downloads the package each time the pod starts, so it needs access to the npm registry and a writable `HOME`.

## Check the setup

The `check` command has two forms. `npx lumoauth check` reads your settings and asks LumoAuth about your own server. `npx lumoauth check <url>` needs no account and checks any MCP server from the outside: see [Check any MCP server from the outside](#check-any-mcp-server-from-the-outside).

`npx lumoauth check` prints what the registration says, the discovery document and the `401` challenge. It also prints what the authorization server offers: PKCE, client metadata documents and dynamic registration.

With `LUMOAUTH_MCP_SERVER_KEY` set, the check asks LumoAuth with the key. It states whether LumoAuth accepts the key, the mode of tool pinning, the number of approved and withheld tools, and whether per-tool grants are on. The command exits with code 1 when LumoAuth does not accept the key, when the server is not active, or when the registration needs a key and none is set. It never prints the key.

LumoAuth names its registration endpoint in every discovery document, so the check asks the endpoint itself. It sends an empty request without a credential, which LumoAuth rejects before it creates anything. The line then says `yes` when any client may register, `no` when the organization has dynamic registration switched off or asks for an initial access token, and `unknown` for any other answer. The refused request can appear in the organization's audit log.

```console
$ npx lumoauth check
LumoAuth
  issuer         https://app.lumoauth.dev/orgs/acme/api/v1
  MCP server     mcp_0123456789abcdef01234567
  resource       http://localhost:8080/mcp
  scopes         mcp:read
  DPoP           accepted, not required
  server key     configured (key id 3f9a1c0b7d2e4a65)
  tool policy    asked with the server key

Server key:
  key accepted          yes
  server status         active
  stop checks           on: LumoAuth confirms a token every 5 s for a state-changing tool call, every 60 s for other requests
  tool pinning          enforce: a new or changed tool is withheld until it is approved
  tools                 12 approved, 1 withheld
  per-tool grants       on
  review                https://app.lumoauth.dev/orgs/acme/portal/mcp-servers/12#tools
```

### Check any MCP server from the outside

`npx lumoauth check <url>` checks an MCP server the way a client meets it. This form needs no LumoAuth account, no organization and no key. The server can be of any vendor, with any authorization server.

```bash
npx lumoauth check https://mcp.example.com/mcp
```

The command sends only what any client can send. It reads no LumoAuth setting from the environment, and it sends no credential of yours. It checks these things, in the order in which a client meets them:

1. The address answers, and it uses TLS. Plain `http` is accepted on `localhost` only.
2. A call without a token gets `401`, and the answer names the protected resource metadata (RFC 9728).
3. The metadata can be read, its `resource` is the address, and it names an authorization server.
4. The authorization server publishes its metadata under the same issuer (RFC 8414 or OpenID Connect discovery). It offers PKCE with S256, and it says whether the authorization response carries `iss` (RFC 9207).
5. How a client gets a client ID: Client ID Metadata Documents or dynamic client registration.
6. Whether the server requires DPoP (RFC 9449).
7. The server refuses a random token, a token without a signature (`alg: none`) and a token that a foreign key signed. The last two carry the right issuer and audience. So the check finds a server that reads the claims and does not verify the signature.

```console
$ npx lumoauth check http://localhost:3000/mcp
MCP server http://localhost:3000/mcp

Address
  ✓ The server answers at this address
      HTTP 401 to a request without a token.

Without a token
  ✓ A call without a token is refused
      HTTP 401.
  ✓ The 401 names the protected resource metadata
      WWW-Authenticate: Bearer, resource_metadata present, scope "invoices:read".

Protected resource metadata
  ✓ The protected resource metadata can be read
      http://localhost:3000/.well-known/oauth-protected-resource/mcp
  ✓ The metadata names the address that the client uses
      resource is http://localhost:3000/mcp.
  ✓ The metadata names an authorization server
      https://app.lumoauth.dev/orgs/acme/api/v1

Authorization server
  ✓ The authorization server publishes its metadata
      https://app.lumoauth.dev/.well-known/oauth-authorization-server/orgs/acme/api/v1
  ✓ The issuer in the metadata is the issuer that was asked for
      https://app.lumoauth.dev/orgs/acme/api/v1
  ✓ The sign-in and token endpoints use TLS
  ✓ PKCE with S256 is offered
  ✓ The resource parameter is honoured
      The metadata says resource_indicators_supported.
  ✓ The authorization response carries iss
      authorization_response_iss_parameter_supported is true.

Client registration
  ✓ Client ID Metadata Documents
      Offered: a client that publishes a metadata document needs no registration.
  · Dynamic client registration
      Advertised, and closed to a client without an initial access token (HTTP 403). MCP clients carry no such token.

DPoP
  · DPoP
      Not required: the server accepts bearer tokens, which work from any machine that holds a copy. The authorization server offers DPoP, so a client that sends proofs gets a bound token.

Calls that the server must refuse
  ✓ A token that nobody issued is refused
      HTTP 401.
  ✓ A token without a signature is refused
      HTTP 401.
  ✓ A token signed with a foreign key is refused
      HTTP 401.

16 passed, 0 failed, 0 warnings, 0 skipped

These checks sent no credential. The checks that need a real token are in the LumoAuth CLI:
  lumo mcp doctor http://localhost:3000/mcp --interactive
They cover a token for another audience, DPoP proofs and tools/list with a good token.
```

A line starts with `✓` for a check that passed, `✗` for one that failed and `!` for a warning. A line with `·` states a fact, and `-` marks a check that could not run. When a check fails, the report ends with the first problem: which check failed, what the command saw, and what to do.

```console
$ npx lumoauth check http://localhost:8787/mcp
MCP server http://localhost:8787/mcp

Address
  ✓ The server answers at this address
      HTTP 200 to a request without a token.

Without a token
  ✗ A call without a token is refused
      The server answered tools/list without any token. Anybody who can reach the address can call it.
      → Check the token before the request reaches a tool. The LumoAuth packages do it for every request: @lumoauth/mcp in the server's code, or 'npx lumoauth secure' in front of the server.

1 passed, 1 failed, 0 warnings, 0 skipped

First problem (security): A call without a token is refused
  The server answered tools/list without any token. Anybody who can reach the address can call it.
  Fix: Check the token before the request reaches a tool. The LumoAuth packages do it for every request: @lumoauth/mcp in the server's code, or 'npx lumoauth secure' in front of the server.
  See: MCP authorization; RFC 6750 §3
```

The command exits with code 1 when a check failed. Warnings do not change the code. `--json` prints the same result as JSON, and each check has a stable `id` such as `challenge.no_token` or `refusals.unsigned`.

Three things to know:

- The command follows no redirect, and it talks only to `https` addresses and to `http` addresses on this computer.
- For dynamic registration it sends one registration without a credential, whose redirect address is not a URI. A correct endpoint refuses it. If an endpoint registers it, the report says so, and the command deletes that client when the answer allows it.
- A local authorization server with a certificate of your own authority needs `NODE_EXTRA_CA_CERTS` set to the file of that authority.

These checks need no token. Three more checks need a real one: a token for another audience, DPoP proofs, and `tools/list` with a good token. They are in the LumoAuth CLI: `lumo mcp doctor https://mcp.example.com/mcp --interactive`. You sign in through the browser at the authorization server of the MCP server.

## Give an application an agent (`init`)

`npx lumoauth init` is for an application whose agent calls tools, such as a Next.js application with the Vercel AI SDK. It is not about an MCP server. Run it in the folder of the project:

```bash
npx lumoauth init
```

The command registers an agent for the project in your LumoAuth organization. You approve the agent once in the browser. No administrator credential stays on the computer, and you copy nothing from the portal.

1. **It reads `package.json`.** It finds Next.js, and the sign-in library of the project: Clerk, Auth.js, Auth0, Supabase, Firebase, LumoAuth or none.
2. **It shows what it will do and asks.** `--yes` skips the question. Without a terminal and without `--yes`, it writes nothing.
3. **It opens your browser.** You sign in or create an account, and you choose the organization. `--org <slug>` names the organization in advance.
4. **You approve the agent.** The terminal prints a code and a key fingerprint. Approve only when the page shows the same two values. The page ticks in advance only a capability that reads.
5. **It writes the files.** A second run changes nothing that is there.

```console
$ npx lumoauth init
Project: my-agent (Next.js ^16.5.3)
Sign-in library: LumoAuth (@lumoauth/nextjs)
LumoAuth: https://app.lumoauth.dev, organization: you choose it in the browser

This command will:
  - register the agent "my-agent" in LumoAuth. You approve it once in the browser.
    It asks for: invoices:read
  - store the agent's private key in .lumoauth/, readable by you only
  - add the LumoAuth entries that are missing to .env.local. Values that are set stay.
  - keep lib/lumoauth.ts, which exists
  - keep lib/tools/list-invoices.ts, which exists

Continue? [Y/n]
Sign in or create a free account in your browser:
  https://app.lumoauth.dev/connect?port=35809&state=…
Approve the agent on the page that opened. Organization: acme
  Code: TWHQ-FNMH
  Key fingerprint: b19b-X0ar-4Qre-qhhr
Approve only when the page shows the same fingerprint.
Waiting for the approval...
Registered the agent agt_44a61509042fc53f in acme.

Wrote:
  .lumoauth/agents/app.lumoauth.dev/acme/default.key.pem  (the agent's private key, mode 0600)
  .env.local  (added LUMOAUTH_URL, LUMOAUTH_ORG_ID, LUMOAUTH_HOME, NEXT_PUBLIC_LUMOAUTH_URL, NEXT_PUBLIC_LUMOAUTH_ORG_ID, NEXT_PUBLIC_LUMOAUTH_CLIENT_ID, NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI, LUMOAUTH_SECRET)
Kept, because they exist: lib/lumoauth.ts, lib/tools/list-invoices.ts

Next:
  1. npm run dev, and open http://localhost:3000
The agent holds: invoices:read. Change this on the page of the agent:
  https://app.lumoauth.dev/orgs/acme/portal/agents/agt_44a61509042fc53f
```

This output is from a project that `npx create-lumo-agent` made, so the two files of step 5 exist already.

What the command writes:

| What | Where | Rule |
| --- | --- | --- |
| The agent's private key | `.lumoauth/`, file mode `0600`, folders `0700` | The command adds `.lumoauth/` to `.gitignore`. The key never leaves the computer: LumoAuth gets the public key only. |
| The settings | `.env.local`, or `.env` in a project that is not Next.js | Only the entries that are missing are added. A value that is set stays. In a Next.js project the command adds `.env.local` to `.gitignore`. |
| `lib/lumoauth.ts` | Next to your code (`src/lib/` in a project with `src/`; `.js` without TypeScript) | Written only when the file does not exist. It creates the agent and the Guard. |
| One example tool | `lib/tools/list-invoices.ts` | Written only when the file does not exist. It shows a tool with a label, behind the Guard. |

The agent signs in with its key (`private_key_jwt`), and its tokens are bound to a key with DPoP. [`@lumoauth/agent`](https://www.npmjs.com/package/@lumoauth/agent) reads the stored agent when `LUMOAUTH_HOME` names the folder, and the command writes that entry.

For a project that signs its users in with LumoAuth, the command also writes the client ID of the **Starter App** of the organization and the redirect address `http://localhost:3000/auth/callback`, which the Starter App allows. You register no application. For a project with another sign-in library, it writes no sign-in entry. It then asks for an agent that may act for your users, and it prints the two steps for **Users from your identity provider**.

| Option | Meaning |
| --- | --- |
| `--yes` | Write without the question |
| `--org <slug>` | The organization. Without it, you choose the organization in the browser |
| `--lumoauth-url <url>` | `https://eu.app.lumoauth.dev` for the EU region. The default is `LUMOAUTH_URL`, else `https://app.lumoauth.dev` |
| `--name <agent name>` | The name of the agent. The default is the name in `package.json` |
| `--capability <resource:action>` | A capability that the agent asks for (repeatable). The default is `invoices:read` |
| `--act-for-users` | Ask for an agent that may act for your users |
| `--dir <folder>` | The folder of the project. The default is the current folder |
| `--no-browser` | Open no browser, and print the address. Needs `--org` |

## Options

Run `npx lumoauth --help` for all of them. The common ones:

| Option | Environment variable | Meaning |
| --- | --- | --- |
| `--org` | `LUMOAUTH_ORG_ID` | Organization |
| `--server` | `LUMOAUTH_MCP_SERVER_ID` | Registered MCP server id |
| `--lumoauth-url` | `LUMOAUTH_URL` | `https://eu.app.lumoauth.dev` for the EU region |
| `--upstream` | | The MCP endpoint to protect |
| `--stdio` | | The command after `--` is a stdio server |
| `--max-sessions`, `--max-sessions-per-caller` | | With `--stdio`: the most sessions at one time, for all callers and for each one. Each session has its own process (default `100` and `20`) |
| `--session-idle-timeout` | | With `--stdio`: the minutes after which an unused session is closed (default `30`) |
| `--pass-env` | | Give the command after `--` this LumoAuth credential of the environment. By default it gets none of them (repeatable) |
| `--ext-authz` | | Run as an Envoy HTTP `ext_authz` check server |
| `--port`, `--host` | `PORT` | Where to listen (default `0.0.0.0:8080`; with `ext-authz`, `127.0.0.1:8080`) |
| `--path` | | Public path of the MCP endpoint (default: the Resource URI's path) |
| `--public-url` | | Public URL of the service's root, for the DPoP check, when a proxy in front removes a path prefix (default: the Resource URI's origin) |
| | `LUMOAUTH_MCP_SERVER_KEY` | The server key (`lmsk_…`). Environment only: there is no flag for it |
| | `LUMOAUTH_API_KEY` | With `dev`: an API key of the organization with the scope `admin:analytics:read`. `dev` then prints why LumoAuth refused a request. Environment only |
| `--no-stop-checks` | | With a server key: do not confirm tokens with LumoAuth |
| `--outage-grace` | `LUMOAUTH_MCP_OUTAGE_GRACE` | With a server key: seconds for which a state-changing call passes while LumoAuth cannot be reached (default `30`; `0` rejects the call at once) |
| `--tool-policy` | | Ask LumoAuth about each tool, whatever the registration's switch says. Needs the server key or the client credentials |
| `--no-tool-policy` | | Without a server key: do not ask LumoAuth about tools |
| | `LUMOAUTH_MCP_CLIENT_ID`, `LUMOAUTH_MCP_CLIENT_SECRET` | The server's own client of the [earlier set-up](#the-earlier-set-up-client-credentials) |
| `--scope` | | A scope that every request needs (repeatable) |
| `--public` | | A path that `GET` and `HEAD` may read without a token, such as `/health` (repeatable) |
| `--jit` | | Require a JIT/RAR grant for a tool, e.g. `refund=payment:refund` (repeatable) |
| `--jit-amount` | | The arguments of a tool that hold the amount and the currency of a call, e.g. `refund=amount,currency` (repeatable) |
| `--no-outcome-reports` | `LUMOAUTH_MCP_REPORT_OUTCOMES=0` | With a server key: send no [outcome reports](#what-the-package-reports-to-lumoauth) |
| `--delegated-calls` | | Who needs the grant when an agent acts for a person: `agent` (default), `both` or `subject` |
| `--vault` | `LUMOAUTH_AGENT_CLIENT_ID` + `LUMOAUTH_AGENT_CLIENT_SECRET`, or `LUMOAUTH_AGENT_TOKEN` | Inject `X-LumoAuth-Vault-<Slug>-Token` from Token Vault, e.g. `github=conn_123` (repeatable) |

## Troubleshooting

| What you see | Why | What to do |
| --- | --- | --- |
| `LumoAuth has no active MCP server` at start-up | The server id or the organization slug is wrong. | Copy both again from the portal. |
| `MCP server … is registered as Public` at start-up | LumoAuth issues no tokens for a server with this mode or with the stdio transport. | Choose **OAuth 2.1 protected** and the **Streamable HTTP** transport. |
| `Protected resource … does not match expected …` | The client connects to a URL that differs from the Resource URI. `localhost` and `127.0.0.1` count as different. | Use the Resource URI exactly. |
| `invalid_dpop_proof` or `DPoP proof required` | **Require DPoP** is on and the client sends no proof. | Switch it off. `lumoauth` follows within about a minute. |
| `This MCP server's registration needs its server key` | **Per-tool grants** is on and `lumoauth` has no key. | Set `LUMOAUTH_MCP_SERVER_KEY`. See [The server key](#the-server-key). |
| `LUMOAUTH_MCP_SERVER_KEY is not a server key` at start-up | The value is cut off or is another credential. | Copy the whole `lmsk_…` value from the **Server key** page, or create a new key there. |
| `LumoAuth does not accept the server key` in the log | The key was replaced or removed, or it belongs to another MCP server. | Create a key on the server's **Server key** page and set it. |
| `LumoAuth does not accept the assertion of the server key` with a sentence about the clock | The clock of the machine is wrong, so the times in the assertion are outside the 60 seconds that LumoAuth accepts. | Correct the clock of the machine, for example with NTP. The key itself is good. `lumoauth check` shows the same sentence. |
| `Tool '…' is not approved yet` | Tool pinning withholds a new or changed tool. | Approve the tool on the server's page, under **Tools**. See [Tool pinning](#tool-pinning). |
| `Limit reached: …` | The call is above a limit that an administrator set in LumoAuth. | Wait for the stated time, or change the limit in LumoAuth. See [Limits](#limits). |
| `This approval was used already` or `The approval is for another call` | LumoAuth confirms an approval for one exact call. | The agent asks for a new approval. See [Step-up approval](#step-up-approval-for-sensitive-tools---jit). |
| `LumoAuth did not confirm the approval, so the tool was not run.` | `lumoauth` could not reach `{issuer}/jit/redeem` within 5 seconds, or LumoAuth did not accept the JIT token. The log names the cause. | Check the outbound connection of `lumoauth`. |
| `insufficient_authorization_details` although the access token has `authorization_details` | Only a JIT token in `X-LumoAuth-Jit-Token` counts as an approval. | Send the JIT token of the approval. |
| `LumoAuth policy does not allow this caller to run '…'` | **Per-tool grants** is on and the caller has no grant. | Grant the tool, or add a rule. See [Per-tool grants](#per-tool-grants). |
| `503` with `server_disabled` | The server is suspended or deleted in LumoAuth. | Set its status to active. `lumoauth` follows within about a minute. |
| `502` on an answer of your server | With a server key, a successful answer claimed to be JSON and was not. | Fix the answer of your server. See [Requests that cannot be checked](#requests-that-cannot-be-checked). |
| `invalid_scope` … `not allowed for this client` | The application does not allow a scope that the client asks for. | Add the scope to the application's **Scopes**. Many clients add `offline_access` on their own. |
| `Invalid Redirect URL` on a LumoAuth page | The client's redirect URI is not registered. A changing port is accepted on `127.0.0.1` and `[::1]`, and on `http://localhost` for a public application (**Single-page or mobile app**, or a metadata-document client such as Claude Code). The host and path must be the registered ones: `localhost` and `127.0.0.1` count as different. A confidential application needs the exact port on `localhost`. | Register the URI that the client uses (for example `http://localhost/callback`) on a public application, or give the client a fixed callback port. |
| `Dynamic client registration is not enabled` | The client tried to register itself, which is off by default. | Give the client a client ID, as in [step 4](#4-sign-in-from-a-client). |
| The list of tools is empty | **Per-tool grants** is on and the caller has no grant, or `lumoauth` could not read its settings from LumoAuth. | See [Per-tool grants](#per-tool-grants) and the log of `lumoauth`. |
| `400`, `413` or `415` on a request that worked before | A server key, the per-tool policy or `--jit` is in use, and `lumoauth` cannot read the body for certain. The log names the reason. | See [Requests that cannot be checked](#requests-that-cannot-be-checked). |
| `lumoauth init` prints `nobody approved the agent before the code expired` | The approval page was not answered in time. The command wrote nothing. | Run the command again, and approve the new code. |
| `lumoauth init` prints `this command asks before it writes, and there is no terminal to ask in` | The command runs without a terminal, for example in a script. | Pass `--yes`. |
| `lumoauth init` prints `without a browser on this computer, name the organization` | `--no-browser` is set and no organization is named. | Pass `--org <slug>`, the part after `/orgs/` in the address of the portal. |
| A changed Resource URI has no effect | `lumoauth` reads the Resource URI at start-up only. | Restart `lumoauth`. |

## License

MIT
