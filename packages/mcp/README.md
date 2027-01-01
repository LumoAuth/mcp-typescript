<div align="center">

<a href="https://lumoauth.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal-reversed.svg">
    <img src="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal.svg" alt="LumoAuth" height="36">
  </picture>
</a>

# @lumoauth/mcp

**Add sign-in and per-tool access control to an MCP server built with the official TypeScript SDK.**

[![@lumoauth/mcp on npm](https://img.shields.io/badge/npm-%40lumoauth%2Fmcp-111)](https://www.npmjs.com/package/@lumoauth/mcp)
[![Node 20+](https://img.shields.io/badge/node-20%2B-111)](#requirements)
[![MCP SDK v1 and v2](https://img.shields.io/badge/mcp%20sdk-v1%20%C2%B7%20v2-111)](#other-setups)
[![License: MIT](https://img.shields.io/badge/license-MIT-111)](#license)

[Quick start](#quick-start) · [Other setups](#other-setups) · [Who is calling](#who-is-calling) · [Server key](#the-server-key) · [Tool pinning](#tool-pinning) · [Stops](#how-fast-a-stop-takes-effect) · [Per-tool authorization](#per-tool-authorization) · [Step-up approval (JIT)](#step-up-approval-for-sensitive-tools-jit) · [Token Vault](#calling-third-party-apis-with-token-vault) · [Tracing](#distributed-tracing-traceparent) · [Reports](#what-the-package-reports-to-lumoauth) · [Troubleshooting](#troubleshooting) · [Docs](https://docs.lumoauth.dev/mcp/)

</div>

---

```ts
import { lumoAuth } from '@lumoauth/mcp';

const auth = lumoAuth();                    // reads LUMOAUTH_ORG_ID, LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_MCP_SERVER_KEY
app.use(auth.router());                     // discovery for MCP clients
app.post('/mcp', auth.protect(), mcp);      // 401 challenge, token check, stop check, req.auth

auth.secureTools(server);                   // where you build the McpServer: tool pinning, per-tool grants
```

[LumoAuth](https://lumoauth.dev) signs users in and issues the tokens. Your server checks each token and runs the tool. It works with `@modelcontextprotocol/sdk` (v1) and `@modelcontextprotocol/server` (v2).

With the server key, LumoAuth also confirms each token before a tool runs, so a stopped agent loses access within seconds. A new or changed tool is withheld until an administrator approves it, and each tool runs only for the callers that hold a grant.

No access to the server's code, or not a TypeScript server? [`npx lumoauth secure`](https://www.npmjs.com/package/lumoauth) puts the same checks in front of any MCP server.

## Quick start

You need Node 20 or later and a LumoAuth organization. [Create an organization](https://app.lumoauth.dev/register) if you do not have one yet.

### 1. Register your server

In the LumoAuth portal:

1. Open **AI Agents → MCP servers** and click **Register MCP server**.
2. Set **Server name** to `Invoices` and **Resource URI** to `http://localhost:3000/mcp`. Click **Next**.
3. Under **Scopes**, click **Use defaults**. Under **Per-tool grants**, tick **Read-only tools for everyone who can sign in**.
4. Click **Next**, then click **Register MCP server**. LumoAuth opens the **Server key** page.
5. Click **Create server key**. Copy the line that starts with `export LUMOAUTH_MCP_SERVER_KEY=`. LumoAuth shows the key once.
6. Open the server's page and copy the **Server id** (`mcp_…`) from the top.

The **Resource URI** is the exact URL that clients connect to. A token for one Resource URI does not work at another.

A newly registered server has **Per-tool grants** on, so the server key is part of the first run. Without the key, the server cannot ask LumoAuth about a tool, and it rejects every tool call. [The server key](#the-server-key) explains what the key is for.

**Require DPoP** is off for a new MCP server on every path: the portal wizard, the Get started page, the Admin API and the CLI. Switch it on when every client that connects sends DPoP proofs. Claude Code sends none (tested with version 2.1.358), so a server that requires DPoP refuses it. [MCP client compatibility](https://docs.lumoauth.dev/cli/mcp-client-compatibility) lists what is known about other clients.

### 2. Run the server

```bash
npm install @lumoauth/mcp @modelcontextprotocol/sdk express
```

Save this as `server.mjs`. It is plain JavaScript, so it runs without a build step. In TypeScript, write `getCaller(extra)!`.

```js
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { getCaller, lumoAuth } from '@lumoauth/mcp';

const auth = lumoAuth();
await auth.ready();

function buildServer() {
    const server = new McpServer({ name: 'invoices', version: '1.0.0' });
    auth.secureTools(server); // tool pinning, per-tool grants, and a tool list for each caller
    server.registerTool(
        'whoami',
        { description: 'Show who is calling', annotations: { readOnlyHint: true } },
        async (extra) => ({ content: [{ type: 'text', text: getCaller(extra).sub }] }),
    );
    return server;
}

const app = express();
app.use(express.json());
app.use(auth.router());
app.post('/mcp', auth.protect(), async (req, res) => {
    const server = buildServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { transport.close(); server.close(); });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
});
app.listen(3000);
```

Start it with your organization's slug, the server id and the server key from step 1. The slug is the part after `/orgs/` in the portal's URL. Paste the `export LUMOAUTH_MCP_SERVER_KEY=…` line that you copied.

```bash
export LUMOAUTH_ORG_ID=acme
export LUMOAUTH_MCP_SERVER_ID=mcp_0123456789abcdef01234567
export LUMOAUTH_MCP_SERVER_KEY=lmsk_…
node server.mjs
```

The server writes one line that states what is on:

```console
[lumoauth] LumoAuth: server mcp_0123456789abcdef01234567 active; stop checks on (5 s / 60 s); tool pinning enforce (no baseline yet: the first tool list becomes the baseline); per-tool grants on
```

For the EU region, also set `LUMOAUTH_URL=https://eu.app.lumoauth.dev`.

The server key is a secret. Keep it in the environment of the process or in a secrets manager, and never commit it.

### 3. Call it without a token

```console
$ curl -i -X POST http://localhost:3000/mcp
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer scope="mcp:read", resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource/mcp"
```

Your server now rejects calls without a token. The `401` tells MCP clients where to find LumoAuth.

### 4. Sign in from a client

Claude Code identifies itself with its [Client ID Metadata Document](https://docs.lumoauth.dev/mcp/client-id-metadata-documents), so you register nothing for it:

```bash
claude mcp add --transport http invoices http://localhost:3000/mcp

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
  invoices http://localhost:3000/mcp

claude mcp login invoices
```

Your browser opens on the LumoAuth sign-in page. After you sign in and approve, `claude mcp list` shows the connection:

```console
invoices: http://localhost:3000/mcp (HTTP) - ✔ Connected
```

Ask Claude Code to call `whoami`, and the tool returns your LumoAuth user id from the verified token.

`whoami` runs because its definition says that it is read-only (`readOnlyHint`), and step 1 allowed read-only tools for everyone who can sign in. Every other tool needs a grant: see [Per-tool grants](#per-tool-grants).

Other MCP clients connect the same way if they let you set a client ID and a callback port. [Troubleshooting](#troubleshooting) explains the errors that you may see.

### Before you go to production

- Register a separate server with your public `https://` address. LumoAuth accepts plain `http://` only for `localhost`, `127.0.0.1` and `[::1]`.
- Under **Allowed clients**, choose **Only the clients I pick**.
- Switch on **Require DPoP sender-constrained tokens** when every client that connects sends DPoP proofs. Agents built on the LumoAuth JavaScript, Python and Go SDKs send them.
- Give the production server its own server key, and store the key in your secrets manager.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LumoAuth/mcp-typescript/main/assets/how-it-works-dark.svg">
    <img src="https://raw.githubusercontent.com/LumoAuth/mcp-typescript/main/assets/how-it-works.svg" alt="An MCP client calls your server without a token and gets a 401 that says where to sign in. The user signs in through LumoAuth, which issues a token for this server only. The client calls the tool with the token. Your server checks the token and runs the tool." width="720">
  </picture>
</p>

LumoAuth is the authorization server. It shows the consent screen and issues tokens whose audience is your server's Resource URI. Your server stays a resource server, and this package gives it what the MCP specification asks of one:

- `router()` serves the protected resource metadata at `/.well-known/oauth-protected-resource/...`. This document names your LumoAuth organization as the authorization server. For older clients, `router()` also serves LumoAuth's metadata at `/.well-known/oauth-authorization-server`.
- `protect()` answers `401` with a `WWW-Authenticate` challenge that points to that document, or it verifies the token. It checks the signature against the organization's keys, issuer, audience, expiry and `at+jwt` type, and it rejects portal test tokens. A DPoP-bound token must come with the `DPoP` scheme and a fresh proof. A rejection states its real reason.
- `protect()` puts the verified caller on `req.auth`, which the SDK passes to tools.

On the first request, the package reads the server's registration from LumoAuth: the Resource URI, the advertised scopes and the **Require DPoP** switch. Call `await auth.ready()` at start-up to read it sooner and to report a wrong server id at once.

The package reads the registration again while the server runs. When a request arrives and the last read is more than 60 seconds old, the package reads it first. A change to the scopes, to **Require DPoP** or to the server's status therefore applies within about a minute, without a restart. A server that you suspend or delete in LumoAuth answers every request with `503` until it is active again. Only a changed Resource URI needs a restart.

## Other setups

The quick start uses SDK v1 with Express. SDK v2 works with a `fetch` handler or with Express.

### SDK v2 with a `fetch` handler

For Cloudflare-style handlers, Hono, Bun and Deno:

```ts
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { getCaller, lumoAuth } from '@lumoauth/mcp';

const auth = lumoAuth();
const handler = createMcpHandler(() => buildServer());

export async function fetchHandler(request: Request): Promise<Response> {
    const discovery = await auth.discovery(request);
    if (discovery) return discovery;
    const authInfo = await auth.gate(request);
    if (authInfo instanceof Response) return authInfo;
    return handler.fetch(request, { authInfo });
}
```

The token check uses `node:crypto` (through `@lumoauth/agent`), so it runs on Node 20+, Bun and Deno.

### SDK v2 with Express

`toNodeHandler` from `@modelcontextprotocol/node` forwards `req.auth` to the handler:

```ts
app.use(auth.router());
app.post('/mcp', auth.protect(), toNodeHandler(handler));
```

`toNodeHandler` reads the request body itself, so a route behind `express.json()` answers `400 Parse error`. If the app needs that parser, pass the parsed body on:

```ts
const mcp = toNodeHandler(handler);
app.post('/mcp', auth.protect(), (req, res) => mcp(req, res, req.body));
```

## Who is calling

`getCaller(extra)` (v1) or `getCaller(ctx)` (v2) returns the verified caller, or `undefined` for a request without auth info, as on stdio:

| Field | Meaning |
| --- | --- |
| `sub` | The user id, or `agent_agt_…` for an agent |
| `isAgent`, `agentId` | An AI agent and its `agt_…` id |
| `isDelegated`, `actor`, `actChain` | An agent acting for the user `sub` |
| `scopes`, `capabilities` | Granted scopes; the agent's capabilities |
| `clientId` | The OAuth client (RFC 9068 `client_id`) |
| `dpopJkt` | The key thumbprint of a DPoP-bound token |
| `isJit` | `true` when the request carries a verified JIT token in the `X-LumoAuth-Jit-Token` header: a person's approval |
| `authorizationDetails` | The RFC 9396 `authorization_details` of the access token and of the JIT token, for your own checks. The approval rules count the JIT token's entries only. See [Step-up approval](#step-up-approval-for-sensitive-tools-jit) |
| `jitTokenError` | Why the request's `X-LumoAuth-Jit-Token` was not accepted, when it was sent and refused |
| `traceparent`, `traceId` | The W3C trace context that the package sends to LumoAuth for this request, and its 32-character trace ID. See [Distributed tracing](#distributed-tracing-traceparent) |
| `claims` | All verified claims |

## The server key

The server key is the credential with which your MCP server asks LumoAuth as itself. Each MCP server has its own key. Create it on the server's page in the portal, under **Server key**, and set it as `LUMOAUTH_MCP_SERVER_KEY` (or pass `serverKey` to `lumoAuth()`).

The package never sends the key. For each request to LumoAuth, it signs a new assertion with the key, and LumoAuth holds only the public half. An assertion is valid for 60 seconds and for one request. The package never writes the key or an assertion to the log.

With the key, the package does five things that it cannot do without it:

| Protection | What it does | What your code needs |
| --- | --- | --- |
| Stop checks | LumoAuth confirms each token before a tool runs. See [How fast a stop takes effect](#how-fast-a-stop-takes-effect). | `auth.protect()` or `auth.gate()` |
| Per-tool grants | Each tool runs only for a caller that a rule or a grant allows. See [Per-tool grants](#per-tool-grants). | `auth.protect()` or `auth.gate()`; `auth.secureTools(server)` also removes the other tools from `tools/list` |
| Tool pinning | A new or changed tool is withheld until an administrator approves it. See [Tool pinning](#tool-pinning). | `auth.secureTools(server)` |
| Refusals in the audit log | LumoAuth records which requests the server refused, and why. | nothing |
| Outcome of each call | LumoAuth records whether a call that it allowed succeeded, failed or did not run. See [What the package reports to LumoAuth](#what-the-package-reports-to-lumoauth). | `auth.secureTools(server)` |

Add `auth.secureTools(server)` where you build the `McpServer`. It is the one line that gives you all five.

To replace a key, create a new one on the same page. The earlier key stays valid for a limited time, which the page states, so you can deploy the new key without a gap.

When the registration needs the key and the server has none, the server rejects every tool call with this text, and it writes the same text to the log at start-up:

```text
This MCP server's registration needs its server key, so tool calls are refused. Set LUMOAUTH_MCP_SERVER_KEY to the key from the MCP server's page in the LumoAuth portal ('Server key'), or switch off 'Per-tool grants' there.
```

A registration needs the key when **Per-tool grants** is on and the server has no OAuth client of the [earlier set-up](#the-earlier-set-up-client-credentials). It also needs the key from the first time that the server used its key, and the client credentials do not replace the key then. `tools/list` still answers in that state.

## Tool pinning

A tool's description and schema are instructions to the model. A server, or one of its dependencies, can change them after you reviewed the tool. Tool pinning makes such a change visible, and by default it withholds the tool.

`auth.secureTools(server)` reads the tools as a client receives them in `tools/list`. It computes a SHA-256 hash of each definition and reports the list to LumoAuth. The hash covers the name, the title, the description, the input and output schemas and the annotations.

LumoAuth approves the first complete list as it is. Every later change needs an administrator's approval:

- A tool that is new, or whose definition changed, is removed from `tools/list`. A call to it gets the error `Tool '<name>' is not approved yet: its definition is new or changed. An administrator approves it in LumoAuth.`
- The server's log names each withheld tool once, with the address of the review page.
- A tool name that LumoAuth can grant has at most 80 bytes of UTF-8 and holds none of `/`, `:`, `#` and `*`. It also holds no control character, such as a line feed or a tab. A tool with another name is still reported, and the log has one warning for it. LumoAuth never approves or grants such a tool, so rename it.
- The administrator approves the definition on the server's page, under **Tools**. The approval applies within about a minute, without a restart.

The setting **When a tool is new or its definition changes** on the same page has two values. **Withhold it until an administrator approves it** is the behaviour above. With **Record changes only**, the tool stays available, and the change appears in the audit log.

A deployment that changes a tool therefore needs an approval before callers can use that tool. The tools that did not change stay available.

`auth.guard()` on single tools does not read the tool list. Use `auth.secureTools(server)` for tool pinning.

`toolDefinitionHash(tool)` and `canonicalToolDefinition(tool)` return the hash and the hashed text of one definition, for your own checks in CI.

## How fast a stop takes effect

An access token stays valid until it expires. With the server key, the package also asks LumoAuth whether the token is still active. LumoAuth answers "no" after you stop an agent, block a user or revoke a token.

| Request | A stop takes effect within |
| --- | --- |
| A call to a tool that can change something | 5 seconds |
| A call to a read-only tool, `tools/list` and every other request | 60 seconds |
| Any request, without a server key | the lifetime of the token: 10 minutes by default for a new server, 1 hour for a server registered earlier |

A tool counts as read-only when its definition says so with `readOnlyHint: true` and LumoAuth's kind for it is `read`. A tool of every other [kind](#per-tool-grants) counts as a tool that can change something. The package reuses a positive answer for 5 seconds before a state-changing call and for 60 seconds otherwise, so most requests need no call to LumoAuth. A stopped token gets `401` with `The access token is no longer active`.

`auth.protect()` reads the request body to tell a state-changing call from other requests. It uses the body that `express.json()` parsed, as in the quick start. Without a parsed body it reads the body itself when the registration has per-tool grants or tool pinning in the mode `enforce`, and the server does not call `auth.secureTools(server)`. In every other case a POST without a parsed body gets the 5-second check, which is safe and costs more calls to LumoAuth. `auth.gate()` reads the body itself.

`stopChecks: false` switches the checks off. The package then states at start-up that a stopped caller keeps access until its token expires.

## When LumoAuth cannot be reached

The token check itself needs no call to LumoAuth: the package verifies the signature with the organization's keys, which it caches. The other checks behave as follows during an outage.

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

`outageGrace` (or `LUMOAUTH_MCP_OUTAGE_GRACE`) sets the 30 seconds. With `0`, a state-changing call is refused as soon as LumoAuth cannot confirm the token.

When the server starts with a key and cannot read its settings from LumoAuth at all, it rejects tool calls and returns an empty tool list until the first successful read. The same applies when LumoAuth does not accept the key, and the log then says where to find the key.

## Per-tool authorization

`auth.secureTools(server, options)` guards every tool on an SDK v1 or v2 `McpServer` (whether registered before or after `secureTools`) **and filters `tools/list` responses** so callers only see tools they are allowed to run. It throws for a low-level `Server`: leave the line out there, and `auth.protect()` or `auth.gate()` checks each tool call.

```ts
const server = new McpServer({ name: 'invoices', version: '1.0.0' });
auth.secureTools(server, {
    scopes: { refund: ['invoices:refund'] },
    jit: { wireTransfer: { type: 'payment_initiation', actions: ['wire'] } },
});
server.registerTool('refund', { inputSchema: { invoiceId: z.string() } }, async ({ invoiceId }) => ...);
```

`auth.guard(name, handler, options)` guards one handler:

```ts
server.registerTool('change_bank_details', { inputSchema: { iban: z.string() } },
    auth.guard('change_bank_details', changeBankDetails, { users: true }));   // people only
```

The options:

- `scopes`: the scopes that the tool needs. As in LumoAuth, a granted scope that ends in `:*` (such as `invoices:*`) covers the scopes under it, and every other scope compares exactly. Prefer narrow scopes, because the MCP security best practices list wildcard scopes as a common mistake.
- `agents: true` or `agents: ['reminders:send']`: AI agents only, with these capabilities. A capability reads `<resource>:<action>`, and an agent that holds `reminders:*` has `reminders:send` too.
- `users: true`: people only. `users: 'delegated'` also admits an agent that acts for a person.
- `jit`: require a Just-in-Time (RFC 9396 `authorization_details`) grant for the tool. See [Step-up approval for sensitive tools (JIT)](#step-up-approval-for-sensitive-tools-jit).
- `amount`: the amount and the currency of a call, for an approval that carries an amount. See [The amount of a call](#the-amount-of-a-call).
- `policy`: ask LumoAuth about each tool. With a server key, the **Per-tool grants** switch of the registration sets this, and `policy: true` keeps it on whatever the switch says. Without a key, it is on by default when the server's client credentials are set. See [Per-tool grants](#per-tool-grants).
- `filterList`: hide unauthorized tools from `tools/list` responses (default `true`). Local checks (`scopes`, `agents`, `users`) run first, followed by one question to LumoAuth for the tools that need a grant.
- `hideJitUntilGranted`: when `true`, `tools/list` also hides tools whose `jit` requirement is not yet met (default `false` so agents can discover the tool and trigger step-up on `tools/call`).
- `allowUnauthenticated: true`: run the tool on a request without auth info, as on stdio. By default, such a call is rejected.

A rejected call becomes an error result that the model can read. An MCP client cannot step up from an error result: the MCP specification (Scope Challenge Handling) asks for an HTTP `403` with `WWW-Authenticate: Bearer error="insufficient_scope"`, and the client then asks the user for more scopes. To answer a missing scope that way:

- **SDK v2:** `scopeChallenge: auth.scopeChallenge('invoices:read', 'invoices:refund')` on `registerTool`.
- **SDK v1:** the SDK has no per-tool challenge, so give the same scopes to the middleware: `auth.protect({ toolScopes: { refund: ['invoices:refund'] } })` (after `express.json()`), or `auth.gate(request, { toolScopes })` in a fetch handler. A `tools/call` of `refund` without the scope then gets `403` before the MCP SDK sees it. The challenge's `scope` names the scopes of a first token (`requiredScopes`, else the server's basic scopes) and the tool's scopes, because some clients ask for exactly the challenge's scopes.

```ts
app.use(express.json());
app.post('/mcp', auth.protect({ toolScopes: { refund: ['invoices:refund'] } }), async (req, res) => {
    // ... create the McpServer, register the tools, connect the transport
});
```

The tool stays in `tools/list`, so the client can find it and step up. Scopes given to `secureTools()` or `guard()` hide the tool from `tools/list` instead.

Add a new scope in two places: the server's **Scopes**, and the **Scopes** of each application that may ask for it.

<a id="lumoauths-per-tool-policy"></a>

### Per-tool grants

With **Per-tool grants** on, LumoAuth determines for each tool who may call it. The server asks LumoAuth with its server key. It asks as itself and never forwards the caller's token, which the MCP specification forbids.

**A tool that no rule and no grant allows is refused.** The switch is on for a newly registered server. You manage it on the server's page in the portal, under **Per-tool grants**, and the server follows a change within about a minute. No option in your code is needed.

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

For everything else, grant tools to an agent or a person under **Grant tools to an agent or a person** on the same page. The list offers the tools that the server reported. You can grant single tools, or every tool of the server. Per-tool grants are available on every plan.

A refused call becomes a tool error that the model can read: `LumoAuth policy does not allow this caller to run '<name>'. An administrator grants the tool in LumoAuth.` With `auth.secureTools(server)`, `tools/list` also shows each caller only the tools that the caller may run. The list costs one question to LumoAuth for all tools, and LumoAuth writes an audit entry for each decision on a call.

For a tool whose rule is **Asks a person**, an agent gets the error `insufficient_authorization_details` with a hint of type `mcp_tool`. The agent asks for that approval and sends it as described in [Step-up approval for sensitive tools (JIT)](#step-up-approval-for-sensitive-tools-jit).

When an agent acts for a person, LumoAuth is asked about **the agent**, because the agent makes the call. What the person allows is in the scopes of the token. Set `delegatedCalls: 'both'` in `lumoAuth({ … })` to need a grant for the agent and for the person, or `'subject'` to check the person only.

An allowed answer is used again for up to 30 seconds (`toolDecisionTtl`). LumoAuth can shorten that time with its answer. A refusal is kept for the same 30 seconds. When LumoAuth cannot be reached, a tool that needs a grant is refused.

When an agent acts for a person, the question also names the person, so that LumoAuth can count a limit for each person. With `delegatedCalls: 'subject'`, the question names the agent in the same way. With `'both'`, the package asks about the person first and about the agent last.

#### Limits

An administrator can limit how often a tool runs, for example five refunds in an hour for each agent. LumoAuth counts the calls, and the package needs no option for it. For a tool that a limit counts, the package asks LumoAuth before every call and keeps no answer.

A call above the limit becomes a tool error with LumoAuth's sentence and the time to wait:

```text
Limit reached: At most 5 times mcp:mcp_billing:refund per hour for each agent. Used 5; this call asks for 1 more. Try again in 120 seconds.
```

The package never keeps this refusal, so the next call asks LumoAuth again. The error object is a `ToolAccessDeniedError` with `reason: 'limit_exceeded'`, `retryAfter` (seconds) and `limitId`. `auth.protect()` also sets the `Retry-After` header. `tools/list` still shows a tool whose limit is reached.

#### Without `auth.secureTools(server)`

A server without `auth.secureTools(server)` applies the grants in `auth.protect()` and `auth.gate()`, and `tools/list` then shows every tool. The first tool call of the process is already checked. `auth.protect()` uses the body that `express.json()` parsed. Without a parser it reads the body itself, sets `req.body`, and the MCP transport then receives that body with `transport.handleRequest(req, res, req.body)`.

`auth.protect()` rejects a request body that it cannot read for certain, because no rule could be applied to it:

| Request | Answer |
| --- | --- |
| A `Content-Type` other than `application/json`, another charset than UTF-8, or a `Content-Encoding` | `415` `unsupported_media_type` |
| A body of more than 4 MiB | `413` `request_too_large` |
| A body that is not JSON, or not a JSON-RPC message | `400` `invalid_request` |
| A body that other code read before `auth.protect()` and did not leave in `req.body` | `503` `server_not_configured` |

The last answer carries this text, and the log has the same line once:

```text
This MCP server cannot check tool calls, so the request is refused. LumoAuth has per-tool grants or tool pinning switched on for the server, and the server gives the LumoAuth package neither its tools nor the request body. Add auth.secureTools(server) where the McpServer is created, or put app.use(express.json()) before auth.protect() together with transport.handleRequest(req, res, req.body).
```

`auth.protect()` cannot read the result of a tool, so it reports no `succeeded` or `failed` outcome. See [What the package reports to LumoAuth](#what-the-package-reports-to-lumoauth).

### The earlier set-up: client credentials

Before the server key, a server asked LumoAuth with an OAuth client of its own. This set-up still works, and it does not change when you update the package. It gives per-tool grants only: stop checks, tool pinning, limits and outcome reports need the server key.

1. **Create the server's own application.** Open **Applications**, click **New application** and choose **Machine to machine**. Copy the **Client ID** and the **Client secret**, which is shown only once.
2. **Allow the scope.** On the application's **Configuration** tab, set **Scopes** to `mcp:authorize`. Click **Save configuration**.
3. **Connect it to the MCP server.** Edit the server. Under **Per-tool grants**, open **Earlier set-up: an OAuth client instead of the server key** and select the application.
4. **Give the server its credentials.** Set `LUMOAUTH_MCP_CLIENT_ID` and `LUMOAUTH_MCP_CLIENT_SECRET`, then restart it. The policy is then on for every tool.
5. **Grant access.** Grant the tools on the server's page, under **Per-tool grants**. LumoAuth stores each grant as a relationship with the relation `invoke`:

   | To grant | Object namespace | Object ID | Relation | Subject |
   | --- | --- | --- | --- | --- |
   | Every tool on the server | `mcp_server` | `mcp_0123456789abcdef01234567` | `invoke` | `user` and the user's id |
   | One tool | `mcp_tool` | `mcp_0123456789abcdef01234567/refund` | `invoke` | `agent` and the agent's id |

A direct grant works on every plan. A grant that follows from other relationships, such as a group of people, is part of the Fine-grained authorization add-on.

When both the server key and the client credentials are set, the package uses the server key, and the policy stays on for every tool as before.

## Step-up approval for sensitive tools (JIT)

**Why it is useful:** Some tools are too risky for an AI agent to run with a standing token alone, such as a tool that sends money, issues a large refund or changes production data. With Just-in-Time (JIT) authorization (RFC 9396 Rich Authorization Requests), your tool requires a short-lived, task-bound approval. When an agent calls the tool without one, `@lumoauth/mcp` rejects the call with an `insufficient_authorization_details` error containing the exact `authorization_details_hint` so the agent can ask a human for approval (for example, via Slack or mobile push) and retry.

The hint is one `authorization_details` object, the shape that `POST /jit/request` takes. The error carries it in `authorization_details_hint`, in the `Insufficient-Authorization-Details` value (base64 JSON) and in its text (`authorization_details_hint={…}`). When more than one approval is missing, the hint names the first one; the agent asks for it, calls again, and gets the next one.

### Requiring JIT approval on a tool

Pass `jit` in `auth.secureTools()` or `auth.guard()`:

```ts
auth.secureTools(server, {
    jit: {
        wireTransfer: {
            type: 'payment_initiation',
            actions: ['wire'],
            locations: ['https://api.stripe.com'],
        },
    },
});
```

Or on a single tool handler:

```ts
server.registerTool(
    'wireTransfer',
    { inputSchema: { amount: z.number() } },
    auth.guard(
        'wireTransfer',
        async ({ amount }) => ({ content: [{ type: 'text', text: `Wired ${amount}` }] }),
        { jit: { type: 'payment_initiation', actions: ['wire'] } },
    ),
);
```

When the approval depends on the call's arguments, such as one invoice, check it in the handler with `ensureJit()`. The tool stays in `tools/list`, and a call without the approval gets the hint:

```ts
import { ensureJit } from '@lumoauth/mcp';

server.registerTool('refund', { inputSchema: { invoice_id: z.string() } }, async ({ invoice_id }, extra) => {
    await ensureJit(extra, 'refund', { type: 'payment_initiation', actions: ['refund'], identifier: invoice_id });
    return { content: [{ type: 'text', text: `Refunded ${invoice_id}` }] };
});
```

Write `await` before `ensureJit()`, and call it before the tool does its work. It returns a promise, because LumoAuth confirms the approval for the call. Use it in a tool of a server with `auth.secureTools(server)`, or in a handler of `auth.guard()`. In another handler, the package does not have the arguments as the client sent them. It then rejects the call, and the log names the fix.

### What counts as an approval

An approval is a just-in-time grant that LumoAuth issued for one approved request. The client sends it in the `X-LumoAuth-Jit-Token` header. Only that token satisfies an approval rule: `jit`, `ensureJit()`, and the rule **Writes ask a person** of the registration.

`authorization_details` in the MCP access token itself do not satisfy an approval rule. They are a consent from sign-in that stays valid for the life of the token, so LumoAuth cannot bind them to one call or count their uses. The caller gets the same `insufficient_authorization_details` error as a caller without an approval. `caller.authorizationDetails` still lists them for your own checks.

### LumoAuth confirms the approval for each call

Before the tool runs, the package asks LumoAuth to redeem the approval for this exact call. It sends the JIT token to `POST {issuer}/jit/redeem`, with a SHA-256 digest of the tool name and the arguments as the client sent them. The arguments themselves are not sent. The tool runs only after LumoAuth confirmed the approval. The package makes one attempt and waits 5 seconds at most.

A person can approve one call, a number of uses, or an amount. LumoAuth therefore rejects a second use and a call with other arguments, and the tool does not run:

| The tool error starts with | Why |
| --- | --- |
| `This approval was used already.` | The approval has no use left. |
| `The approval is for another call` | The arguments differ from the approved ones. |
| `This approval is no longer active.` | The approval expired or was revoked. |
| `The approval does not cover the amount of this call` | The amount is above the approved one, or the currency differs. |
| `Limit reached: …` | The call is above a limit that an administrator set in LumoAuth. |
| `LumoAuth did not confirm the approval, so the tool was not run.` | LumoAuth gave no answer, or an answer that is not a confirmation. |

The first three errors carry the `authorization_details_hint` again, so the agent can ask for a new approval in the same way. The caller's access token is never sent to `jit/redeem`.

### The amount of a call

When an approval carries an amount, LumoAuth compares it with the amount of the call. Your code states where the amount is, with `amount` next to `jit`:

```ts
auth.secureTools(server, {
    jit: { wireTransfer: { type: 'payment_initiation', actions: ['wire'] } },
    amount: { wireTransfer: (args) => ({ amount: args.amount, currency: args.currency }) },
});

// or for one handler
auth.guard('wireTransfer', handler, {
    jit: { type: 'payment_initiation', actions: ['wire'] },
    amount: (args) => ({ amount: args.amount, currency: args.currency }),
});
```

The function receives the arguments as the client sent them. It returns the amount as a decimal string such as `"50.00"` and the currency as a three-letter code such as `"USD"`. A number is accepted when its decimal form has at most four decimals. A call whose amount the package cannot read is refused. Return `undefined` for a call without an amount.

### How clients send a JIT token

The agent asks LumoAuth for the approval (`POST /jit/request`), a person approves it, and the agent gets the JIT token (`POST /jit/request/{id}/token`, `agent.jit.getToken()` in `@lumoauth/agent`). It sends that token with its normal MCP access token, in the `X-LumoAuth-Jit-Token` header:

```http
Authorization: Bearer <MCP access token>
X-LumoAuth-Jit-Token: <JIT token>
```

`@lumoauth/mcp` accepts the JIT token only when all of these are true:

- It is a JWT with `typ: JWT`, signed with a key of your organization (RS*, PS* or ES*).
- Its `iss` is your organization's issuer, and its `aud` is your organization's slug. Set `LUMOAUTH_ORG_ID` when you configure only the issuer of a custom domain.
- It has `jit: true` and has not expired.
- It belongs to the caller: its `sub` is the caller's `sub`, and the agent that it names (`permissions.agent_id`) is the caller's agent (`act.sub` of a delegated token, else `sub`).

Then its `permissions.authorization_details` count as the caller's approval, and `caller.isJit` is `true`. A JIT token that fails a check is ignored. The tool's JIT check then rejects the call, and its error ends with the reason, for example `The X-LumoAuth-Jit-Token header was not accepted: the JIT token has expired.` The JIT token never reaches an upstream server: `lumoauth secure` and `lumoauth ext-authz` remove the header.

The package first checks the token locally, and LumoAuth then confirms it for the call. A JIT token that LumoAuth revoked, for example when the agent completed its task, therefore runs no tool. A JIT token expires after 15 minutes at most.

## Calling third-party APIs with Token Vault

**Why it is useful:** Most MCP tools call an upstream SaaS API such as GitHub, Slack, Jira, Google Workspace, or Salesforce. Storing a shared static API key on your MCP server gives every caller the same access, while forwarding the caller's own token violates the MCP specification. LumoAuth's Token Vault holds encrypted refresh tokens in custody and mints short-lived outbound access tokens on demand.

### Fetching a token with `auth.vaultToken()`

LumoAuth gives vault tokens to agents only. So your MCP server acts as an agent of your organization:

1. Open **AI Agents → Agents**, click **Register agent**, and choose the identity type **Client ID and secret**. Copy the agent's client ID (`agt_…`) and secret. For connections where each user links an account, switch on **May act on behalf of users**. Each user then allows this agent on their linked account.
2. On the connection, under **Agent access**, select this agent.
3. Give the server the agent's credentials, in one of these ways:
   - `LUMOAUTH_AGENT_CLIENT_ID` and `LUMOAUTH_AGENT_CLIENT_SECRET` (or `agentClientId` / `agentClientSecret`): the package asks for the agent's token and renews it before it expires. These are the same variables as in `@lumoauth/agent`.
   - `agentTokenProvider: () => agent.getAccessToken()`, with a `LumoAgent` of your own (for example one with DPoP keys).
   - `LUMOAUTH_AGENT_TOKEN` (or `agentToken`): a fixed credential, such as the agent's `agk_` API key. An access token in this variable stops working when it expires.

The earlier names `AGENT_CLIENT_ID` and `AGENT_CLIENT_SECRET` still work: the package reads them when the new names are not set. When both names of a value are set and the values differ, the package uses the new name and logs one warning.

The server key and the server's own client (`LUMOAUTH_MCP_CLIENT_ID`) are for the checks of this package and cannot fetch vault tokens. A token narrowed with `scope` cannot either: the package asks for the agent's token without `scope`.

Then call `await auth.vaultToken(connectionId, extra)` inside your tool handler:

```ts
server.registerTool(
    'create_github_issue',
    { inputSchema: { repo: z.string(), title: z.string() } },
    async ({ repo, title }, extra) => {
        // Fetches a short-lived GitHub token from LumoAuth's Token Vault
        const gh = await auth.vaultToken('conn_github_prod', extra);

        const response = await fetch(`https://api.github.com/repos/${repo}/issues`, {
            method: 'POST',
            headers: {
                ...gh.headers(),
                Accept: 'application/vnd.github+json',
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ title }),
        });
        const issue = await response.json();
        return { content: [{ type: 'text', text: JSON.stringify(issue) }] };
    },
);
```

### Automatic user delegation

When you pass `extra` (SDK v1), `ctx` (SDK v2), or `caller` to `auth.vaultToken(connectionId, extra)`:
- **Person or delegated agent (`!caller.isAgent || caller.isDelegated`):** Automatically sends `{"user_id": caller.sub}` so the tool uses that person's connected account.
- **Autonomous agent (`caller.isAgent` without delegation):** Requests the agent's own connection token.
- **Explicit override:** Pass `await auth.vaultToken('conn_github_prod', { userId: 'user-123', caller })`.

Returned `VaultToken` objects are cached in memory until 30 seconds before `expiresAt` (`vaultTokenTtl`, default 60 seconds).

## Distributed tracing (`traceparent`)

**Why it is useful:** When an AI agent makes a chain of MCP tool calls traced in Langfuse, LangSmith, Arize, or OpenTelemetry, you want to connect the agent trace to the exact tool policy and Token Vault decisions in LumoAuth's audit log.

**How it works:** Every request that the package sends to LumoAuth for an incoming MCP request carries a W3C `traceparent` header (`00-<trace-id>-<span-id>-<flags>`):

1. When the client sent a valid `traceparent` header, the package keeps its trace ID and its flags, and it sets a new span ID.
2. When the client sent none, or one that is not valid, the package starts a trace for the request.
3. The stop check, the per-tool question, the confirmation of an approval and `auth.vaultToken()` all carry that header. LumoAuth records the trace ID on its audit events.

`caller.traceparent` holds the header that the package sends, and `caller.traceId` holds its trace ID. The requests that the package sends in the background carry no trace context: the read of the registration, the report of the tool list and the reports of the next section.

## What the package reports to LumoAuth

With a server key, the package tells LumoAuth what became of each tool call that LumoAuth allowed. The action records of your organization then show whether an allowed call ran, and for how long. A report has exactly these members:

| Member | Content |
| --- | --- |
| `type` | `tool_outcome` |
| `action_id` | The id of LumoAuth's own record of the decision |
| `tool` | The tool name |
| `outcome` | `succeeded`, `failed` (the tool threw, or returned `isError: true`) or `not_run` (the server rejected the call under a later rule) |
| `duration_ms` | The run time of the tool in milliseconds; absent for `not_run` |
| `error_code` | A short class of the failure, such as `tool_error`, `exception` or `timeout`, or the refusal reason of a call that did not run |
| `traceparent` | The trace context of the request |

The package never sends the arguments of a call, the result of a tool or the text of an error. It reports only a call for which LumoAuth returned a record id, so a server with **Per-tool grants** off reports nothing.

LumoAuth keeps one report for each of its decisions. The package reuses an allowed answer for a short time, so a later call within that time has no decision of its own, and its report is not stored.

The package holds the reports in memory and sends them in the background: every 5 seconds, sooner when it holds 100, and when the server calls `await auth.close()`. A report never delays a tool call and never fails one. When LumoAuth cannot be reached, the package sends a report once more and then drops it. It holds 1000 reports at most.

`auth.secureTools(server)` and `auth.guard()` report all three outcomes. `auth.protect()` alone reports `not_run` only, because it cannot read the result of a tool.

To switch the reports off, pass `reportOutcomes: false` to `lumoAuth()`, or set `LUMOAUTH_MCP_REPORT_OUTCOMES=0`. The package also sends counts of the rejected requests, by reason and tool name, as described under [The server key](#the-server-key). `auth.close()` returns a promise, so call `await auth.close()` when the server shuts down.

## Configuration

| Option | Environment variable | Default |
| --- | --- | --- |
| `orgId` | `LUMOAUTH_ORG_ID` | required unless `issuer` is set |
| `serverId` | `LUMOAUTH_MCP_SERVER_ID` | none; without it pass `resource` |
| `resource` | `LUMOAUTH_MCP_RESOURCE` | from the registration |
| `lumoauthUrl` | `LUMOAUTH_URL` | `https://app.lumoauth.dev` |
| `issuer` | `LUMOAUTH_ISSUER` | `{lumoauthUrl}/orgs/{orgId}/api/v1` (set it for a custom domain) |
| `serverKey` | `LUMOAUTH_MCP_SERVER_KEY` | none; the key from the **Server key** page of the MCP server (`lmsk_…`) |
| `stopChecks` | | `true` with a server key; `false` asks LumoAuth about no token |
| `outageGrace` | `LUMOAUTH_MCP_OUTAGE_GRACE` | `30`: seconds for which a state-changing call passes while LumoAuth cannot be reached |
| `strictCheckTtl`, `relaxedCheckTtl` | | the registration's values, `5` and `60` seconds; an option can only lower them |
| `toolDecisionTtl` | | `30`: seconds to reuse LumoAuth's answer about one tool and one caller; LumoAuth can shorten the time |
| `reportOutcomes` | `LUMOAUTH_MCP_REPORT_OUTCOMES` | `true` with a server key; `false` or `0` sends no outcome reports. See [What the package reports to LumoAuth](#what-the-package-reports-to-lumoauth) |
| `logger` | | `console`, with the prefix `[lumoauth]`; a function `(level, message)` |
| `startupSummary` | | `true`: one line at start-up that states what is on |
| `clientId`, `clientSecret` | `LUMOAUTH_MCP_CLIENT_ID`, `LUMOAUTH_MCP_CLIENT_SECRET` | the server's own client of the [earlier set-up](#the-earlier-set-up-client-credentials); the server key wins when both are set |
| `agentClientId`, `agentClientSecret` | `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET` | the agent that the server acts as for `vaultToken()`; its token is renewed |
| `agentTokenProvider` | | a function that returns a current agent token, for `vaultToken()` |
| `agentToken` | `LUMOAUTH_AGENT_TOKEN` | a fixed agent credential (`agk_` key) for `vaultToken()` |
| `vaultTokenTtl` | | seconds to cache a Token Vault token (default `60`; `0` disables) |
| `requiredScopes` | | none |
| `scopesSupported` | | the registration's basic scopes, read again while the server runs |
| `requireDpop` | | the registration's **Require DPoP** switch, read again while the server runs |
| `publicUrl` | | the origin of the Resource URI; the DPoP `htu` check uses it |
| `requestUrl` | | for a proxy that rewrites paths: builds the public request URL |
| `replayCache` | | in memory; share one between replicas (`add(key, ttl)` returns `false` for a replay) |
| `authorizationServerMetadata` | | `true` |

## Troubleshooting

`npx lumoauth check` prints what the registration says, the discovery document and the `401` challenge. With `LUMOAUTH_MCP_SERVER_KEY` set, it also states whether LumoAuth accepts the key, the mode of tool pinning and the number of approved tools.

| What you see | Why | What to do |
| --- | --- | --- |
| `LumoAuth has no active MCP server` at start-up | The server id or the organization slug is wrong. | Copy both again from the portal. |
| `404` from `curl` | The quick start's route accepts only `POST`. | Use `curl -i -X POST`. |
| `Protected resource … does not match expected …` | The client connects to a URL that differs from the Resource URI. `localhost` and `127.0.0.1` count as different. | Use the Resource URI exactly. |
| `invalid_dpop_proof` or `DPoP proof required` | **Require DPoP** is on and the client sends no proof. | Switch it off. The server follows within about a minute. |
| `This MCP server's registration needs its server key` | **Per-tool grants** is on and the server has no key. | Set `LUMOAUTH_MCP_SERVER_KEY`. See [The server key](#the-server-key). |
| `LumoAuth does not accept the server key` in the log | The key was replaced or removed, or it belongs to another MCP server. | Create a key on the server's **Server key** page and set it. |
| `LumoAuth does not accept the assertion of the server key` with a sentence about the clock | The clock of the machine is wrong, so the times in the assertion are outside the 60 seconds that LumoAuth accepts. | Correct the clock of the machine, for example with NTP. The key itself is good. |
| `This MCP server cannot check tool calls` with `503` | The server has no `auth.secureTools(server)`, and other code read the request body before `auth.protect()`. | Add `auth.secureTools(server)`, or put `express.json()` before `auth.protect()`. See [Without `auth.secureTools(server)`](#without-authsecuretoolsserver). |
| `Limit reached: …` | The call is above a limit that an administrator set in LumoAuth. | Wait for the stated time, or change the limit in LumoAuth. See [Limits](#limits). |
| `This approval was used already` or `The approval is for another call` | LumoAuth confirms an approval for one exact call. | The agent asks for a new approval. See [LumoAuth confirms the approval for each call](#lumoauth-confirms-the-approval-for-each-call). |
| `LumoAuth did not confirm the approval, so the tool was not run.` | The server could not reach `{issuer}/jit/redeem` within 5 seconds, or `ensureJit()` ran in a handler without a guard. The log names the cause. | Check the outbound connection of the server, or add `auth.secureTools(server)` or `auth.guard()`. |
| `insufficient_authorization_details` although the access token has `authorization_details` | Only a JIT token in `X-LumoAuth-Jit-Token` counts as an approval. | Send the JIT token of the approval. See [What counts as an approval](#what-counts-as-an-approval). |
| `Tool '…' is not approved yet` | Tool pinning withholds a new or changed tool. | Approve the tool on the server's page, under **Tools**. See [Tool pinning](#tool-pinning). |
| `LumoAuth policy does not allow this caller to run '…'` | **Per-tool grants** is on and the caller has no grant. | Grant the tool, or add a rule. See [Per-tool grants](#per-tool-grants). |
| `503` with `server_disabled` | The server is suspended or deleted in LumoAuth. | Set its status to active. The server follows within about a minute. |
| `invalid_scope` … `not allowed for this client` | The application does not allow a scope that the client asks for. | Add the scope to the application's **Scopes**. Many clients add `offline_access` on their own. |
| `Invalid Redirect URL` on a LumoAuth page | The client's redirect URI is not registered. A changing port is accepted on `127.0.0.1` and `[::1]`, and on `http://localhost` for a public application (**Single-page or mobile app**, or a metadata-document client such as Claude Code). The host and path must be the registered ones: `localhost` and `127.0.0.1` count as different. A confidential application needs the exact port on `localhost`. | Register the URI that the client uses (for example `http://localhost/callback`) on a public application, or give the client a fixed callback port. |
| `Dynamic client registration is not enabled` | The client tried to register itself, which is off by default. | Give the client a client ID, as in [step 4](#4-sign-in-from-a-client). |
| The list of tools is empty | **Per-tool grants** is on and the caller has no grant, or the server could not read its settings from LumoAuth. | See [Per-tool grants](#per-tool-grants) and the server's log. |
| A changed Resource URI has no effect | The package reads the Resource URI at start-up only. | Restart the server. |

## Requirements

Node 20 or later. The package installs `@lumoauth/agent` and `@lumoauth/shared` 1.2 or later, the releases with access-token and DPoP verification. Install the MCP SDK yourself: the tests run against `@modelcontextprotocol/sdk` 1.32 and `@modelcontextprotocol/server` 2.4.

## License

MIT
