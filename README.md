<div align="center">

<a href="https://lumoauth.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal-reversed.svg">
    <img src="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal.svg" alt="LumoAuth" height="36">
  </picture>
</a>

# LumoAuth for MCP servers

**Add sign-in and per-tool access control to any MCP server.**<br>
Three lines for the official TypeScript SDK. One command for everything else.

[![@lumoauth/mcp on npm](https://img.shields.io/badge/npm-%40lumoauth%2Fmcp-111)](https://www.npmjs.com/package/@lumoauth/mcp)
[![lumoauth on npm](https://img.shields.io/badge/npm-lumoauth-111)](https://www.npmjs.com/package/lumoauth)
[![Node 20+](https://img.shields.io/badge/node-20%2B-111)](#development)
[![License: MIT](https://img.shields.io/badge/license-MIT-111)](#license)

[Which package?](#which-package-do-i-need) · [`@lumoauth/mcp`](packages/mcp) · [`lumoauth`](packages/lumoauth) · [Server key](#the-server-key) · [How it works](#how-it-works) · [Docs](https://docs.lumoauth.dev/mcp/)

</div>

---

## Which package do I need?

| You have… | Use | Start here |
| --- | --- | --- |
| A server built with the official TypeScript SDK, v1 or v2 | [`@lumoauth/mcp`](packages/mcp) | [Quick start](packages/mcp#quick-start) |
| Any other MCP server, in any language, over HTTP or stdio | [`npx lumoauth secure`](packages/lumoauth) | [Quick start](packages/lumoauth#quick-start) |
| An Envoy proxy or Kubernetes service mesh | [`npx lumoauth ext-authz`](packages/lumoauth#kubernetes-sidecar-and-envoy-ext_authz) | [Deployment guide](packages/lumoauth#kubernetes-sidecar-and-envoy-ext_authz) |
| A FastMCP server in Python | [`lumoauth-fastmcp`](https://github.com/LumoAuth/mcp-fastmcp) | [Quick start](https://github.com/LumoAuth/mcp-fastmcp#quick-start) |

**Inside your server**, three lines with Express:

```ts
const auth = lumoAuth();                    // reads LUMOAUTH_ORG_ID, LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_MCP_SERVER_KEY
app.use(auth.router());                     // discovery for MCP clients
app.post('/mcp', auth.protect(), mcp);      // 401 challenge, token check, stop check, req.auth

auth.secureTools(server);                   // where you build the McpServer: tool pinning, per-tool grants
```

**In front of your server**, without changing its code:

```bash
export LUMOAUTH_ORG_ID=acme
export LUMOAUTH_MCP_SERVER_ID=mcp_0123456789abcdef01234567
export LUMOAUTH_MCP_SERVER_KEY=lmsk_…

npx lumoauth secure --upstream http://127.0.0.1:8000/mcp
```

Both read three values from the environment: the organization, the server id and the server key. The portal opens the **Server key** page after you register the MCP server, and it shows the complete `export LUMOAUTH_MCP_SERVER_KEY=…` line once. Each package's quick start has the steps: [`@lumoauth/mcp`](packages/mcp#quick-start) and [`lumoauth`](packages/lumoauth#quick-start).

<table>
<tr>
<td width="33%" valign="top">

**Standard discovery**<br>
MCP clients read one well-known address on your server to find LumoAuth. No custom handshakes.

</td>
<td width="33%" valign="top">

**Sign-in and consent**<br>
LumoAuth shows the sign-in and consent screens. Your server never handles a password.

</td>
<td width="33%" valign="top">

**Token checks on your server**<br>
Each request is checked locally: signature, issuer, audience, expiry and DPoP binding.

</td>
</tr>
<tr>
<td valign="top">

**The verified caller**<br>
Your code gets a person, an AI agent, or an agent that acts for a person.

</td>
<td valign="top">

**Rules per tool**<br>
Require a scope, a person or an agent capability for each tool.

</td>
<td valign="top">

**Policy in LumoAuth**<br>
Grant each tool to a person or an agent in LumoAuth. A change applies within 30 seconds, without a restart.

</td>
</tr>
<tr>
<td valign="top">

**A stop within seconds**<br>
Stop an agent, block a user or revoke a token in LumoAuth. A tool that can change something stops running for that caller within 5 seconds.

</td>
<td valign="top">

**Tool pinning**<br>
LumoAuth pins the definition of each approved tool. A new or changed tool is withheld until an administrator approves it.

</td>
<td valign="top">

**Settings without a restart**<br>
A changed scope, a changed **Require DPoP** switch or a suspended server applies within about a minute.

</td>
</tr>
<tr>
<td valign="top">

**Step-up approval (JIT)**<br>
Require human approval (RFC 9396 `authorization_details`) before an agent can run a sensitive tool.

</td>
<td valign="top">

**Token Vault for SaaS APIs**<br>
Fetch short-lived GitHub, Slack, or Jira tokens (`auth.vaultToken(...)` or `--vault`) scoped to the caller.

</td>
<td valign="top">

**Tracing & K8s / Envoy**<br>
Propagate W3C `traceparent` headers to LumoAuth's audit log, and deploy as a Kubernetes sidecar or Envoy `ext_authz` filter.

</td>
</tr>
</table>

## The server key

The server key is the credential with which an MCP server asks LumoAuth as itself. Each MCP server has its own key, from the **Server key** page of the server in the portal. Both packages read it from `LUMOAUTH_MCP_SERVER_KEY`. They never send the key and never write it to a log: for each request to LumoAuth they sign a new assertion with it.

A newly registered server has **Per-tool grants** on, so the key is part of the first run. Without it, the server rejects every tool call and names the missing key.

| With the server key | What happens |
| --- | --- |
| Stop checks | LumoAuth confirms each token before a tool runs. |
| Tool pinning | The packages report the tool list. A new or changed tool is withheld until an administrator approves it, or only recorded when you choose that. |
| Per-tool grants | Each tool runs only for a caller that a rule or a grant allows. A tool that no rule and no grant allows is refused. |
| Limits | A call above a limit that an administrator set in LumoAuth is refused, with the time to wait. |
| Outcome reports | LumoAuth records whether a call that it allowed succeeded, failed or did not run. The packages never send arguments or results. |
| The registration | The packages read it again every minute while requests arrive. |

### How fast a stop takes effect

| Request | A stop takes effect within |
| --- | --- |
| A call to a tool that can change something | 5 seconds |
| A call to a read-only tool, `tools/list` and every other request | 60 seconds |
| Any request, without a server key | the lifetime of the token: 10 minutes by default for a new server, 1 hour for a server registered earlier |

### When LumoAuth cannot be reached

The token check needs no call to LumoAuth, so sign-in checks keep working. A read-only tool and `tools/list` pass on the local token check. A state-changing tool passes for 30 seconds after LumoAuth last confirmed the same token, and is refused after that. A tool that needs a grant is refused unless LumoAuth answered for it in the last 30 seconds. Approved tools stay available, and a new or changed tool stays withheld.

### Configuration

| Environment variable | `@lumoauth/mcp` option | `lumoauth` flag | Meaning |
| --- | --- | --- | --- |
| `LUMOAUTH_ORG_ID` | `orgId` | `--org` | The organization's slug |
| `LUMOAUTH_MCP_SERVER_ID` | `serverId` | `--server` | The registered MCP server (`mcp_…`) |
| `LUMOAUTH_MCP_SERVER_KEY` | `serverKey` | none: environment only | The server key (`lmsk_…`) |
| `LUMOAUTH_URL` | `lumoauthUrl` | `--lumoauth-url` | `https://eu.app.lumoauth.dev` for the EU region |
| `LUMOAUTH_MCP_OUTAGE_GRACE` | `outageGrace` | `--outage-grace` | Seconds for which a state-changing call passes during an outage (default `30`) |
| | `stopChecks: false` | `--no-stop-checks` | Do not confirm tokens with LumoAuth |
| `LUMOAUTH_MCP_REPORT_OUTCOMES=0` | `reportOutcomes: false` | `--no-outcome-reports` | Send no outcome reports |
| | `amount` next to `jit` | `--jit-amount` | Where the amount and the currency of a call are, for an approval that carries an amount |
| `LUMOAUTH_MCP_CLIENT_ID`, `LUMOAUTH_MCP_CLIENT_SECRET` | `clientId`, `clientSecret` | | The earlier set-up for per-tool grants. It still works; the server key wins when both are set |

**Require DPoP** is off for a new MCP server on every path: the portal wizard, the Get started page, the Admin API and the CLI. Switch it on when every client that connects sends DPoP proofs. Claude Code, ChatGPT and Cursor send none today.

The package READMEs describe each protection in full: [`@lumoauth/mcp`](packages/mcp#the-server-key) and [`lumoauth`](packages/lumoauth#the-server-key).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LumoAuth/mcp-typescript/main/assets/how-it-works-dark.svg">
    <img src="https://raw.githubusercontent.com/LumoAuth/mcp-typescript/main/assets/how-it-works.svg" alt="An MCP client calls your server without a token and gets a 401 that says where to sign in. The user signs in through LumoAuth, which issues a token for this server only. The client calls the tool with the token. Your server checks the token and runs the tool." width="720">
  </picture>
</p>

LumoAuth is the authorization server, and your MCP server is a resource server. LumoAuth already does the authorization-server half of the MCP specification: client registration, consent, tokens bound to one server, DPoP, per-server scopes and an endpoint for per-tool policy.

These packages do not proxy OAuth flows or issue tokens. They give your server the resource-server half. They read as much as possible from the server's registration in LumoAuth, so your code needs only the organization, the server id and the server key.

1. **Discovery.** Serve protected resource metadata at the server's own origin. It names the organization's issuer, so clients find LumoAuth through `{issuer}/.well-known/openid-configuration`.
2. **Challenge.** Answer `401` with `WWW-Authenticate` pointing to that document. The challenge carries the registration's basic scopes, uses the `DPoP` scheme when the registration requires DPoP, and states the real reason when a token is rejected.
3. **Verification.** Verify LumoAuth's `at+jwt` tokens locally with the LumoAuth SDK's verifier (`@lumoauth/agent`), including the DPoP binding. LumoAuth's rule for comparing resource URIs applies to audiences too, so `https://x.example.com` and `https://x.example.com/` both match.
4. **Identity & Tracing.** Give tools the verified caller: user or agent, the delegation chain, scopes, capabilities, JIT `authorizationDetails`, and W3C `traceparent` / `traceId`. Every request to LumoAuth for an MCP request carries the trace context.
5. **Authorization & Step-up (JIT).** Check scopes with LumoAuth's wildcard rule, check the caller (people only, or agents with capabilities), require RFC 9396 Just-in-Time approvals for high-risk tools, ask LumoAuth's per-tool policy, and filter `tools/list` so callers only see tools they are permitted to run. The server asks with its server key and never forwards the caller's token. An approval is the JIT token in the `X-LumoAuth-Jit-Token` header, and LumoAuth confirms it for each call before the tool runs.
6. **Stop checks and tool pinning.** With the server key, ask LumoAuth whether the token is still active before a tool runs, and withhold a tool whose definition is new or changed until an administrator approves it.
7. **Token Vault.** Exchange the verified caller's context for short-lived outbound OAuth tokens (GitHub, Slack, Jira, Google Workspace) from LumoAuth's Token Vault without exposing refresh tokens.

`lumoauth secure` and `lumoauth ext-authz` do the same steps as a reverse proxy or Envoy authorization service, for servers whose code you do not want to change.

### Standards

| Plain name | Standard |
| --- | --- |
| Protected resource metadata | RFC 9728 |
| Resource indicators | RFC 8707 |
| DPoP | RFC 9449 |
| JWT access tokens (`at+jwt`) | RFC 9068 |
| Rich Authorization Requests (JIT step-up) | RFC 9396 |
| Distributed Trace Context (`traceparent`) | W3C Trace Context |
| Model Context Protocol authorization | MCP Authorization specification |

## Development

```bash
npm install
npm run build
npm test
```

The end-to-end tests run real MCP servers built with SDK v1 and v2, a stdio server, and the `lumoauth` binary against a fake LumoAuth organization. `packages/mcp/tests/vectors/` holds the test vectors for the hash of a tool definition and for the digest of a tool call. The tests load a network guard, so no test can reach a host other than this machine.

## License

MIT
