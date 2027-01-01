# LumoAuth for TypeScript MCP SDK: unreleased

**Release Date:** to be set at release  
**Tag:** to be set at release

The sections below describe changes that are in the source and in no published version. At release, this file gets the name of the version.

---

## Highlights

### Check any MCP server from the outside (`lumoauth`)

`npx lumoauth check <url>` checks an MCP server the way a client meets it. This form needs no LumoAuth account, no organization and no key. The server can be of any vendor, with any authorization server.

- **What it checks.** The address and TLS. The `401` for a call without a token, and its `WWW-Authenticate` header. The protected resource metadata (RFC 9728). The metadata of the authorization server: issuer, endpoints, PKCE with S256, the `resource` parameter and `iss` in the authorization response (RFC 9207). How a client gets a client ID: Client ID Metadata Documents or dynamic client registration. Whether the server requires DPoP.
- **Three calls that the server must refuse.** A random token, a token without a signature (`alg: none`) and a token that a foreign key signed. The last two carry the right issuer and audience, so the check finds a server that reads the claims and does not verify the signature.
- **The first problem, with the fix.** When a check fails, the report ends with the check that failed first, what the command saw, and what to do. The command then exits with code 1. A warning does not change the exit code.
- **`--json`** prints the same result as JSON. Each check has a stable `id`, such as `challenge.no_token` or `refusals.unsigned`. The ids are the ids of `lumo mcp doctor` in the LumoAuth CLI.
- **The command sends no credential of yours.** It reads no LumoAuth setting from the environment. It follows no redirect, and it talks only to `https` addresses and to `http` addresses on this computer.
- **Dynamic registration is checked with one registration that a correct endpoint refuses.** If an endpoint registers it, the report says so, and the command deletes that client when the answer allows it.

`npx lumoauth check` without an address is unchanged: it reads your settings and asks LumoAuth about your own server. An address that is the value of `--issuer` or `--resource` is a setting, and it does not start the outside check.

The checks that need a real token are in the LumoAuth CLI: `lumo mcp doctor <url> --interactive`.

### An agent for an application in one command (`lumoauth`)

`npx lumoauth init` gives the project in the current folder an agent in LumoAuth. It is for an application whose agent calls tools, such as a Next.js application with the Vercel AI SDK. It replaces the registration of an agent by hand in the portal.

- **One approval in the browser.** The command registers the agent through the enrollment by code. The terminal prints a code and a key fingerprint, and you approve on a page of the portal that shows the same two values. No administrator credential stays on the computer.
- **The key stays on the computer.** The agent's private key is stored in `.lumoauth/`, with file mode `0600`, and the command adds the folder to `.gitignore`. LumoAuth gets the public key only. The agent signs in with `private_key_jwt`, and its tokens are bound with DPoP.
- **It reads the project.** The command finds Next.js and the sign-in library in `package.json`: Clerk, Auth.js, Auth0, Supabase, Firebase, LumoAuth or none. For sign-in with LumoAuth it writes the client ID of the organization's Starter App, so you register no application. For another sign-in library it prints the steps for **Users from your identity provider**.
- **It overwrites nothing.** It adds the entries that are missing to `.env.local`, and a value that is set stays. It creates `lib/lumoauth.ts` and one example tool only when the files do not exist. A second run changes nothing.
- **It asks before it writes.** `--yes` skips the question. Other options: `--org`, `--lumoauth-url`, `--name`, `--capability` (repeatable), `--act-for-users`, `--dir`, `--no-browser`.
- **Only a capability that reads is ticked in advance.** On the approval page you tick every other capability yourself.

The starter of `npx create-lumo-agent` uses this command as its only setup step. The command needs a LumoAuth server that names the Starter App in the answer of an enrollment; with an earlier server it writes the other entries and prints a note about the client ID.

### Who approves a call of a tool that asks a person (READMEs)

The READMEs of both packages now say who approves the call of a tool with the rule **Asks a person**. The rule works on every plan. On the Business plan, which includes separation of duties for agent approvals, a person other than the agent's owner approves each call. On the Developer and Pro plans the owner of the agent may also decide a call, with the permission `jit.approve`. A call that waits for a person counts as one of the requests that the plan includes each month. No code changed for this.

### `LICENSE` files

The repository and both packages now hold the text of the MIT License, the license that each `package.json` names. npm puts the file in each package. The license did not change.

## Upgrade Notes

- `check` now accepts one argument that is an address. Before, an argument without an option name stopped the command with an error about the arguments.
- A local authorization server with a certificate of your own authority needs `NODE_EXTRA_CA_CERTS` for `check <url>`.
