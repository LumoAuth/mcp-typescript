import { createServer as createNetServer } from 'node:net';
import { parseArgs } from 'node:util';
import { KEY_REQUIRED_MESSAGE, lumoAuth, type AuthorizationDetail, type DelegatedCallPolicy, type LumoMcpAuth } from '@lumoauth/mcp';
import { isOutsideCheck, runOutsideCheck } from './check-outside';
import { runDemoServer, DEMO_PRESETS } from './demo-server';
import { DevError, registerLocalServer, storedServer, type LocalServer } from './dev';
import { createExtAuthzServer } from './ext-authz';
import { init } from './init';
import type { AmountArguments } from './outcomes';
import { createSecureProxy, type ProxyOptions } from './proxy';
import { StdioBridge } from './stdio';
import { startUpstream, waitForUpstream } from './supervise';
import { createTips } from './tips';
import { readUpstreamToolsAsClient } from './upstream-tools';

const VERSION = '3.0.0';

const HELP = `lumoauth: put LumoAuth in front of an MCP server

Usage:
  npx lumoauth dev [--upstream <url> [-- <command that starts it>] | --stdio -- <command>]
  npx lumoauth secure --upstream <url> [options] [-- <command that starts it>]
  npx lumoauth secure --stdio [options] -- <stdio server command>
  npx lumoauth ext-authz [options]
  npx lumoauth check [options]
  npx lumoauth check <url> [--json]
  npx lumoauth init [--org <slug>] [--yes]

Commands:
  init       Give the project in this folder an agent in LumoAuth, for an
             application whose agent calls tools. It reads package.json
             (Next.js, and the sign-in library: Clerk, Auth.js, Auth0,
             Supabase, Firebase, LumoAuth or none), registers an agent that
             you approve once in the browser, stores the agent's private key
             in .lumoauth/ (added to .gitignore), adds the entries that are
             missing to the environment file, and creates lib/lumoauth.ts and
             one example tool when they do not exist. It asks before it
             writes, and a second run changes nothing that is there.
             Options: --yes (no question), --org <slug>, --lumoauth-url <url>,
             --name <agent name>, --capability <resource:action> (repeatable,
             default invoices:read), --act-for-users, --dir <folder>,
             --no-browser.
  dev        Start here. Protect an MCP server on this computer in one step:
             sign in or sign up in the browser, and lumoauth registers the
             server, gets its key and starts. Without --upstream or --stdio it
             runs a small demo server with a tool that everyone may use, one
             that only you may use and one that is blocked.
             Options: --port, --name <name>, --org <slug>, --lumoauth-url <url>,
             --no-browser.
             With an API key of the organization in LUMOAUTH_API_KEY (scope
             admin:analytics:read), dev also prints why LumoAuth refused a
             request, and the fix. The key is read from the environment only.
  secure     Serve the MCP server over HTTP behind LumoAuth: OAuth discovery,
             token checks (Bearer and DPoP) and LumoAuth's per-tool policy.
             With a server key: stop checks and tool pinning too.
             The server's own code does not change.
  ext-authz  Run as an Envoy HTTP ext_authz check server for Kubernetes / service
             mesh deployments, returning 200 OK with X-LumoAuth-* headers or
             401/403 RFC 9728 challenges.
  check      Show what LumoAuth's registration says, the discovery document
             and the 401 challenge, and whether LumoAuth accepts the server
             key. Then exit: 0 when all is well, 1 when something is not.
             With an address (check <url>): check any MCP server from the
             outside, as a client meets it. This form needs no LumoAuth
             account and no key, and the server can be of any vendor. It
             checks the 401 challenge, the protected resource metadata, the
             authorization server (issuer, PKCE, iss), how clients register,
             DPoP, and that the server refuses a random token, a token
             without a signature and a token signed with a foreign key. It
             names the first check that failed and what to do. --json prints
             the result as JSON.

Server key:
  LUMOAUTH_MCP_SERVER_KEY  The key of the MCP server (lmsk_...), from the server's
             page in the LumoAuth portal ("Server key"). It is read from the
             environment only. There is no flag for it, because a flag shows
             in the process list of the machine. With the key:
             - LumoAuth confirms each token, so a stopped agent, a blocked user
               or a revoked token loses access within seconds (stop checks);
             - the tools are pinned: a tool whose definition is new or changed
               is withheld until an administrator approves it (mode enforce),
               or only reported (mode record);
             - the per-tool policy follows the switch on the registration;
             - a changed registration applies within a minute, without a restart;
             - LumoAuth learns what became of each tool call that it allowed
               (see --no-outcome-reports).

Options:
  --org <slug>           Organization (LUMOAUTH_ORG_ID)
  --server <id>          Registered MCP server id, mcp_... (LUMOAUTH_MCP_SERVER_ID)
  --resource <uri>       Resource URI, when there is no server id (LUMOAUTH_MCP_RESOURCE)
  --lumoauth-url <url>   LumoAuth instance (LUMOAUTH_URL, default https://app.lumoauth.dev)
  --issuer <url>         Organization issuer, for a custom domain (LUMOAUTH_ISSUER)
  --upstream <url>       The MCP endpoint to protect, e.g. http://127.0.0.1:8000/mcp
  --stdio                The command after -- is a stdio MCP server
  --max-sessions <n>     With --stdio: most sessions, each with a process (default 100)
  --max-sessions-per-caller <n>
                         With --stdio: most sessions of one caller (default 20)
  --session-idle-timeout <minutes>
                         With --stdio: close a session that is not used (default 30)
  --pass-env <name>      Give the command after -- this LumoAuth credential of the
                         environment too, which it does not get by default; repeatable
  --ext-authz            Run in Envoy HTTP ext_authz check mode
  --port <n>             Port to listen on (PORT, default 8080)
  --host <address>       Address to listen on (default 0.0.0.0; 127.0.0.1 with
                         ext-authz)
  --path <path>          Public path of the MCP endpoint (default: the Resource URI's path, or /mcp)
  --public-url <url>     Public URL of this service's root, for the DPoP check: a proof
                         must name this URL plus the request path (default: the
                         Resource URI's origin). Set it when a proxy in front
                         removes a path prefix, e.g. https://gw.example.com/invoices
  --scope <scope>        A scope every request needs; repeat for more
  --public <path>        Let GET and HEAD read this path without a token (health
                         checks); repeatable
  --jit <tool=type[:a]>  Require a JIT/RAR grant for a tool (e.g. refund=payment:refund); repeatable.
                         LumoAuth confirms the approval for each call before the tool runs
  --jit-amount <tool=amountArg,currencyArg>
                         The arguments of a tool that hold the amount and the currency of a
                         call (e.g. refund=amount,currency); repeatable. LumoAuth then
                         refuses a call above the approved amount
  --vault <slug=conn>    Inject X-LumoAuth-Vault-<Slug>-Token from Token Vault; repeatable.
                         Needs an agent: LUMOAUTH_AGENT_CLIENT_ID and
                         LUMOAUTH_AGENT_CLIENT_SECRET, or LUMOAUTH_AGENT_TOKEN
  --tool-policy          Always ask LumoAuth's per-tool policy, whatever the registration
                         says (needs the server key, or LUMOAUTH_MCP_CLIENT_ID and _SECRET)
  --no-tool-policy       Without a server key: do not ask LumoAuth about tools.
                         With one, the policy follows the switch on the registration
  --outage-grace <seconds>
                         With a server key: how long a state-changing tool call still
                         passes while LumoAuth cannot be reached, counted from the last
                         time LumoAuth confirmed the same token (LUMOAUTH_MCP_OUTAGE_GRACE,
                         default 30; 0 refuses at once)
  --no-stop-checks       With a server key: do not confirm tokens with LumoAuth. A stopped
                         caller then keeps access until its token expires
  --no-outcome-reports   With a server key: do not tell LumoAuth what became of a tool call
                         (succeeded, failed or not run, and the run time). Arguments, results
                         and error messages are never sent (LUMOAUTH_MCP_REPORT_OUTCOMES=0)
  --delegated-calls <who>
                         Who needs the grant when an agent acts for a person:
                         agent (default), both or subject
  --no-identity-headers  Do not send X-LumoAuth-* identity headers upstream
  -h, --help             Show this help
  -v, --version          Show the version
`;

const LUMOAUTH_OPTIONS = {
    org: { type: 'string' },
    server: { type: 'string' },
    resource: { type: 'string' },
    'lumoauth-url': { type: 'string' },
    issuer: { type: 'string' },
    scope: { type: 'string', multiple: true },
} as const;

type LumoAuthValues = {
    org?: string;
    server?: string;
    resource?: string;
    'lumoauth-url'?: string;
    issuer?: string;
    scope?: string[];
};

class UsageError extends Error {}

const DELEGATED_CALLS = ['agent', 'both', 'subject'] as const;

function parseDelegatedCalls(value?: string): DelegatedCallPolicy | undefined {
    if (value === undefined) return undefined;
    const mode = DELEGATED_CALLS.find((known) => known === value);
    if (!mode) throw new UsageError(`--delegated-calls must be agent, both or subject, got '${value}'`);
    return mode;
}

interface RuntimeValues {
    'outage-grace'?: string;
    'no-stop-checks'?: boolean;
    'no-outcome-reports'?: boolean;
}

function parseOutageGrace(value?: string): number | undefined {
    if (value === undefined) return undefined;
    const seconds = Number(value);
    if (value.trim() === '' || !Number.isFinite(seconds) || seconds < 0) {
        throw new UsageError(`--outage-grace must be a number of seconds, 0 or more, got '${value}'`);
    }
    return seconds;
}

/** The server key comes from the environment only: a flag would show it in the process list. */
function refuseKeyFlag(args: string[]): void {
    if (args.some((arg) => arg === '--server-key' || arg.startsWith('--server-key='))) {
        throw new UsageError(
            'there is no --server-key flag, because a flag shows in the process list. Set LUMOAUTH_MCP_SERVER_KEY in the environment',
        );
    }
}

function makeAuth(
    values: LumoAuthValues,
    publicUrl?: string,
    delegatedCalls?: DelegatedCallPolicy,
    runtime: RuntimeValues = {},
): LumoMcpAuth {
    return lumoAuth({
        orgId: values.org,
        serverId: values.server,
        resource: values.resource,
        lumoauthUrl: values['lumoauth-url'],
        issuer: values.issuer,
        requiredScopes: values.scope,
        requestUrl: publicUrl ? publicRequestUrl(publicUrl) : undefined,
        delegatedCalls,
        outageGrace: parseOutageGrace(runtime['outage-grace']),
        stopChecks: runtime['no-stop-checks'] ? false : undefined,
        // Left out, the environment decides (LUMOAUTH_MCP_REPORT_OUTCOMES=0), and the default is on.
        reportOutcomes: runtime['no-outcome-reports'] ? false : undefined,
        clientInfo: { name: 'lumoauth', version: VERSION },
        // The CLI writes its own summary, and keeps standard output for results.
        startupSummary: false,
        logger: (_level, message) => console.error(`lumoauth: ${message}`),
    });
}

/**
 * `--public-url`: the DPoP `htu` of a request is this URL followed by the
 * request's path (without the query), e.g. `https://gw.example.com/invoices`
 * + `/mcp`.
 */
export function publicRequestUrl(publicUrl: string): (request: { url: string }) => string {
    let base: URL;
    try {
        base = new URL(publicUrl);
    } catch {
        throw new UsageError(`--public-url must be an absolute URL, got '${publicUrl}'`);
    }
    if ((base.protocol !== 'https:' && base.protocol !== 'http:') || base.search || base.hash) {
        throw new UsageError(`--public-url must be an http(s) URL without a query, got '${publicUrl}'`);
    }
    const root = `${base.origin}${base.pathname.replace(/\/+$/, '')}`;
    return (request) => {
        const path = /^https?:\/\//i.test(request.url) ? new URL(request.url).pathname : request.url.split('?')[0];
        return `${root}${path.startsWith('/') ? path : `/${path}`}`;
    };
}

const log = (line: string) => console.error(line);

function parseJitSpecs(specs?: string[]): Record<string, AuthorizationDetail> | undefined {
    if (!specs || specs.length === 0) return undefined;
    const out: Record<string, AuthorizationDetail> = {};
    for (const raw of specs) {
        const eq = raw.indexOf('=');
        if (eq <= 0 || eq === raw.length - 1) {
            throw new UsageError(`--jit must be <tool>=<type>[:action1,action2], got '${raw}'`);
        }
        const tool = raw.slice(0, eq).trim();
        const rest = raw.slice(eq + 1).trim();
        const [type, actionsRaw] = rest.split(':', 2);
        if (!tool || !type) throw new UsageError(`--jit must be <tool>=<type>[:action1,action2], got '${raw}'`);
        const actions = actionsRaw
            ? actionsRaw
                  .split(',')
                  .map((a) => a.trim())
                  .filter(Boolean)
            : undefined;
        out[tool] = actions && actions.length > 0 ? { type, actions } : { type };
    }
    return out;
}

const JIT_AMOUNT_FORM = '--jit-amount must be <tool>=<amountArg>,<currencyArg>, for example refund=amount,currency';

/** `--jit-amount refund=amount,currency`: the names of the two arguments, by tool. */
export function parseJitAmountSpecs(specs?: string[]): Record<string, AmountArguments> | undefined {
    if (!specs || specs.length === 0) return undefined;
    const out: Record<string, AmountArguments> = Object.create(null) as Record<string, AmountArguments>;
    for (const raw of specs) {
        const eq = raw.indexOf('=');
        const tool = eq > 0 ? raw.slice(0, eq).trim() : '';
        const names = eq > 0 ? raw.slice(eq + 1).split(',').map((name) => name.trim()) : [];
        if (!tool || names.length !== 2 || !names[0] || !names[1]) throw new UsageError(`${JIT_AMOUNT_FORM}, got '${raw}'`);
        if (tool in out) throw new UsageError(`--jit-amount names the tool '${tool}' twice`);
        out[tool] = { amount: names[0], currency: names[1] };
    }
    return out;
}

function parseVaultSpecs(specs?: string[]): Record<string, string> | undefined {
    if (!specs || specs.length === 0) return undefined;
    const out: Record<string, string> = {};
    for (const raw of specs) {
        const eq = raw.indexOf('=');
        if (eq <= 0 || eq === raw.length - 1) {
            throw new UsageError(`--vault must be <slug>=<connection_id>, got '${raw}'`);
        }
        const slug = raw.slice(0, eq).trim();
        const conn = raw.slice(eq + 1).trim();
        if (!slug || !conn) throw new UsageError(`--vault must be <slug>=<connection_id>, got '${raw}'`);
        out[slug] = conn;
    }
    return out;
}

/**
 * Send what still waits for LumoAuth (outcome reports, refusal counts),
 * then exit. The process waits 3 seconds at most for that.
 */
function exitAfterClose(auth: LumoMcpAuth): void {
    const exit = () => process.exit(0);
    setTimeout(exit, 3000).unref();
    void auth
        .close()
        .catch(() => undefined)
        .then(() => setTimeout(exit, 200).unref());
}

function positiveNumber(flag: string, text: string | undefined): number | undefined {
    if (text === undefined) return undefined;
    const value = Number(text);
    if (!Number.isInteger(value) || value < 1) throw new UsageError(`--${flag} needs a whole number above 0`);
    return value;
}

interface DevHooks {
    onDecision: ProxyOptions['onDecision'];
    ready: (auth: LumoMcpAuth) => void;
}

async function secure(args: string[], command: string[], forceExtAuthz = false, dev?: DevHooks): Promise<void> {
    refuseKeyFlag(args);
    const { values } = parseArgs({
        args,
        strict: true,
        options: {
            ...LUMOAUTH_OPTIONS,
            upstream: { type: 'string' },
            stdio: { type: 'boolean' },
            'ext-authz': { type: 'boolean' },
            port: { type: 'string' },
            host: { type: 'string' },
            path: { type: 'string' },
            public: { type: 'string', multiple: true },
            jit: { type: 'string', multiple: true },
            'jit-amount': { type: 'string', multiple: true },
            vault: { type: 'string', multiple: true },
            'tool-policy': { type: 'boolean' },
            'no-tool-policy': { type: 'boolean' },
            'delegated-calls': { type: 'string' },
            'no-identity-headers': { type: 'boolean' },
            'public-url': { type: 'string' },
            'outage-grace': { type: 'string' },
            'no-stop-checks': { type: 'boolean' },
            'no-outcome-reports': { type: 'boolean' },
            'pass-env': { type: 'string', multiple: true },
            'max-sessions': { type: 'string' },
            'max-sessions-per-caller': { type: 'string' },
            'session-idle-timeout': { type: 'string' },
        },
    });
    const isExtAuthz = forceExtAuthz || Boolean(values['ext-authz']);
    if (!isExtAuthz) {
        if (values.stdio && values.upstream) throw new UsageError('use --upstream or --stdio, not both');
        if (values.stdio && command.length === 0) {
            throw new UsageError('--stdio needs the server command after --, for example: lumoauth secure --stdio -- node server.js');
        }
        if (!values.stdio && !values.upstream) {
            throw new UsageError('say which server to protect: --upstream <url> for an HTTP server, or --stdio -- <command>');
        }
        if (values.upstream && !/^https?:\/\//.test(values.upstream)) {
            throw new UsageError(`--upstream must be an http(s) URL, got '${values.upstream}'`);
        }
    }

    const jit = parseJitSpecs(values.jit);
    const jitAmount = parseJitAmountSpecs(values['jit-amount']);
    const vaultConnections = parseVaultSpecs(values.vault);
    const auth = makeAuth(values, values['public-url'], parseDelegatedCalls(values['delegated-calls']), values);
    const config = await auth.ready();
    // `true`: the policy is always asked. `false`: with a server key the
    // switch on the registration decides; without one the policy is off.
    let toolPolicy = auth.hasToolPolicy && !values['no-tool-policy'];
    if (values['tool-policy']) {
        if (!auth.hasToolPolicy && !auth.hasServerKey) {
            throw new UsageError(
                '--tool-policy needs the server key: set LUMOAUTH_MCP_SERVER_KEY (the MCP server\'s page in the LumoAuth ' +
                    'portal, "Server key"). The older way still works: LUMOAUTH_MCP_CLIENT_ID and LUMOAUTH_MCP_CLIENT_SECRET, ' +
                    "the MCP server's own OAuth client with the client_credentials grant and the mcp:authorize scope",
            );
        }
        toolPolicy = true;
    }
    if (!auth.hasServerKey && (values['no-stop-checks'] || values['outage-grace'] !== undefined)) {
        log('lumoauth: --no-stop-checks and --outage-grace have no effect without a server key (LUMOAUTH_MCP_SERVER_KEY)');
    }
    if (!auth.hasServerKey && values['no-outcome-reports']) {
        log('lumoauth: --no-outcome-reports has no effect without a server key: nothing is reported without one');
    }
    if (auth.hasServerKey && values['no-tool-policy'] && auth.runtime?.config?.toolPolicy.enabled) {
        log(
            'lumoauth: --no-tool-policy does not switch off the per-tool grants of the registration. ' +
                'Switch them off on the MCP server in LumoAuth',
        );
    }
    const resourcePath = new URL(config.resource).pathname.replace(/\/+$/, '');
    const path = values.path ?? (resourcePath || '/mcp');
    const port = Number(values.port ?? process.env.PORT ?? 8080);
    // The answers of the check service carry identity headers and Token Vault
    // tokens for Envoy, so other machines reach it only when --host says so.
    const host = values.host ?? (isExtAuthz ? '127.0.0.1' : '0.0.0.0');
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError(`--port must be a port number, got '${values.port}'`);

    if (isExtAuthz) {
        const extServer = createExtAuthzServer({
            auth,
            toolPolicy,
            identityHeaders: !values['no-identity-headers'],
            publicPaths: values.public ?? ['/healthz', '/readyz'],
            jit,
            jitAmount,
            vaultConnections,
            log,
        });
        await new Promise<void>((resolve, reject) => {
            extServer.once('error', reject);
            extServer.listen(port, host, resolve);
        });
        const addr = extServer.address();
        const listening = typeof addr === 'object' && addr ? `${host}:${addr.port}` : `${host}:${port}`;
        log(`lumoauth: Envoy ext_authz server listening on http://${listening}`);
        log(`  resource       ${config.resource}${config.requireDpop ? '  (DPoP required)' : ''}`);
        log(`  issuer         ${config.issuer}`);
        if (auth.hasServerKey) {
            log('  tool pinning   by tool name only: this service sees no tool lists. To check tool definitions, use lumoauth secure');
        } else {
            log(`  tool policy    ${toolPolicy ? `on (server ${config.serverId})` : 'off'}`);
        }
        log(auth.summary(toolPolicy));
        const stopExt = () => {
            log('lumoauth: stopping ext-authz');
            extServer.close();
            exitAfterClose(auth);
        };
        process.once('SIGINT', stopExt);
        process.once('SIGTERM', stopExt);
        return;
    }

    let child: ReturnType<typeof startUpstream> | undefined;
    if (values.upstream && command.length > 0) {
        child = startUpstream(command, values['pass-env']);
        child.on('exit', (code, signal) => {
            log(`lumoauth: the upstream command stopped (${signal ?? `exit code ${code}`})`);
            process.exit(code ?? 1);
        });
        await waitForUpstream(values.upstream, child);
    }

    const idleMinutes = positiveNumber('session-idle-timeout', values['session-idle-timeout']);
    const bridge = values.stdio
        ? new StdioBridge({
              command,
              auth,
              toolPolicy,
              passEnv: values['pass-env'],
              maxSessions: positiveNumber('max-sessions', values['max-sessions']),
              maxSessionsPerCaller: positiveNumber('max-sessions-per-caller', values['max-sessions-per-caller']),
              idleTimeoutMs: idleMinutes === undefined ? undefined : idleMinutes * 60_000,
              log,
          })
        : undefined;
    const server = createSecureProxy({
        auth,
        upstream: values.upstream,
        bridge,
        path,
        toolPolicy,
        identityHeaders: !values['no-identity-headers'],
        publicPaths: values.public ?? [],
        jit,
        jitAmount,
        vaultConnections,
        log,
        onDecision: dev?.onDecision,
    });
    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, resolve);
    });

    const address = server.address();
    const listening = typeof address === 'object' && address ? `${host}:${address.port}` : `${host}:${port}`;
    if (!dev) {
        log(`lumoauth: ${values.stdio ? `stdio server '${command.join(' ')}'` : values.upstream} is protected by LumoAuth`);
        log(`  listening      http://${listening}${path}`);
        log(`  resource       ${config.resource}${config.requireDpop ? '  (DPoP required)' : ''}`);
        log(`  issuer         ${config.issuer}`);
        log(`  discovery      ${config.resourceMetadataUrl}`);
        if (!auth.hasServerKey) log(`  tool policy    ${toolPolicy ? `on (server ${config.serverId})` : 'off'}`);
        if (config.resource.startsWith('https://')) {
            log('  Clients must reach this proxy at the Resource URI, through your TLS proxy or tunnel.');
        }
    }
    if (auth.runtime && values.upstream) {
        // Read the tool list now, so that the inventory and the summary do
        // not wait for the first client. The proxy asks as a client of its
        // own, without a token and without identity headers.
        try {
            const tools = await readUpstreamToolsAsClient(values.upstream, { name: 'lumoauth', version: VERSION });
            auth.inventory.observe(tools, { complete: true });
            await Promise.race([auth.runtime.settled(), new Promise((resolve) => setTimeout(resolve, 3000).unref())]);
        } catch (error) {
            log(`lumoauth: the tool list is not read yet (${(error as Error).message}). It is read when the first client lists the tools`);
        }
    }
    if (dev) dev.ready(auth);
    else log(auth.summary(toolPolicy));

    const stop = () => {
        log('lumoauth: stopping');
        server.close();
        void bridge?.close();
        child?.removeAllListeners('exit');
        child?.kill('SIGTERM');
        exitAfterClose(auth);
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
}

/**
 * Can an MCP client register itself? LumoAuth names its registration
 * endpoint in every discovery document, also when the organization has
 * dynamic registration switched off, so the metadata alone does not say.
 * The check sends an empty request (no credential, no redirect URI): it is
 * answered before anything is created, with 403 when registration is off,
 * 401 when an initial access token is required, and 400 for the missing
 * metadata when anyone may register.
 */
async function dynamicRegistration(endpoint: unknown): Promise<string> {
    if (typeof endpoint !== 'string') return 'no';
    let status: number;
    try {
        const response = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: '{}',
        });
        status = response.status;
        await response.body?.cancel();
    } catch (error) {
        return `unknown (${endpoint}: ${(error as Error).message})`;
    }
    if (status === 400) return 'yes';
    if (status === 401) return 'no: registration needs an initial access token, so MCP clients cannot register by themselves';
    if (status === 403) return 'no: not enabled for this organization (clients need a client metadata document or a registered client ID)';
    return `unknown (HTTP ${status} from ${endpoint})`;
}

/** What LumoAuth says to the server key: the runtime settings of the MCP server. */
function checkServerKey(auth: LumoMcpAuth, out: (line?: string) => void): void {
    const runtime = auth.runtime;
    if (!runtime) return;
    out('Server key:');
    const config = runtime.config;
    if (!config) {
        const why =
            runtime.configFailure === 'key_refused' && runtime.configFailureDescription
                ? // The key is not the problem: LumoAuth's sentence is shown as it is.
                  `NO: LumoAuth does not accept the assertion of the key (key id ${runtime.kid}): ${runtime.configFailureDescription}`
                : runtime.configFailure === 'key_refused'
                  ? `NO: LumoAuth does not accept the key (key id ${runtime.kid}). Copy the current key from the MCP server's page in the LumoAuth portal ("Server key")`
                  : runtime.configFailure === 'not_found'
                  ? 'NO: LumoAuth has no such MCP server. Check LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_ORG_ID'
                  : 'unknown: LumoAuth could not be reached';
        out(`  key accepted          ${why}`);
        process.exitCode = 1;
        out();
        return;
    }
    const ttl = runtime.ttl;
    const tools = [...config.tools.values()];
    const approved = tools.filter((tool) => tool.approvedHash !== null).length;
    const open = tools.length - approved;
    const enforce = config.toolPinning.mode === 'enforce';
    out('  key accepted          yes');
    out(`  server status         ${config.status}${config.status === 'active' ? '' : ': every request is refused until the server is active'}`);
    out(
        `  stop checks           on: LumoAuth confirms a token every ${ttl.strict} s for a state-changing tool call, ` +
            `every ${ttl.relaxed} s for other requests`,
    );
    out(
        `  tool pinning          ${config.toolPinning.mode}` +
            (config.toolPinning.baselineAt === null
                ? ' (no baseline yet: the first tool list that the server reports becomes the baseline)'
                : enforce
                  ? ': a new or changed tool is withheld until it is approved'
                  : ': a new or changed tool is reported, and stays available'),
    );
    out(`  tools                 ${approved} approved, ${open} ${enforce ? 'withheld' : 'not approved'}`);
    out(`  per-tool grants       ${config.toolPolicy.enabled ? 'on' : 'off'}`);
    if (config.reviewUrl) out(`  review                ${config.reviewUrl}`);
    if (config.status !== 'active') process.exitCode = 1;
    out();
}

async function check(args: string[]): Promise<void> {
    // `check <url>` looks at any MCP server from the outside and needs no account.
    if (isOutsideCheck(args, LUMOAUTH_OPTIONS)) return runOutsideCheck(args, VERSION);
    refuseKeyFlag(args);
    const { values } = parseArgs({ args, strict: true, options: LUMOAUTH_OPTIONS });
    const auth = makeAuth(values);
    const config = await auth.ready();
    const out = (line = '') => console.log(line);
    out('LumoAuth');
    out(`  issuer         ${config.issuer}`);
    out(`  MCP server     ${config.serverId ?? '(none: resource given directly)'}`);
    out(`  resource       ${config.resource}`);
    out(`  scopes         ${config.scopesSupported.join(' ') || '(none advertised)'}`);
    out(`  DPoP           ${config.requireDpop ? 'required' : 'accepted, not required'}`);
    if (auth.runtime) {
        out(`  server key     configured (key id ${auth.runtime.kid})`);
    } else if (auth.serverKeyRequired) {
        out('  server key     NOT CONFIGURED, and the registration needs one');
        out(`                 ${KEY_REQUIRED_MESSAGE}`);
        process.exitCode = 1;
    } else {
        out('  server key     not configured: no stop checks and no tool pinning (set LUMOAUTH_MCP_SERVER_KEY)');
    }
    out(`  tool policy    ${auth.hasToolPolicy ? `configured (client ${auth.clientId})` : auth.runtime ? 'asked with the server key' : 'not configured'}`);
    out();
    checkServerKey(auth, out);
    out(`Discovery document, served at ${config.resourceMetadataUrl}:`);
    out(JSON.stringify(await auth.protectedResourceMetadata(), null, 2));
    out();
    out('401 challenge:');
    out(`  WWW-Authenticate: ${auth.challenge(config, 401, { scope: config.requiredScopes }).wwwAuthenticate}`);
    out();

    const discoveryUrl = `${config.issuer}/.well-known/openid-configuration`;
    try {
        const response = await fetch(discoveryUrl, { headers: { Accept: 'application/json' } });
        const metadata = (await response.json()) as Record<string, unknown>;
        const pkce = Array.isArray(metadata.code_challenge_methods_supported) && metadata.code_challenge_methods_supported.includes('S256');
        out(`Authorization server (${discoveryUrl}):`);
        out(`  issuer matches        ${metadata.issuer === config.issuer ? 'yes' : `NO (${String(metadata.issuer)})`}`);
        out(`  PKCE S256             ${pkce ? 'yes' : 'NO: MCP clients refuse authorization servers without it'}`);
        out(`  client metadata docs  ${metadata.client_id_metadata_document_supported === true ? 'yes' : 'no'}`);
        out(`  dynamic registration  ${await dynamicRegistration(metadata.registration_endpoint)}`);
    } catch (error) {
        out(`Authorization server: cannot read ${discoveryUrl}: ${(error as Error).message}`);
        process.exitCode = 1;
    }
    await auth.close();
    if (auth.hasToolPolicy && !auth.hasServerKey) {
        try {
            auth.toolPolicy();
            out('  per-tool policy       client configured; decisions are asked on first use');
        } catch (error) {
            out(`  per-tool policy       ${(error as Error).message}`);
            process.exitCode = 1;
        }
    }
}

/** `lumoauth dev`: from nothing to a protected server on localhost. */
async function dev(args: string[], command: string[]): Promise<void> {
    refuseKeyFlag(args);
    const { values } = parseArgs({
        args,
        strict: true,
        options: {
            org: { type: 'string' },
            'lumoauth-url': { type: 'string' },
            upstream: { type: 'string' },
            stdio: { type: 'boolean' },
            port: { type: 'string' },
            name: { type: 'string' },
            'no-browser': { type: 'boolean' },
        },
    });
    if (values.stdio && command.length === 0) throw new UsageError('--stdio needs the server command after --, for example: lumoauth dev --stdio -- node server.js');
    if (!values.stdio && !values.upstream && command.length > 0) {
        throw new UsageError('say how the server speaks MCP: --stdio -- <command>, or --upstream <url> -- <command> for an HTTP server');
    }
    const demo = !values.stdio && !values.upstream;
    const port = positiveNumber('port', values.port) ?? 8080;
    const lumoauthUrl = (values['lumoauth-url'] ?? process.env.LUMOAUTH_URL ?? 'https://app.lumoauth.dev').replace(/\/+$/, '');
    if (!URL.canParse(lumoauthUrl)) throw new UsageError(`--lumoauth-url must be an address, got '${lumoauthUrl}'`);
    const org = values.org ?? process.env.LUMOAUTH_ORG_ID;
    const resource = `http://localhost:${port}/mcp`;
    const name = values.name ?? (demo ? 'LumoAuth demo' : 'Local MCP server');
    await assertPortIsFree(port);

    const register = () =>
        registerLocalServer({ lumoauthUrl, resource, name, presets: demo ? DEMO_PRESETS : undefined, org, openBrowser: !values['no-browser'], log });
    let server = storedServer(lumoauthUrl, resource, org);
    if (server && !(await keyWorks(lumoauthUrl, server))) {
        // The server was deleted, or its key was replaced: start again.
        server = undefined;
    }
    server ??= await register();

    process.env.LUMOAUTH_MCP_SERVER_KEY = server.serverKey;
    const target = demo ? ['--stdio'] : values.stdio ? ['--stdio'] : ['--upstream', values.upstream as string];
    const run = demo ? [process.execPath, process.argv[1] ?? '', 'demo-server'] : command;
    const { org: slug, serverId } = server;
    const clientName = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'local';
    // With an administrator's key: why LumoAuth refused a request, and the fix. Without one: nothing.
    const tips = createTips({ lumoauthUrl, org: slug, apiKey: process.env.LUMOAUTH_API_KEY, log });
    await secure(['--lumoauth-url', lumoauthUrl, '--org', slug, '--server', serverId, '--port', String(port), '--host', '127.0.0.1', ...target], run, false, {
        onDecision: ({ tool, allowed, approval, reason }) => {
            log(allowed ? `  allowed   ${tool}` : approval ? `  approval  ${tool}: waits for a person` : `  refused   ${tool} (${reason ?? 'refused'})`);
            if (!allowed && !approval) tips.afterRefusal();
        },
        ready: () => {
            log('');
            log(`Protected by LumoAuth: ${resource}`);
            log('');
            log('Connect Claude Code, in another terminal:');
            log(`  claude mcp add --transport http ${clientName} ${resource}`);
            log(`  claude mcp login ${clientName}`);
            log('Any other MCP client: add the address. It opens the sign-in by itself.');
            if (demo) {
                log('');
                log('Then ask it to:');
                log('  list the invoices           runs: reading is open to everyone who signs in');
                log('  send invoice inv_2          runs for you: an AI agent on its own would need your approval');
                log('  delete customer Fabrikam    is refused: nobody may do this');
            }
            log('');
            log(`Rules and history: ${lumoauthUrl}/orgs/${slug}/portal/mcp-servers`);
            log('Tool calls appear here. Press Ctrl+C to stop.');
            void tips.atStart();
        },
    });
}

/** Whether LumoAuth still accepts a key of an earlier start. An unreachable LumoAuth says nothing about the key. */
async function keyWorks(lumoauthUrl: string, server: LocalServer): Promise<boolean> {
    const auth = lumoAuth({
        orgId: server.org,
        serverId: server.serverId,
        serverKey: server.serverKey,
        lumoauthUrl,
        startupSummary: false,
        clientInfo: { name: 'lumoauth', version: VERSION },
        logger: () => undefined,
    });
    try {
        await auth.ready();
        return auth.runtime?.configFailure !== 'key_refused' && auth.runtime?.configFailure !== 'not_found';
    } catch {
        return false;
    } finally {
        await auth.close().catch(() => undefined);
    }
}

/** Before the browser opens: a taken port would fail only after the sign-in. */
async function assertPortIsFree(port: number): Promise<void> {
    const probe = createNetServer();
    await new Promise<void>((resolve, reject) => {
        probe.once('error', () => reject(new DevError(`port ${port} is in use. Choose another one with --port`)));
        probe.listen(port, '127.0.0.1', () => probe.close(() => resolve()));
    });
}

export async function main(argv: string[]): Promise<void> {
    const separator = argv.indexOf('--');
    const own = separator >= 0 ? argv.slice(0, separator) : argv;
    const command = separator >= 0 ? argv.slice(separator + 1) : [];
    const [name, ...args] = own;
    switch (name) {
        case 'dev':
            return dev(args, command);
        case 'demo-server':
            return runDemoServer();
        case 'secure':
            return secure(args, command, false);
        case 'ext-authz':
            return secure(args, command, true);
        case 'init':
            return init(args);
        case 'check':
            return check(args);
        case '-v':
        case '--version':
        case 'version':
            console.log(VERSION);
            return;
        case undefined:
        case '-h':
        case '--help':
        case 'help':
            console.log(HELP);
            return;
        default:
            throw new UsageError(`unknown command '${name}'. Run 'lumoauth --help'.`);
    }
}

/** Run the CLI and turn failures into a message and exit code 1. */
export function run(argv: string[]): void {
    main(argv).catch((error: unknown) => {
        console.error(`lumoauth: ${(error as Error).message}`);
        if (error instanceof UsageError) console.error("Run 'lumoauth --help' for the options.");
        process.exit(1);
    });
}
