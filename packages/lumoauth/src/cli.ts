import { parseArgs } from 'node:util';
import { lumoAuth, type AuthorizationDetail, type DelegatedCallPolicy, type LumoMcpAuth } from '@lumoauth/mcp';
import { createExtAuthzServer } from './ext-authz';
import { allowedToolNames, createSecureProxy } from './proxy';
import { StdioBridge } from './stdio';
import { startUpstream, waitForUpstream } from './supervise';

const VERSION = '2.0.0';

const HELP = `lumoauth: put LumoAuth in front of an MCP server

Usage:
  npx lumoauth secure --upstream <url> [options] [-- <command that starts it>]
  npx lumoauth secure --stdio [options] -- <stdio server command>
  npx lumoauth ext-authz [options]
  npx lumoauth check [options]

Commands:
  secure     Serve the MCP server over HTTP behind LumoAuth: OAuth discovery,
             token checks (Bearer and DPoP) and LumoAuth's per-tool policy.
             The server's own code does not change.
  ext-authz  Run as an Envoy HTTP ext_authz check server for Kubernetes / service
             mesh deployments, returning 200 OK with X-LumoAuth-* headers or
             401/403 RFC 9728 challenges.
  check      Show what LumoAuth's registration says, the discovery document
             and the 401 challenge, then exit.

Options:
  --org <slug>           Organization (LUMOAUTH_ORG_ID)
  --server <id>          Registered MCP server id, mcp_... (LUMOAUTH_MCP_SERVER_ID)
  --resource <uri>       Resource URI, when there is no server id (LUMOAUTH_MCP_RESOURCE)
  --lumoauth-url <url>   LumoAuth instance (LUMOAUTH_URL, default https://app.lumoauth.dev)
  --issuer <url>         Organization issuer, for a custom domain (LUMOAUTH_ISSUER)
  --upstream <url>       The MCP endpoint to protect, e.g. http://127.0.0.1:8000/mcp
  --stdio                The command after -- is a stdio MCP server
  --ext-authz            Run in Envoy HTTP ext_authz check mode
  --port <n>             Port to listen on (PORT, default 8080)
  --host <address>       Address to listen on (default 0.0.0.0)
  --path <path>          Public path of the MCP endpoint (default: the Resource URI's path, or /mcp)
  --public-url <url>     Public URL of this service's root, for the DPoP check: a proof
                         must name this URL plus the request path (default: the
                         Resource URI's origin). Set it when a proxy in front
                         removes a path prefix, e.g. https://gw.example.com/invoices
  --scope <scope>        A scope every request needs; repeat for more
  --public <path>        Forward this path without a token (health checks); repeatable
  --jit <tool=type[:a]>  Require a JIT/RAR grant for a tool (e.g. refund=payment:refund); repeatable
  --vault <slug=conn>    Inject X-LumoAuth-Vault-<Slug>-Token from Token Vault; repeatable.
                         Needs an agent: AGENT_CLIENT_ID and AGENT_CLIENT_SECRET,
                         or LUMOAUTH_AGENT_TOKEN
  --tool-policy          Require LumoAuth's per-tool policy (LUMOAUTH_MCP_CLIENT_ID and _SECRET)
  --no-tool-policy       Do not ask LumoAuth about tools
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

function makeAuth(values: LumoAuthValues, publicUrl?: string, delegatedCalls?: DelegatedCallPolicy): LumoMcpAuth {
    return lumoAuth({
        orgId: values.org,
        serverId: values.server,
        resource: values.resource,
        lumoauthUrl: values['lumoauth-url'],
        issuer: values.issuer,
        requiredScopes: values.scope,
        requestUrl: publicUrl ? publicRequestUrl(publicUrl) : undefined,
        delegatedCalls,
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

async function secure(args: string[], command: string[], forceExtAuthz = false): Promise<void> {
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
            vault: { type: 'string', multiple: true },
            'tool-policy': { type: 'boolean' },
            'no-tool-policy': { type: 'boolean' },
            'delegated-calls': { type: 'string' },
            'no-identity-headers': { type: 'boolean' },
            'public-url': { type: 'string' },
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
    const vaultConnections = parseVaultSpecs(values.vault);
    const auth = makeAuth(values, values['public-url'], parseDelegatedCalls(values['delegated-calls']));
    const config = await auth.ready();
    let toolPolicy = auth.hasToolPolicy && !values['no-tool-policy'];
    if (values['tool-policy']) {
        if (!auth.hasToolPolicy) {
            throw new UsageError(
                "--tool-policy needs LUMOAUTH_MCP_CLIENT_ID and LUMOAUTH_MCP_CLIENT_SECRET: the MCP server's own " +
                    'OAuth client, with the client_credentials grant and the mcp:authorize scope',
            );
        }
        toolPolicy = true;
    }
    const resourcePath = new URL(config.resource).pathname.replace(/\/+$/, '');
    const path = values.path ?? (resourcePath || '/mcp');
    const port = Number(values.port ?? process.env.PORT ?? 8080);
    const host = values.host ?? '0.0.0.0';
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError(`--port must be a port number, got '${values.port}'`);

    if (isExtAuthz) {
        const extServer = createExtAuthzServer({
            auth,
            toolPolicy,
            identityHeaders: !values['no-identity-headers'],
            publicPaths: values.public ?? ['/healthz', '/readyz'],
            jit,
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
        log(`  tool policy    ${toolPolicy ? `on (server ${config.serverId})` : 'off'}`);
        const stopExt = () => {
            log('lumoauth: stopping ext-authz');
            extServer.close();
            setTimeout(() => process.exit(0), 200).unref();
        };
        process.once('SIGINT', stopExt);
        process.once('SIGTERM', stopExt);
        return;
    }

    let child: ReturnType<typeof startUpstream> | undefined;
    if (values.upstream && command.length > 0) {
        child = startUpstream(command);
        child.on('exit', (code, signal) => {
            log(`lumoauth: the upstream command stopped (${signal ?? `exit code ${code}`})`);
            process.exit(code ?? 1);
        });
        await waitForUpstream(values.upstream, child);
    }

    const bridge = values.stdio
        ? new StdioBridge({
              command,
              filterTools: toolPolicy ? (caller, names) => allowedToolNames(auth, caller, names) : undefined,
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
        vaultConnections,
        log,
    });
    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, resolve);
    });

    const address = server.address();
    const listening = typeof address === 'object' && address ? `${host}:${address.port}` : `${host}:${port}`;
    log(`lumoauth: ${values.stdio ? `stdio server '${command.join(' ')}'` : values.upstream} is protected by LumoAuth`);
    log(`  listening      http://${listening}${path}`);
    log(`  resource       ${config.resource}${config.requireDpop ? '  (DPoP required)' : ''}`);
    log(`  issuer         ${config.issuer}`);
    log(`  discovery      ${config.resourceMetadataUrl}`);
    log(`  tool policy    ${toolPolicy ? `on (server ${config.serverId})` : 'off'}`);
    if (config.resource.startsWith('https://')) {
        log('  Clients must reach this proxy at the Resource URI, through your TLS proxy or tunnel.');
    }

    const stop = () => {
        log('lumoauth: stopping');
        server.close();
        void bridge?.close();
        child?.removeAllListeners('exit');
        child?.kill('SIGTERM');
        setTimeout(() => process.exit(0), 200).unref();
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

async function check(args: string[]): Promise<void> {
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
    out(`  tool policy    ${auth.hasToolPolicy ? `configured (client ${auth.clientId})` : 'not configured'}`);
    out();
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
    if (auth.hasToolPolicy) {
        try {
            auth.toolPolicy();
            out('  per-tool policy       client configured; decisions are asked on first use');
        } catch (error) {
            out(`  per-tool policy       ${(error as Error).message}`);
            process.exitCode = 1;
        }
    }
}

export async function main(argv: string[]): Promise<void> {
    const separator = argv.indexOf('--');
    const own = separator >= 0 ? argv.slice(0, separator) : argv;
    const command = separator >= 0 ? argv.slice(separator + 1) : [];
    const [name, ...args] = own;
    switch (name) {
        case 'secure':
            return secure(args, command, false);
        case 'ext-authz':
            return secure(args, command, true);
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
