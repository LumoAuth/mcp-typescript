import {
    AccessTokenError,
    InMemoryDpopReplayCache,
    JwksCache,
    accessTokenScopes,
    parseAuthorizationHeader,
    verifyAccessToken,
    type AccessTokenClaims,
    type ActorClaim,
    type DpopReplayCache,
} from '@lumoauth/agent';
import { LumoAuthConfigError, LumoAuthNetworkError } from '@lumoauth/shared';
import { LumoAuthChallenge, type SimpleResponse } from './challenge';
import {
    INACTIVE_TOKEN_MESSAGE,
    KEY_REQUIRED_MESSAGE,
    UNCHECKED_BODY_MESSAGE,
    authorizeToolCall,
    policyMode,
    reportToolOutcome,
    requestCheckLevel,
    toolCallsIn,
    toolCallsNeedingCare,
    type ToolCallDecision,
} from './decision';
import { rememberApprovalSource } from './approval';
import { discoveryFetchResponse, fetchGate } from './fetch';
import { ToolInventory } from './inventory';
import { JitTokenError, orgIdFromIssuer, verifyJitToken } from './jit';
import { discoveryMiddleware, protectMiddleware, type NodeMiddleware } from './node';
import {
    DEFAULT_DPOP_ALGS,
    fetchRegistration,
    readRegistration,
    registrationFromMetadata,
    type Registration,
} from './registration';
import { matchingAudiences, originOf, protectedResourceMetadataUrl, sameResource } from './resource';
import {
    DEFAULT_CHECKS,
    DEFAULT_OUTAGE_GRACE,
    LumoRuntime,
    RuntimeCallError,
    defaultLogger,
    type CheckLevel,
    type Logger,
    type RefusalReason,
} from './runtime';
import { missingScopes, scopeCovered } from './scopes';
import { ServerKey } from './server-key';
import { parseTraceparent, requestTraceparent } from './trace';
import {
    InsufficientAuthorizationDetailsError,
    ToolPolicy,
    VaultClient,
    guardHandler,
    lumoScopeChallenge,
    secureServerTools,
    type AuthorizationDetail,
    type DelegatedCallPolicy,
    type GuardOptions,
    type SecureToolsOptions,
    type VaultToken,
    type VaultTokenOptions,
} from './tools';
import { VERSION } from './version';

export { LumoAuthChallenge, type SimpleResponse };

export { parseTraceparent };

/**
 * LumoAuth as the authorization server of an MCP server.
 *
 * LumoAuth registers MCP clients (Client ID Metadata Documents or dynamic
 * registration), shows consent and issues access tokens whose `aud` is the
 * MCP server's Resource URI. The MCP server stays a pure resource server;
 * this class gives it what the MCP authorization specification asks of one:
 * RFC 9728 protected resource metadata at its own origin, a `401` challenge
 * that points at it, local verification of LumoAuth `at+jwt` tokens
 * (including the RFC 9449 DPoP binding), and the verified caller.
 */

export const DEFAULT_LUMOAUTH_URL = 'https://app.lumoauth.dev';
const METADATA_TTL_MS = 3_600_000;
/** While LumoAuth does not answer, the registration is tried again after this time at most. */
const REREAD_RETRY_MS = 10_000;
/** Milliseconds to wait for the registration when it is read again. */
const REREAD_TIMEOUT_MS = 3000;
/** Milliseconds to wait for LumoAuth's answer when an approval is redeemed. One attempt. */
const REDEEM_TIMEOUT_MS = 5000;

export interface LumoMcpAuthOptions {
    /** Organization slug, e.g. `acme`. Env: `LUMOAUTH_ORG_ID`. */
    orgId?: string;
    /**
     * Registered MCP server id (`mcp_…`). Env: `LUMOAUTH_MCP_SERVER_ID`. With
     * it, the Resource URI, the advertised scopes and the DPoP requirement
     * are read from the registration in LumoAuth.
     */
    serverId?: string;
    /** Registered Resource URI (the token `aud`). Env: `LUMOAUTH_MCP_RESOURCE`. */
    resource?: string;
    /** LumoAuth instance. Env: `LUMOAUTH_URL`. Default `https://app.lumoauth.dev`. */
    lumoauthUrl?: string;
    /**
     * Organization issuer. Env: `LUMOAUTH_ISSUER`. Default
     * `{lumoauthUrl}/orgs/{orgId}/api/v1`; set it for a custom domain.
     */
    issuer?: string;
    /**
     * Public origin of this server, for the DPoP `htu` check. Default: the
     * origin of the Resource URI.
     */
    publicUrl?: string;
    /** Builds the public URL of a request when a proxy rewrites paths. */
    requestUrl?: (request: IncomingRequestLike) => string;
    /** Scopes every request must carry. A wildcard grant (`mcp:*`) satisfies them. */
    requiredScopes?: string[];
    /** Scopes to advertise. Default: the registration's basic scopes. */
    scopesSupported?: string[];
    /** Refuse tokens that are not DPoP-bound. Default: the registration's switch. */
    requireDpop?: boolean;
    resourceName?: string;
    resourceDocumentation?: string;
    /**
     * The MCP server's key (`lmsk_…`), from the server's page in the LumoAuth
     * portal ("Server key"). Env: `LUMOAUTH_MCP_SERVER_KEY`. With it the
     * package confirms tokens with LumoAuth (stop checks), pins the tool
     * definitions, follows the registration's switch for per-tool grants and
     * reads changed settings without a restart. The key is never sent: the
     * package signs a short assertion with it for each call to LumoAuth.
     */
    serverKey?: string;
    /**
     * Confirm each token with LumoAuth, so that a stopped agent, a blocked
     * user or a revoked token loses access within seconds. Default `true`
     * when a server key is set. `false`: a stopped caller keeps access until
     * its token expires.
     */
    stopChecks?: boolean;
    /**
     * Seconds for which a state-changing tool call still passes while
     * LumoAuth cannot be reached, counted from the last time that LumoAuth
     * confirmed the same token. Default 30; 0 refuses at once.
     * Env: `LUMOAUTH_MCP_OUTAGE_GRACE`.
     */
    outageGrace?: number;
    /** Seconds to use a confirmation again before a state-changing tool call. Default and upper bound: the registration's value (5). */
    strictCheckTtl?: number;
    /** Seconds to use a confirmation again for every other request. Default and upper bound: the registration's value (60). */
    relaxedCheckTtl?: number;
    /** Where the package writes its log lines. Default: `console`, with the prefix `[lumoauth]`. */
    logger?: Logger;
    /**
     * Write one line to the log when the configuration was read with a
     * server key: the server's status, the stop checks, tool pinning and
     * per-tool grants. Default `true`.
     */
    startupSummary?: boolean;
    /**
     * Tell LumoAuth what became of each tool call that it allowed: whether
     * the tool ran, whether it succeeded and how long it took. Never the
     * arguments, the results or an error message. Default `true` with a
     * server key. Env: `LUMOAUTH_MCP_REPORT_OUTCOMES=0` switches it off.
     */
    reportOutcomes?: boolean;
    /** Name and version that the tool inventory reports. Default: this package. */
    clientInfo?: { name: string; version: string };
    /** The clock, in milliseconds since the epoch (tests). Default `Date.now`. */
    now?: () => number;
    /** The MCP server's own client, for per-tool policy without a server key. Env: `LUMOAUTH_MCP_CLIENT_ID`. */
    clientId?: string;
    /** Env: `LUMOAUTH_MCP_CLIENT_SECRET`. */
    clientSecret?: string;
    /**
     * Token Vault: LumoAuth hands out vault tokens to agents only, so this
     * server acts as an agent. One of the next three: a fixed agent
     * credential, such as an `agk_` key (`LUMOAUTH_AGENT_TOKEN`).
     */
    agentToken?: string;
    /** Token Vault: a function that returns a current agent access token (for example `() => agent.getAccessToken()`). */
    agentTokenProvider?: () => string | Promise<string>;
    /**
     * Token Vault: the agent's client ID (`agt_…`, env
     * `LUMOAUTH_AGENT_CLIENT_ID`; the earlier name `AGENT_CLIENT_ID` is read
     * when that one is not set). With `agentClientSecret`, the package gets
     * the agent's token with the client-credentials grant and renews it.
     */
    agentClientId?: string;
    /**
     * Token Vault: the agent's client secret (env
     * `LUMOAUTH_AGENT_CLIENT_SECRET`; the earlier name `AGENT_CLIENT_SECRET`
     * is read when that one is not set).
     */
    agentClientSecret?: string;
    /** Seconds to cache a Token Vault access token. Default 60; 0 disables. */
    vaultTokenTtl?: number;
    /** The registration to use instead of fetching it (tests, offline). */
    registration?: Registration | Record<string, unknown>;
    /** Custom fetch for the registration, discovery, JWKS and policy calls. */
    fetch?: typeof globalThis.fetch;
    /** DPoP proof-id store. Default: in memory; share one between replicas. */
    replayCache?: DpopReplayCache;
    /** Leeway in seconds for `exp` and `nbf`. Default 60. */
    clockSkew?: number;
    /**
     * Also serve LumoAuth's authorization server metadata at
     * `/.well-known/oauth-authorization-server`, for clients written before
     * protected resource metadata existed. Default `true`.
     */
    authorizationServerMetadata?: boolean;
    /** Seconds to cache a per-tool decision. Default 30; 0 disables. */
    toolDecisionTtl?: number;
    /**
     * Who needs the grant for a tool when an agent acts for someone else:
     * `'agent'` (default), `'both'` or `'subject'`. See {@link DelegatedCallPolicy}.
     */
    delegatedCalls?: DelegatedCallPolicy;
    /** Environment to read (default `process.env`). */
    env?: Record<string, string | undefined>;
}

/** Options of `protect()` and `gate()`. */
export interface ProtectOptions {
    /** Scopes every request must carry (default: the `requiredScopes` of the auth). */
    requiredScopes?: string[];
    /** `{ tool: [scopes] }`: a `tools/call` without them gets `403 insufficient_scope`. */
    toolScopes?: Record<string, string[]>;
}

/** Options of `authenticate()`. */
export interface AuthenticateOptions {
    requiredScopes?: string[];
    /**
     * The stop check to run after the local verification (only with a server
     * key). Default `'relaxed'`. `'none'` is for a caller that runs
     * {@link LumoMcpAuth.checkRequest} or {@link LumoMcpAuth.confirmActive}
     * itself once it has read the body.
     */
    stopCheck?: CheckLevel | 'none';
}

/** The verified caller of a request. */
export interface LumoCaller {
    /** `agent_agt_…` for an agent, the user id for a user. */
    sub: string;
    issuer: string;
    /** The OAuth client (RFC 9068 `client_id`); the agent id for agent tokens. */
    clientId?: string;
    scopes: string[];
    isAgent: boolean;
    /** `agt_…` for an agent token. */
    agentId?: string;
    /** `true` when someone acts for `sub` (the token has an `act` claim). */
    isDelegated: boolean;
    /** `sub` of the immediate actor of a delegated token. */
    actor?: string;
    /** The `act` claims from the outermost actor inwards. */
    actChain: ActorClaim[];
    capabilities: string[];
    /** `cnf.jkt` of a DPoP-bound token. */
    dpopJkt?: string;
    /**
     * `true` when the request carries a verified JIT token in the
     * `X-LumoAuth-Jit-Token` header: a person's approval. Entries that only
     * the access token carries do not set it.
     */
    isJit: boolean;
    /**
     * The RFC 9396 `authorization_details` that the caller's tokens carry:
     * those of the access token itself (a standing consent from sign-in) and
     * those of the JIT token. For reading in your own checks. The approval
     * rules of the package (`jit`, `ensureJit()`, the rule `ask`) count the
     * entries of the JIT token only.
     */
    authorizationDetails: AuthorizationDetail[];
    /** Why the request's `X-LumoAuth-Jit-Token` was not accepted, when it was sent and refused. */
    jitTokenError?: string;
    /**
     * The W3C trace context of this request, as the package sends it to
     * LumoAuth: the trace id of the request's `traceparent` header with a
     * span id of this server, or a new trace when the request had no valid
     * header. `authenticate()` always sets it.
     */
    traceparent?: string;
    /** 32-hex W3C trace ID: of the request's `traceparent`, else of the token's claims, else of the trace that this server started. */
    traceId?: string;
    claims: AccessTokenClaims;
}

/**
 * What `protect()` puts on `req.auth` and `fetchGate()` resolves to. The MCP
 * SDK transports hand it to tool handlers as `extra.authInfo` (SDK v1) or
 * `ctx.http.authInfo` (SDK v2); `getCaller()` reads either.
 */
export interface LumoAuthInfo {
    token: string;
    clientId: string;
    scopes: string[];
    expiresAt: number;
    resource: URL;
    resourceMetadataUrl: string;
    extra: { caller: LumoCaller; [key: string]: unknown };
}

export type HeadersLike = Headers | Record<string, string | string[] | undefined>;

/** The parts of an incoming request that authentication reads. */
export interface IncomingRequestLike {
    method: string;
    /** A path (`/mcp?x=1`) or an absolute URL. */
    url: string;
    headers: HeadersLike;
}

/** Everything resolved from options, environment and the registration. */
export interface ResolvedConfig {
    issuer: string;
    orgId?: string;
    serverId?: string;
    lumoauthUrl: string;
    resource: string;
    resourceMetadataUrl: string;
    publicOrigin: string;
    requireDpop: boolean;
    dpopAlgs: string[];
    scopesSupported: string[];
    requiredScopes: string[];
    resourceName?: string;
    resourceDocumentation?: string;
}

export function headerValue(headers: HeadersLike, name: string): string | undefined {
    if (typeof (headers as Headers).get === 'function') {
        return (headers as Headers).get(name) ?? undefined;
    }
    const record = headers as Record<string, string | string[] | undefined>;
    const key = Object.keys(record).find((k) => k.toLowerCase() === name);
    const value = key === undefined ? undefined : record[key];
    return Array.isArray(value) ? value[0] : value;
}

/**
 * The value of the environment name `standard`, or of the earlier name
 * `legacy` when `standard` is unset or empty (the names are those of
 * `sdk-contract/env.json`). When both are set and their values differ,
 * `standard` is used and one warning names the two variables. A value is
 * never logged.
 */
function readEnvName(env: Record<string, string | undefined>, standard: string, legacy: string, log: Logger): string | undefined {
    const value = env[standard] || undefined;
    const earlier = env[legacy] || undefined;
    if (value !== undefined && earlier !== undefined && value !== earlier) {
        log('warn', `${standard} and ${legacy} are both set, and their values differ. ${standard} is used: remove ${legacy}.`);
    }
    return value ?? earlier;
}

function decodePayload(token: string): Record<string, unknown> | undefined {
    const parts = token.split('.');
    if (parts.length !== 3) return undefined;
    try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        return typeof payload === 'object' && payload !== null ? payload : undefined;
    } catch {
        return undefined;
    }
}

function quoted(value: string): string {
    // RFC 6750 §3: no '"' or '\' in a quoted value, one line.
    return value.replace(/[\\"]/g, "'").replace(/\s+/g, ' ').trim();
}

function canonicalScheme(scheme: string): 'Bearer' | 'DPoP' | undefined {
    const lower = scheme.toLowerCase();
    return lower === 'bearer' ? 'Bearer' : lower === 'dpop' ? 'DPoP' : undefined;
}

function extractAuthorizationDetails(claims: AccessTokenClaims): AuthorizationDetail[] {
    const raw = claims as Record<string, unknown>;
    const items: AuthorizationDetail[] = [];
    if (Array.isArray(raw.authorization_details)) {
        for (const item of raw.authorization_details) {
            if (typeof item === 'object' && item !== null && typeof (item as { type?: unknown }).type === 'string') {
                items.push(item as AuthorizationDetail);
            }
        }
    }
    const perms = raw.permissions;
    if (typeof perms === 'object' && perms !== null && Array.isArray((perms as { authorization_details?: unknown }).authorization_details)) {
        for (const item of (perms as { authorization_details: unknown[] }).authorization_details) {
            if (typeof item === 'object' && item !== null && typeof (item as { type?: unknown }).type === 'string') {
                items.push(item as AuthorizationDetail);
            }
        }
    }
    return items;
}

function toCaller(
    claims: AccessTokenClaims,
    scopes: string[],
    extra?: {
        traceparent?: string;
        traceId?: string;
        jitDetails?: AuthorizationDetail[];
        isJit?: boolean;
        jitTokenError?: string;
    },
): LumoCaller {
    const isAgent = claims.is_agent === true;
    const actChain: ActorClaim[] = [];
    let current: ActorClaim | undefined = typeof claims.act === 'object' && claims.act !== null ? claims.act : undefined;
    while (current) {
        const { act, ...actor } = current;
        actChain.push(actor as ActorClaim);
        current = typeof act === 'object' && act !== null ? act : undefined;
    }
    const raw = claims as Record<string, unknown>;
    const details = [...extractAuthorizationDetails(claims), ...(extra?.jitDetails ?? [])];
    // An approval is the just-in-time grant of the X-LumoAuth-Jit-Token
    // header, which authenticate() verified. Entries and claims of the access
    // token itself do not make a caller one that holds an approval.
    const isJit = Boolean(extra?.isJit);
    const claimTraceId =
        typeof raw.trace_id === 'string'
            ? raw.trace_id
            : typeof (actChain[0] as Record<string, unknown> | undefined)?.trace_id === 'string'
              ? ((actChain[0] as Record<string, unknown>).trace_id as string)
              : undefined;
    return {
        sub: claims.sub,
        issuer: claims.iss,
        clientId: typeof claims.client_id === 'string' ? claims.client_id : undefined,
        scopes,
        isAgent,
        agentId: isAgent && claims.sub.startsWith('agent_') ? claims.sub.slice('agent_'.length) : undefined,
        isDelegated: actChain.length > 0,
        actor: actChain[0]?.sub,
        actChain,
        capabilities: Array.isArray(claims.capabilities)
            ? claims.capabilities.filter((c): c is string => typeof c === 'string')
            : [],
        dpopJkt: typeof claims.cnf?.jkt === 'string' ? claims.cnf.jkt : undefined,
        isJit,
        authorizationDetails: details,
        jitTokenError: extra?.jitTokenError,
        traceparent: extra?.traceparent,
        traceId: extra?.traceId ?? claimTraceId ?? parseTraceparent(extra?.traceparent)?.traceId,
        claims,
    };
}

export class LumoMcpAuth {
    readonly issuer: string;
    readonly orgId: string | undefined;
    readonly serverId: string | undefined;
    readonly lumoauthUrl: string;
    readonly clientId: string | undefined;
    readonly clientSecret: string | undefined;
    readonly agentToken: string | undefined;
    readonly agentTokenProvider: (() => string | Promise<string>) | undefined;
    readonly agentClientId: string | undefined;
    readonly agentClientSecret: string | undefined;

    /** The calls to LumoAuth that need the server key; `undefined` without one. */
    readonly runtime: LumoRuntime | undefined;
    /** The tool definitions that this server serves, and what LumoAuth says about them. */
    readonly inventory: ToolInventory;
    /** The clock, in milliseconds. */
    readonly now: () => number;
    /** `true` once `secureTools()` or `guard()` was used: tool-level checks are in place for some tools. */
    toolChecksInstalled = false;
    /** `true` once `secureTools()` was used: every tool of that server is checked. */
    allToolsSecured = false;

    private readonly options: LumoMcpAuthOptions;
    /** `LUMOAUTH_MCP_RESOURCE`. The environment itself is not kept: it may hold the server key. */
    private readonly envResource: string | undefined;
    private readonly fetchFn: typeof globalThis.fetch;
    private readonly jwksCache: JwksCache;
    private readonly replayCache: DpopReplayCache;
    private readonly log: Logger;
    private configPromise: Promise<ResolvedConfig> | undefined;
    private current: ResolvedConfig | undefined;
    private registration: Registration | undefined;
    private resource: string | undefined;
    private keyRequired = false;
    /** Why every request is refused (the server is switched off at LumoAuth), or `undefined`. */
    private disabled: string | undefined;
    private readonly reread = { attemptAt: 0, failing: false, pending: undefined as Promise<void> | undefined };
    private hinted = false;
    private readonly noted = new Set<string>();
    private asMetadata: { at: number; document: unknown } | undefined;
    private policy: ToolPolicy | undefined;
    private vaultClient: VaultClient | undefined;

    constructor(options: LumoMcpAuthOptions = {}) {
        // The key's text is not kept: only the parsed key is.
        this.options = { ...options, serverKey: undefined, env: undefined };
        const env = options.env ?? (typeof process !== 'undefined' ? process.env : {});
        this.envResource = env.LUMOAUTH_MCP_RESOURCE || undefined;
        this.log = options.logger ?? defaultLogger;
        this.now = options.now ?? Date.now;
        this.lumoauthUrl = (options.lumoauthUrl ?? env.LUMOAUTH_URL ?? DEFAULT_LUMOAUTH_URL).replace(/\/+$/, '');
        this.orgId = options.orgId ?? (env.LUMOAUTH_ORG_ID || undefined);
        this.serverId = options.serverId ?? (env.LUMOAUTH_MCP_SERVER_ID || undefined);
        const issuer = options.issuer ?? (env.LUMOAUTH_ISSUER || undefined);
        if (!issuer && !this.orgId) {
            throw new LumoAuthConfigError(
                'LumoAuth needs the organization: pass orgId or set LUMOAUTH_ORG_ID (or pass the issuer).',
            );
        }
        this.issuer = (issuer ?? `${this.lumoauthUrl}/orgs/${this.orgId}/api/v1`).replace(/\/+$/, '');
        if (!this.serverId && !options.registration && !options.resource && !env.LUMOAUTH_MCP_RESOURCE) {
            throw new LumoAuthConfigError(
                "LumoAuth needs this server's Resource URI: set LUMOAUTH_MCP_SERVER_ID to the registered " +
                    'server id, or pass resource.',
            );
        }
        this.clientId = options.clientId ?? (env.LUMOAUTH_MCP_CLIENT_ID || undefined);
        this.clientSecret = options.clientSecret ?? (env.LUMOAUTH_MCP_CLIENT_SECRET || undefined);
        this.agentToken = options.agentToken ?? (env.LUMOAUTH_AGENT_TOKEN || undefined);
        this.agentTokenProvider = options.agentTokenProvider;
        // The same variables as the agent SDKs (@lumoauth/agent, lumoauth). The
        // names without `LUMOAUTH_` are those of earlier releases: they are
        // read when the standard name is unset or empty.
        this.agentClientId = options.agentClientId ?? readEnvName(env, 'LUMOAUTH_AGENT_CLIENT_ID', 'AGENT_CLIENT_ID', this.log);
        this.agentClientSecret =
            options.agentClientSecret ?? readEnvName(env, 'LUMOAUTH_AGENT_CLIENT_SECRET', 'AGENT_CLIENT_SECRET', this.log);
        this.fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis);
        this.jwksCache = new JwksCache(this.fetchFn);
        this.replayCache = options.replayCache ?? new InMemoryDpopReplayCache();
        this.inventory = new ToolInventory(this.now, this.log);

        const keyText = options.serverKey ?? (env.LUMOAUTH_MCP_SERVER_KEY || undefined);
        if (keyText !== undefined) {
            const key = ServerKey.parse(keyText);
            if (!this.serverId) {
                throw new LumoAuthConfigError(
                    'LUMOAUTH_MCP_SERVER_KEY needs LUMOAUTH_MCP_SERVER_ID: the key belongs to one registered MCP server.',
                );
            }
            const graceText = env.LUMOAUTH_MCP_OUTAGE_GRACE;
            const outageGrace = options.outageGrace ?? (graceText ? Number(graceText) : DEFAULT_OUTAGE_GRACE);
            if (!Number.isFinite(outageGrace) || outageGrace < 0) {
                throw new LumoAuthConfigError(
                    'The outage grace (outageGrace, LUMOAUTH_MCP_OUTAGE_GRACE) is a number of seconds, 0 or more.',
                );
            }
            for (const [name, value] of [
                ['strictCheckTtl', options.strictCheckTtl],
                ['relaxedCheckTtl', options.relaxedCheckTtl],
            ] as const) {
                if (value !== undefined && (!Number.isFinite(value) || value < 0)) {
                    throw new LumoAuthConfigError(`${name} is a number of seconds, 0 or more.`);
                }
            }
            const stopChecks = options.stopChecks ?? true;
            const reportsOff = ['0', 'false', 'off', 'no'].includes((env.LUMOAUTH_MCP_REPORT_OUTCOMES ?? '').trim().toLowerCase());
            this.runtime = new LumoRuntime({
                base: `${this.issuer}/mcp/servers/${encodeURIComponent(this.serverId)}`,
                serverId: this.serverId,
                issuer: this.issuer,
                key,
                fetch: this.fetchFn,
                now: this.now,
                log: this.log,
                inventory: this.inventory,
                stopChecks,
                outageGrace,
                strictTtl: options.strictCheckTtl,
                relaxedTtl: options.relaxedCheckTtl,
                clientInfo: options.clientInfo ?? { name: '@lumoauth/mcp', version: VERSION },
                reportOutcomes: options.reportOutcomes ?? !reportsOff,
            });
            if (!stopChecks) {
                this.log(
                    'warn',
                    'Stop checks are off. A stopped agent, a blocked user or a revoked token then keeps access to this ' +
                        'MCP server until the token expires.',
                );
            }
        }
    }

    // ── Adapters ──────────────────────────────────────────────────────

    /** Express / `node:http` middleware serving the discovery documents. Mount at the root. */
    router(): NodeMiddleware {
        return discoveryMiddleware(this);
    }

    /**
     * Express / `node:http` middleware requiring a valid token; sets `req.auth`.
     * `toolScopes` (`{ tool: [scopes] }`) answers a `tools/call` without
     * those scopes with `403 insufficient_scope`, so the client can step up
     * (SDK v1 has no per-tool challenge of its own). It reads the parsed
     * JSON body (`express.json()` before it).
     */
    protect(options: ProtectOptions = {}): NodeMiddleware {
        return protectMiddleware(this, options);
    }

    /** Fetch handlers: the discovery document for this request, or `undefined`. */
    discovery(request: Request): Promise<Response | undefined> {
        return discoveryFetchResponse(this, request);
    }

    /**
     * Fetch handlers: the verified auth info, or the `Response` to return
     * instead. `toolScopes` works as in {@link protect} (it reads a clone
     * of the request body).
     */
    gate(request: Request, options: ProtectOptions = {}): Promise<LumoAuthInfo | Response> {
        return fetchGate(this, request, options);
    }

    // ── Tools ─────────────────────────────────────────────────────────

    /** `true` when the server's own client credentials are configured (the way to ask the per-tool policy without a server key). */
    get hasToolPolicy(): boolean {
        return Boolean(this.serverId && this.orgId && this.clientId && this.clientSecret);
    }

    /** `true` when a server key is configured (`LUMOAUTH_MCP_SERVER_KEY`). */
    get hasServerKey(): boolean {
        return this.runtime !== undefined;
    }

    /** `true` when the registration asks for a server key and none is configured: every `tools/call` is then refused. */
    get serverKeyRequired(): boolean {
        return this.keyRequired && !this.runtime;
    }

    /** `true` when a check of this package depends on the JSON-RPC body of a request. */
    get readsRequestBody(): boolean {
        return this.runtime !== undefined || this.serverKeyRequired;
    }

    /** `true` while LumoAuth says that this MCP server is switched off: every request is refused. */
    get isDisabled(): boolean {
        return this.disabled !== undefined;
    }

    /** LumoAuth's per-tool decisions for this server. */
    toolPolicy(): ToolPolicy {
        this.policy ??= new ToolPolicy(this, this.fetchFn, {
            cacheTtl: this.options.toolDecisionTtl,
            delegatedCalls: this.options.delegatedCalls,
        });
        return this.policy;
    }

    /** Wrap one tool handler with access checks (scopes, caller kind, LumoAuth policy). */
    guard<H extends (...args: any[]) => unknown>(tool: string, handler: H, options: GuardOptions = {}): H {
        return guardHandler(this, tool, handler, options);
    }

    /** Guard every tool registered on an SDK `McpServer` from now on. */
    secureTools<S extends object>(server: S, options: SecureToolsOptions = {}): S {
        return secureServerTools(this, server, options);
    }

    /** An SDK v2 `scopeChallenge` that honours LumoAuth wildcards. */
    scopeChallenge(...scopes: [string, ...string[]]) {
        return lumoScopeChallenge(...scopes);
    }

    /** LumoAuth Token Vault client for this server. */
    vault(): VaultClient {
        this.vaultClient ??= new VaultClient(this, this.fetchFn, { cacheTtl: this.options.vaultTokenTtl });
        return this.vaultClient;
    }

    /**
     * Fetch a short-lived outbound OAuth token from LumoAuth's Token Vault.
     * Pass SDK v1 `extra`, SDK v2 `ctx`, a `LumoCaller`, or `{ userId, caller, traceparent }`.
     * When the caller is a human user or user-delegated agent, `user_id` defaults to `caller.sub`.
     */
    vaultToken(connectionId: string, extraOrCtxOrOptions?: VaultTokenOptions | unknown): Promise<VaultToken> {
        return this.vault().getToken(connectionId, extraOrCtxOrOptions);
    }

    // ── Configuration ─────────────────────────────────────────────────

    /**
     * Resolve the configuration. The first call reads the registration; call
     * it at start-up to fail fast. A later call reads the registration again
     * when the last read is older than the refresh interval (60 seconds), so
     * that a changed setting applies without a restart.
     */
    async ready(): Promise<ResolvedConfig> {
        if (!this.configPromise) {
            this.configPromise = this.resolve().catch((error: unknown) => {
                this.configPromise = undefined; // try again on the next request
                throw error;
            });
        }
        const first = await this.configPromise;
        await this.rereadIfDue();
        return this.current ?? first;
    }

    private async resolve(): Promise<ResolvedConfig> {
        const options = this.options;
        let registration: Registration | undefined;
        if (options.registration) {
            registration =
                'scopesSupported' in options.registration
                    ? (options.registration as Registration)
                    : registrationFromMetadata(options.registration);
        } else if (this.serverId) {
            registration = await fetchRegistration(this.issuer, this.serverId, this.fetchFn);
        }

        const explicit = options.resource ?? this.envResource;
        if (explicit && registration && !sameResource(explicit, registration.resource)) {
            throw new LumoAuthConfigError(
                `resource '${explicit}' is not the Resource URI '${registration.resource}' registered for ` +
                    `${this.serverId ?? 'this MCP server'}.`,
            );
        }
        const resource = explicit ?? registration?.resource;
        if (!resource) {
            throw new LumoAuthConfigError("LumoAuth needs this server's Resource URI (LUMOAUTH_MCP_RESOURCE).");
        }
        let resourceUrl: URL;
        try {
            resourceUrl = new URL(resource);
        } catch {
            throw new LumoAuthConfigError(`The Resource URI '${resource}' is not an absolute URL.`);
        }
        if (resourceUrl.protocol !== 'https:' && resourceUrl.protocol !== 'http:') {
            throw new LumoAuthConfigError(`The Resource URI '${resource}' must be an https URL.`);
        }

        this.registration = registration;
        this.resource = resource;
        this.noteKeyRequired(registration?.serverKeyRequired === true);
        this.reread.attemptAt = this.now();
        if (this.runtime) {
            // Not fatal: the public registration was read. The next requests try again.
            try {
                await this.runtime.loadConfig();
                this.applyStatus();
            } catch (error) {
                this.noteRereadFailure(error);
            }
        }
        this.current = this.build();
        if (this.runtime && this.options.startupSummary !== false) this.log('info', this.summary());
        return this.current;
    }

    private build(): ResolvedConfig {
        const options = this.options;
        const registration = this.registration;
        const runtime = this.runtime?.config;
        const resource = this.resource as string;
        const requiredScopes = options.requiredScopes ?? [];
        // An explicit option wins over the registration, as before.
        return {
            issuer: this.issuer,
            orgId: this.orgId,
            serverId: this.serverId,
            lumoauthUrl: this.lumoauthUrl,
            resource,
            resourceMetadataUrl: protectedResourceMetadataUrl(resource),
            publicOrigin: originOf(options.publicUrl ?? resource),
            requireDpop: options.requireDpop ?? runtime?.requireDpop ?? registration?.requireDpop ?? false,
            dpopAlgs: registration?.dpopAlgs ?? [...DEFAULT_DPOP_ALGS],
            scopesSupported: options.scopesSupported ?? runtime?.scopesSupported ?? registration?.scopesSupported ?? requiredScopes,
            requiredScopes,
            resourceName: options.resourceName ?? registration?.resourceName,
            resourceDocumentation: options.resourceDocumentation ?? registration?.resourceDocumentation,
        };
    }

    private noteKeyRequired(required: boolean): void {
        if (required && !this.keyRequired && !this.runtime) {
            this.log('warn', KEY_REQUIRED_MESSAGE);
        }
        this.keyRequired = required;
    }

    /** Read the registration again when the last read is older than the refresh interval. */
    private async rereadIfDue(): Promise<void> {
        if (!this.runtime && (!this.serverId || this.options.registration)) return;
        const state = this.reread;
        const interval = (this.runtime?.refreshInterval ?? DEFAULT_CHECKS.refreshInterval) * 1000;
        const wait = state.failing ? Math.min(interval, REREAD_RETRY_MS) : interval;
        if (!state.pending && this.now() - state.attemptAt >= wait) {
            state.attemptAt = this.now();
            state.pending = this.rereadNow().finally(() => {
                state.pending = undefined;
            });
        }
        // While LumoAuth does not answer, the read runs beside the request,
        // so that an outage does not slow every request down.
        if (state.pending && !state.failing) await state.pending;
    }

    private async rereadNow(): Promise<void> {
        try {
            if (this.runtime) {
                await this.runtime.loadConfig();
                this.applyStatus();
            } else {
                const read = await readRegistration(this.issuer, this.serverId as string, this.fetchFn, REREAD_TIMEOUT_MS);
                if (read.state === 'ok') {
                    if (this.disabled !== undefined) this.log('info', 'LumoAuth lists this MCP server as active again: requests are accepted.');
                    this.disabled = undefined;
                    this.registration = read.registration;
                    this.noteKeyRequired(read.registration.serverKeyRequired === true);
                } else if (this.disabled === undefined) {
                    this.disabled = read.state;
                    this.log(
                        'error',
                        read.state === 'gone'
                            ? `LumoAuth no longer lists the MCP server '${this.serverId}' as active. Every request is refused until it is active again.`
                            : `The MCP server '${this.serverId}' is now registered as Public, so LumoAuth issues no tokens for it. Every request is refused.`,
                    );
                }
            }
            if (this.reread.failing) this.log('info', 'LumoAuth answers again: the registration is read as before.');
            this.reread.failing = false;
            this.current = this.build();
        } catch (error) {
            this.noteRereadFailure(error);
        }
    }

    private applyStatus(): void {
        const status = this.runtime?.config?.status;
        const before = this.disabled;
        this.disabled = status === undefined || status === 'active' ? undefined : status;
        if (this.disabled !== undefined && before !== this.disabled) {
            this.log('error', `LumoAuth says that this MCP server is ${this.disabled}. Every request is refused until it is active again.`);
        } else if (this.disabled === undefined && before !== undefined) {
            this.log('info', 'LumoAuth says that this MCP server is active again: requests are accepted.');
        }
    }

    private noteRereadFailure(error: unknown): void {
        const kind = error instanceof RuntimeCallError ? error.kind : undefined;
        if (kind === 'not_found') {
            if (this.disabled === undefined) {
                this.log('error', `${(error as Error).message} Every request is refused until LumoAuth lists the server again.`);
            }
            this.disabled = 'gone';
            return;
        }
        if (this.reread.failing) return; // one line for each failure streak
        this.reread.failing = true;
        const next = this.runtime && !this.runtime.config ? 'Until LumoAuth can be read, tool calls are refused.' : 'The last settings stay in force.';
        this.log(kind === 'key_refused' ? 'error' : 'warn', `${(error as Error).message} The package tries again. ${next}`);
    }

    /**
     * One line that says what LumoAuth does for this server. The package
     * writes it to the log once, when the configuration was read.
     *
     * @param toolPolicy The `policy` option of the entry point (`--tool-policy`), when there is one.
     */
    summary(toolPolicy?: boolean): string {
        const id = this.serverId ?? '(no server id)';
        const mode = policyMode(this, toolPolicy);
        const runtime = this.runtime;
        if (!runtime) {
            return (
                `LumoAuth: server ${id}; no server key, so stop checks and tool pinning are off ` +
                `(set LUMOAUTH_MCP_SERVER_KEY); per-tool grants ${mode === 'forced' ? 'on' : 'off'}`
            );
        }
        const config = runtime.config;
        if (!config) {
            const why =
                runtime.configFailure !== 'key_refused'
                    ? 'LumoAuth could not be read'
                    : runtime.configFailureDescription
                      ? `LumoAuth does not accept the assertion of the server key (${runtime.configFailureDescription})`
                      : 'LumoAuth does not accept the server key';
            return `LumoAuth: server ${id}; ${why}, so tool calls are refused until it can be read`;
        }
        const ttl = runtime.ttl;
        const stop = runtime.stopChecks ? `stop checks on (${ttl.strict} s / ${ttl.relaxed} s)` : 'stop checks OFF';
        const inventory = this.inventory;
        let pinning = `tool pinning ${config.toolPinning.mode}`;
        if (!inventory.baseline) {
            pinning += ' (no baseline yet: the first tool list becomes the baseline)';
        } else if (inventory.hasList) {
            const counts = inventory.counts();
            pinning += ` (${counts.approved} approved, ${counts.unapproved} ${config.toolPinning.mode === 'enforce' ? 'withheld' : 'not approved'})`;
        } else {
            const approved = [...config.tools.values()].filter((tool) => tool.approvedHash !== null).length;
            pinning += ` (${approved} approved at LumoAuth, tool list not read yet)`;
        }
        const grants = mode === 'forced' || config.toolPolicy.enabled ? 'on' : 'off';
        return `LumoAuth: server ${id} ${config.status}; ${stop}; ${pinning}; per-tool grants ${grants}`;
    }

    /**
     * Stop the timers of the package (they never keep the process alive)
     * and send what still waits for LumoAuth: the outcome reports and the
     * refusal counts. The promise resolves when that is done; a server that
     * shuts down awaits it.
     */
    async close(): Promise<void> {
        this.inventory.close();
        await this.runtime?.close();
    }

    /**
     * Ask LumoAuth to redeem the approval that `token` carries, for the call
     * in `body` (see `redeemGrant`). The token is the bearer of this one
     * request to `{issuer}/jit/redeem`; it is sent nowhere else. One attempt,
     * 5 seconds. Throws when LumoAuth does not answer.
     */
    async redeemApproval(
        token: string,
        body: Record<string, string>,
        traceparent?: string,
    ): Promise<{ status: number; body: Record<string, unknown>; retryAfter: string | null }> {
        const headers: Record<string, string> = {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
        };
        if (traceparent) headers.traceparent = traceparent;
        const response = await this.fetchFn(`${this.issuer}/jit/redeem`, {
            method: 'POST',
            headers,
            body: JSON.stringify(body),
            // An answer that sends the request elsewhere is not followed: the token stays at LumoAuth.
            redirect: 'error',
            signal: AbortSignal.timeout(REDEEM_TIMEOUT_MS),
        });
        const answer: unknown = await response.json().catch(() => undefined);
        return {
            status: response.status,
            body: typeof answer === 'object' && answer !== null && !Array.isArray(answer) ? (answer as Record<string, unknown>) : {},
            retryAfter: response.headers.get('retry-after'),
        };
    }

    // ── Stop checks ───────────────────────────────────────────────────

    /**
     * Confirm with LumoAuth that the token of a verified request is still
     * active (only with a server key and stop checks on). `strict` uses a
     * positive answer again for 5 seconds, `relaxed` for 60 seconds. Throws
     * a {@link LumoAuthChallenge}: `401 invalid_token` when the token is no
     * longer active, `503` when LumoAuth cannot be reached and the level
     * does not let the request pass.
     */
    async confirmActive(info: LumoAuthInfo, level: CheckLevel = 'relaxed'): Promise<void> {
        const runtime = this.runtime;
        if (!runtime || !runtime.stopChecks) return;
        const status = await runtime.confirmToken(info.token, info.expiresAt, level, info.extra.caller.traceparent);
        if (status === 'active') return;
        if (status === 'inactive') {
            this.refused('token_inactive');
            throw this.challenge(await this.ready(), 401, { error: 'invalid_token', description: INACTIVE_TOKEN_MESSAGE });
        }
        this.refused('lumoauth_unreachable');
        throw new LumoAuthChallenge(503, undefined, {
            error: 'temporarily_unavailable',
            error_description: 'LumoAuth cannot be reached, so this request is refused. Try again shortly.',
        });
    }

    /**
     * `true` while this package must decide each `tools/call` on the HTTP
     * request itself: no `secureTools()` guards the tools, and LumoAuth has
     * rules for them (per-tool grants, or tool pinning in the mode
     * `enforce`), or the registration asks for a server key that is not set.
     * `protect()` then needs the JSON-RPC body of every POST.
     */
    get decidesToolCallsOnRequest(): boolean {
        if (this.allToolsSecured) return false;
        if (this.serverKeyRequired) return true;
        const runtime = this.runtime;
        if (!runtime) return false;
        const config = runtime.config;
        // A configuration that was never read may hold rules: nothing is assumed.
        return !config || config.toolPolicy.enabled || (config.toolPinning.mode === 'enforce' && config.toolPinning.baselineAt !== null);
    }

    /**
     * The checks of a verified request that depend on its body. `protect()`
     * and `gate()` run them after `authenticate()`:
     *
     * - The stop check, `strict` unless the body positively calls no
     *   state-changing tool. A POST whose body was not read gets `strict`.
     * - While `secureTools()` does not guard the tools and LumoAuth has rules
     *   for them ({@link decidesToolCallsOnRequest}): the decision for each
     *   `tools/call` of the body (tool pinning by the tool's name, the stop
     *   check, per-tool grants, the approval of a call). A refused call is
     *   answered here with the tool error that `secureTools()` would give
     *   (HTTP 200, a JSON-RPC result with `isError`); a batch with a refused
     *   call is refused whole.
     * - In that same case a POST whose body did not reach this function is
     *   refused, from the first request on: nothing in this process could
     *   check a tool call in it. `protect()` reads the body itself when no
     *   body parser ran before it, so this happens only where it cannot.
     *
     * Throws a {@link LumoAuthChallenge} with the HTTP answer.
     *
     * @param body The parsed JSON-RPC body, or `undefined` when it was not read.
     * @param path The path of the request, without the query. Not read.
     */
    async checkRequest(info: LumoAuthInfo, method: string, body: unknown, path = ''): Promise<void> {
        void path;
        const post = method.toUpperCase() === 'POST';
        if (!this.runtime && !this.serverKeyRequired) return;
        const care = post ? toolCallsNeedingCare(this, body) : 'none';
        if (post && care === 'unreadable' && this.decidesToolCallsOnRequest) {
            // No tool call passes unchecked: there is no time during which a
            // request of this kind is let through.
            if (body !== undefined && body !== null) {
                throw new LumoAuthChallenge(400, undefined, {
                    error: 'invalid_request',
                    error_description: 'The request body is not a JSON-RPC message or a batch of JSON-RPC messages.',
                });
            }
            const message = this.serverKeyRequired ? KEY_REQUIRED_MESSAGE : UNCHECKED_BODY_MESSAGE;
            this.noteOnce('rules-not-applied', 'error', message);
            throw new LumoAuthChallenge(503, undefined, { error: 'server_not_configured', error_description: message });
        }
        await this.confirmActive(info, requestCheckLevel(this, method, body));
        if (!post || this.allToolsSecured || care === 'unreadable') return;

        // No secureTools(): nothing inside the MCP server applies the rules
        // of the registration to every tool, so they are applied here.
        const calls = toolCallsIn(body);
        const allowed: Array<{ tool: string; decision: ToolCallDecision }> = [];
        for (const call of calls) {
            const decision = await authorizeToolCall({
                auth: this,
                tool: call.name,
                info,
                arguments: call.arguments,
                requestId: call.id,
                pin: 'name',
                stage: 'request',
            });
            if (decision.allowed) {
                allowed.push({ tool: call.name, decision });
                continue;
            }
            // A batch is refused whole: the calls that LumoAuth allowed before this one do not run.
            for (const earlier of allowed) reportToolOutcome(this, earlier.tool, earlier.decision, { outcome: 'not_run', errorCode: 'batch_refused' });
            if (decision.reason === 'token_inactive') {
                throw this.challenge(await this.ready(), 401, { error: 'invalid_token', description: INACTIVE_TOKEN_MESSAGE });
            }
            if (!this.hinted) {
                this.hinted = true;
                this.log(
                    'info',
                    'A tool call was refused by auth.protect(), before it reached the MCP server. With auth.secureTools(server) ' +
                        'where the server is built, tools/list also shows only the tools that the caller may run.',
                );
            }
            // The answer that secureTools() would give: a tool error that the
            // client can show. A batch is refused whole.
            const refusal = decision.missingDetails
                ? new InsufficientAuthorizationDetailsError(call.name, decision.missingDetails, decision.message, decision.jitTokenError)
                : undefined;
            const message = refusal?.message ?? decision.message ?? `Tool '${call.name}' is refused.`;
            const error = refusal ? refusal.error : decision.reason === 'lumoauth_unreachable' ? 'temporarily_unavailable' : 'access_denied';
            const ids = (Array.isArray(body) ? calls : [call]).map((entry) => entry.id).filter((id) => id !== undefined);
            if (ids.length === 0) {
                // No id to answer: the refusal is a plain HTTP error.
                throw new LumoAuthChallenge(decision.reason === 'lumoauth_unreachable' ? 503 : 403, undefined, { error, error_description: message });
            }
            const results = ids.map((id) => ({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: message }], isError: true } }));
            throw new LumoAuthChallenge(
                200,
                undefined,
                { error, error_description: message },
                {
                    document: Array.isArray(body) ? results : results[0],
                    headers: refusal
                        ? { 'Insufficient-Authorization-Details': refusal.headerValue }
                        : decision.retryAfter !== undefined
                          ? { 'Retry-After': String(decision.retryAfter) }
                          : undefined,
                },
            );
        }
    }

    /** Write a line to the log once for each `key`. */
    noteOnce(key: string, level: 'info' | 'warn' | 'error', message: string): void {
        if (this.noted.has(key)) return;
        this.noted.add(key);
        this.log(level, message);
    }

    /** Count a refusal for LumoAuth's audit log (only with a server key; never waits). */
    private refused(reason: RefusalReason, tool?: string): void {
        this.runtime?.recordRefusal(reason, tool);
    }

    // ── Authentication ────────────────────────────────────────────────

    /**
     * Verify the request's access token (Bearer or DPoP) and return the
     * auth info, or throw a {@link LumoAuthChallenge} with the HTTP answer.
     */
    async authenticate(request: IncomingRequestLike, options: AuthenticateOptions = {}): Promise<LumoAuthInfo> {
        const config = await this.ready();
        if (this.disabled !== undefined) {
            throw new LumoAuthChallenge(503, undefined, {
                error: 'server_disabled',
                error_description: 'This MCP server is switched off in LumoAuth.',
            });
        }
        const required = options.requiredScopes ?? config.requiredScopes;
        const authorization = parseAuthorizationHeader(headerValue(request.headers, 'authorization'));
        const scheme = authorization ? canonicalScheme(authorization.scheme) : undefined;
        if (!authorization || !scheme) {
            this.refused('missing_token');
            throw this.challenge(config, 401, { body: 'Missing access token', scope: required });
        }

        const token = authorization.token;
        // Verify against the spelling of the resource found in the token when
        // LumoAuth would match it; the verifier checks `aud` again.
        const audience = matchingAudiences(decodePayload(token)?.aud, config.resource)[0] ?? config.resource;
        let claims: AccessTokenClaims;
        try {
            claims = await verifyAccessToken(token, {
                issuer: config.issuer,
                resource: audience,
                fetch: this.fetchFn,
                clockSkew: this.options.clockSkew,
                requireDpop: config.requireDpop,
                jwksCache: this.jwksCache,
                replayCache: this.replayCache,
                dpop: {
                    method: request.method,
                    url: this.requestUrl(request, config),
                    proof: headerValue(request.headers, 'dpop') ?? null,
                    authorizationScheme: scheme,
                },
            });
        } catch (error) {
            if (error instanceof AccessTokenError) {
                if (error.code === 'jwks_fetch_failed') {
                    // The cause is for the operator's log, not for the caller.
                    console.warn('[lumoauth] an access token cannot be checked:', error.message);
                    throw new LumoAuthChallenge(503, undefined, {
                        error: 'temporarily_unavailable',
                        error_description: 'The access token cannot be checked right now.',
                    });
                }
                const dpop = error.code === 'invalid_dpop_proof';
                this.refused('invalid_token');
                throw this.challenge(config, 401, {
                    error: dpop ? 'invalid_dpop_proof' : 'invalid_token',
                    description:
                        token.split('.').length !== 3
                            ? 'The access token is not a JWT. Set the client to JWT access tokens in LumoAuth.'
                            : error.message,
                    dpop,
                    scope: required,
                });
            }
            throw error;
        }

        const granted = accessTokenScopes(claims);
        const missing = missingScopes(required, granted);
        if (missing.length > 0) {
            this.refused('insufficient_scope');
            throw this.challenge(config, 403, {
                error: 'insufficient_scope',
                description: `Missing scope: ${missing.join(' ')}`,
                scope: required,
            });
        }
        // Exact-match scope checks downstream (the SDKs' requireScopes) see
        // required scopes that a granted wildcard covers.
        const scopes = [
            ...granted,
            ...config.requiredScopes.filter((s) => !granted.includes(s) && scopeCovered(s, granted)),
        ];
        // One trace for this request: the client's trace id with a span id of
        // this server, or a new trace. Every call to LumoAuth for the request carries it.
        const incomingTrace = headerValue(request.headers, 'traceparent');
        const tp = parseTraceparent(incomingTrace);
        const traceparent = requestTraceparent(incomingTrace);
        let jitDetails: AuthorizationDetail[] | undefined;
        let jitToken: string | undefined;
        let isJit = false;
        let jitTokenError: string | undefined;
        const jitHeader = headerValue(request.headers, 'x-lumoauth-jit-token')?.trim();
        if (jitHeader) {
            // The approval of a person, as LumoAuth issues it: a JWT for the
            // organization, bound to this caller (see ./jit). A token that
            // fails is ignored; a JIT guard then refuses the tool and says why.
            const orgId = config.orgId ?? orgIdFromIssuer(config.issuer);
            try {
                if (!orgId) {
                    throw new JitTokenError('set LUMOAUTH_ORG_ID: the organization is the audience of JIT tokens');
                }
                const verified = await verifyJitToken(jitHeader, {
                    issuer: config.issuer,
                    orgId,
                    caller: claims,
                    jwksCache: this.jwksCache,
                    fetch: this.fetchFn,
                    clockSkew: this.options.clockSkew,
                });
                jitDetails = verified.authorizationDetails;
                jitToken = jitHeader;
                isJit = true;
            } catch (error) {
                jitTokenError = error instanceof JitTokenError ? error.message : 'the JIT token cannot be verified';
            }
        }
        const info: LumoAuthInfo = {
            token,
            clientId: claims.client_id ?? claims.sub,
            scopes,
            expiresAt: claims.exp,
            resource: new URL(config.resource),
            resourceMetadataUrl: config.resourceMetadataUrl,
            extra: {
                caller: toCaller(claims, scopes, {
                    traceparent,
                    traceId: tp?.traceId,
                    jitDetails,
                    isJit,
                    jitTokenError,
                }),
            },
        };
        // The approval of this caller: the just-in-time grant of the header,
        // which the package confirms with LumoAuth for each call.
        rememberApprovalSource(info.extra.caller, { auth: this, jitToken, jitDetails: jitDetails ?? [] });
        const level = options.stopCheck ?? 'relaxed';
        if (level !== 'none') await this.confirmActive(info, level);
        return info;
    }

    /**
     * The `403 insufficient_scope` step-up for a JSON-RPC body whose
     * `tools/call` names a tool of `toolScopes` that the token's scopes do
     * not cover (a granted `prefix:*` counts), or `undefined`. MCP 2026-07-28
     * (Scope Challenge Handling): the challenge names every scope that the
     * operation needs, in one answer: the scopes that a first token is asked
     * for (`requiredScopes`, else the advertised basic scopes) and the tool's
     * scopes, because some clients ask for exactly the challenge's scopes.
     */
    async toolScopeChallenge(
        info: LumoAuthInfo,
        body: unknown,
        toolScopes: Record<string, string[]>,
    ): Promise<LumoAuthChallenge | undefined> {
        for (const message of Array.isArray(body) ? body : [body]) {
            if (typeof message !== 'object' || message === null) continue;
            const { method, params } = message as { method?: unknown; params?: { name?: unknown } };
            if (method !== 'tools/call' || typeof params?.name !== 'string') continue;
            const required = toolScopes[params.name];
            if (!required || required.length === 0) continue;
            const missing = missingScopes(required, info.scopes);
            if (missing.length === 0) continue;
            const config = await this.ready();
            const base = config.requiredScopes.length > 0 ? config.requiredScopes : config.scopesSupported;
            this.refused('insufficient_scope', params.name);
            return this.challenge(config, 403, {
                error: 'insufficient_scope',
                description: `Tool '${params.name}' needs the scope ${missing.join(' ')}`,
                scope: [...new Set([...base, ...required])],
            });
        }
        return undefined;
    }

    /** The public URL of a request, for the DPoP `htu` check. */
    requestUrl(request: IncomingRequestLike, config: ResolvedConfig): string {
        if (this.options.requestUrl) return this.options.requestUrl(request);
        const path = /^https?:\/\//i.test(request.url) ? new URL(request.url).pathname : request.url.split('?')[0];
        return `${config.publicOrigin}${path.startsWith('/') ? path : `/${path}`}`;
    }

    /** Build the refusal for a status, in LumoAuth's challenge format. */
    challenge(
        config: ResolvedConfig,
        status: 401 | 403,
        details: { error?: string; description?: string; body?: string; scope?: string[]; dpop?: boolean } = {},
    ): LumoAuthChallenge {
        const scheme = config.requireDpop || details.dpop ? 'DPoP' : 'Bearer';
        const params: Array<[string, string]> = [];
        if (details.error) params.push(['error', details.error]);
        if (details.description) params.push(['error_description', details.description]);
        const scope = details.scope && details.scope.length > 0 ? details.scope : config.scopesSupported;
        if (scope.length > 0) params.push(['scope', scope.join(' ')]);
        params.push(['resource_metadata', config.resourceMetadataUrl]);
        if (scheme === 'DPoP') params.push(['algs', config.dpopAlgs.join(' ')]);
        const header = `${scheme} ${params.map(([key, value]) => `${key}="${quoted(value)}"`).join(', ')}`;
        return new LumoAuthChallenge(status, header, {
            error: details.error ?? 'invalid_token',
            error_description: details.description ?? details.body,
        });
    }

    // ── Discovery documents ───────────────────────────────────────────

    /** The RFC 9728 document this server publishes. */
    async protectedResourceMetadata(): Promise<Record<string, unknown>> {
        const config = await this.ready();
        const document: Record<string, unknown> = {
            resource: config.resource,
            // RFC 9728: issuer identifiers. MCP clients find LumoAuth's
            // metadata from it ({issuer}/.well-known/openid-configuration).
            authorization_servers: [config.issuer],
            bearer_methods_supported: ['header'],
        };
        if (config.scopesSupported.length > 0) document.scopes_supported = config.scopesSupported;
        if (config.resourceName) document.resource_name = config.resourceName;
        if (config.resourceDocumentation) document.resource_documentation = config.resourceDocumentation;
        if (config.requireDpop) {
            document.dpop_bound_access_tokens_required = true;
            document.dpop_signing_alg_values_supported = config.dpopAlgs;
        }
        return document;
    }

    /** LumoAuth's authorization server metadata, cached for an hour. */
    async authorizationServerMetadata(): Promise<unknown> {
        if (this.asMetadata && Date.now() - this.asMetadata.at < METADATA_TTL_MS) return this.asMetadata.document;
        const url = `${this.issuer}/.well-known/oauth-authorization-server`;
        let response: Response;
        try {
            response = await this.fetchFn(url, { headers: { Accept: 'application/json' } });
        } catch (error) {
            throw new LumoAuthNetworkError(`Cannot reach LumoAuth at ${url}: ${(error as Error).message}`, error);
        }
        if (!response.ok) throw new LumoAuthConfigError(`LumoAuth answered HTTP ${response.status} for ${url}.`);
        const document: unknown = await response.json();
        this.asMetadata = { at: Date.now(), document };
        return document;
    }

    /**
     * Answer a request for one of this server's discovery documents, or
     * return `undefined` when the path is not one of them.
     */
    async discoveryResponse(method: string, pathname: string): Promise<SimpleResponse | undefined> {
        const config = await this.ready();
        const metadataPath = new URL(config.resourceMetadataUrl).pathname;
        const isResource = pathname === metadataPath;
        const isServer =
            this.options.authorizationServerMetadata !== false && pathname === '/.well-known/oauth-authorization-server';
        if (!isResource && !isServer) return undefined;

        const cors = {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Authorization, Content-Type, MCP-Protocol-Version',
        };
        if (method === 'OPTIONS') return { status: 204, headers: cors };
        if (method !== 'GET' && method !== 'HEAD') {
            return { status: 405, headers: { ...cors, Allow: 'GET, OPTIONS' } };
        }
        try {
            const document = isResource ? await this.protectedResourceMetadata() : await this.authorizationServerMetadata();
            return {
                status: 200,
                headers: { ...cors, 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=3600' },
                body: JSON.stringify(document),
            };
        } catch (error) {
            return {
                status: 502,
                headers: { ...cors, 'Content-Type': 'application/json' },
                body: JSON.stringify({ error: 'server_error', error_description: (error as Error).message }),
            };
        }
    }
}
