import { AsyncLocalStorage } from 'node:async_hooks';
import {
    LumoAuthApiError,
    LumoAuthAuthenticationError,
    LumoAuthConfigError,
    LumoAuthNetworkError,
    LumoAuthNotFoundError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
    McpModule,
} from '@lumoauth/shared';
import type { LumoAuthInfo, LumoCaller, LumoMcpAuth } from './auth';
import { approvalSourceOf, approvalsOf } from './approval';
import { printable } from './printable';
import {
    APPROVAL_NOT_CONFIRMED_MESSAGE,
    authorizeToolCall,
    checkToolRules,
    filterToolList,
    redeemGrant,
    refusalEventOf,
    reportToolOutcome,
    type AmountSource,
    type ToolCallDecision,
    type ToolRules,
} from './decision';
import {
    missingAuthorizationDetails,
    normalizeAuthorizationDetails,
    type AuthorizationDetail,
} from './details';
import type { LumoRuntime, PolicyAnswer, PolicyQuestion } from './runtime';
import { missingScopes } from './scopes';

export {
    authorizationDetailCovered,
    missingAuthorizationDetails,
    normalizeAuthorizationDetails,
    type AuthorizationDetail,
} from './details';

/**
 * Per-tool authorization, JIT/RAR step-up guards, and Token Vault helpers.
 *
 * A valid token proves the caller may reach the MCP server. Whether that user
 * or agent may run a particular tool can be a LumoAuth policy (roles,
 * relationships, ABAC rules, agent capabilities), asked through
 * `POST /orgs/{org}/api/v1/mcp/servers/{id}/tools/authorize`.
 *
 * The MCP server asks as itself: with an assertion signed with its server
 * key (`LUMOAUTH_MCP_SERVER_KEY`), or with its own client-credentials token
 * (scope `mcp:authorize`). It never forwards the caller's token, which the
 * MCP specification forbids.
 */

export const MCP_AUTHORIZE_SCOPE = 'mcp:authorize';

const GUARD_OPTIONS_SYMBOL = Symbol.for('lumoauth.mcp.guardOptions');

/** Read the auth info from an SDK v1 `extra` or an SDK v2 `ctx`. */
export function getAuthInfo(extraOrCtx: unknown): LumoAuthInfo | undefined {
    if (typeof extraOrCtx !== 'object' || extraOrCtx === null) return undefined;
    const holder = extraOrCtx as {
        authInfo?: unknown;
        http?: { authInfo?: unknown };
        mcpReq?: { authInfo?: unknown };
    };
    const info = holder.authInfo ?? holder.http?.authInfo ?? holder.mcpReq?.authInfo;
    if (typeof info !== 'object' || info === null) return undefined;
    return (info as LumoAuthInfo).extra?.caller ? (info as LumoAuthInfo) : undefined;
}

/**
 * The verified caller inside a tool handler:
 * `getCaller(extra)` (SDK v1) or `getCaller(ctx)` (SDK v2).
 */
export function getCaller(extraOrCtx: unknown): LumoCaller | undefined {
    return getAuthInfo(extraOrCtx)?.extra.caller;
}

/** Raised from a guarded tool handler; the SDKs turn it into an error result. */
export class ToolAccessDeniedError extends Error {
    /** The refusal reason of the decision (`ToolRefusal`), when a decision of this package refused the call. */
    reason?: string;
    /** With the reason `limit_exceeded`: seconds until the limit's window ends, when LumoAuth said so. */
    retryAfter?: number;
    /** With the reason `limit_exceeded`: the rule of LumoAuth that refused the call. */
    limitId?: string;

    constructor(message: string, public readonly missingScopes: string[] = []) {
        super(message);
        this.name = 'ToolAccessDeniedError';
    }
}

/**
 * Raised when a tool requires a task-bound JIT grant (RFC 9396 `authorization_details`).
 *
 * The hint has LumoAuth's shape (docs: agents/jit "Error signaling"): ONE
 * `authorization_details` object, which is what `POST /jit/request` takes.
 * `hint` is that object, `headerValue` its base64 JSON
 * (`Insufficient-Authorization-Details`). When several entries are missing,
 * the hint is the first one and `requiredDetails` lists them all: the agent
 * asks for one approval at a time.
 */
export class InsufficientAuthorizationDetailsError extends ToolAccessDeniedError {
    readonly error = 'insufficient_authorization_details';
    /** Every missing entry. */
    readonly requiredDetails: AuthorizationDetail[];
    /** The entry to ask for: `authorization_details_hint`. */
    readonly hint: AuthorizationDetail;
    readonly headerValue: string;

    /**
     * @param jitTokenError Why the request's `X-LumoAuth-Jit-Token` was not
     *   accepted (`caller.jitTokenError`); added to the message.
     */
    constructor(tool: string, requiredDetails: AuthorizationDetail[], message?: string, jitTokenError?: string) {
        const hint = requiredDetails[0] ?? { type: tool };
        const hintJson = JSON.stringify(hint);
        const headerValue = Buffer.from(hintJson, 'utf8').toString('base64');
        const types = requiredDetails.map((d) => d.type).join(', ');
        const more =
            requiredDetails.length > 1 ? ` The hint is the first of ${requiredDetails.length} missing approvals.` : '';
        const why = jitTokenError ? ` The X-LumoAuth-Jit-Token header was not accepted: ${jitTokenError}.` : '';
        super(
            (message ??
                `Tool '${tool}' requires JIT authorization_details (${types}); authorization_details_hint=${hintJson}`) +
                more +
                why,
        );
        this.name = 'InsufficientAuthorizationDetailsError';
        this.requiredDetails = requiredDetails;
        this.hint = hint;
        this.headerValue = headerValue;
    }

    toJSON(): Record<string, unknown> {
        return {
            error: this.error,
            error_description: this.message,
            authorization_details_hint: this.hint,
            'Insufficient-Authorization-Details': this.headerValue,
        };
    }
}

/** A cached client-credentials token for the MCP server's own client. */
export class ServerToken {
    private token: string | undefined;
    private expiresAt = 0;
    private pending: Promise<string> | undefined;

    constructor(
        private readonly tokenEndpoint: string,
        private readonly clientId: string,
        private readonly clientSecret: string,
        private readonly fetchFn: typeof globalThis.fetch,
        private readonly scopes: string[] = [MCP_AUTHORIZE_SCOPE],
    ) {}

    async get(): Promise<string> {
        if (this.token && Date.now() < this.expiresAt) return this.token;
        this.pending ??= this.fetchToken().finally(() => {
            this.pending = undefined;
        });
        return this.pending;
    }

    invalidate(): void {
        this.token = undefined;
        this.expiresAt = 0;
    }

    private async fetchToken(): Promise<string> {
        const response = await this.fetchFn(this.tokenEndpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
            body: new URLSearchParams({
                grant_type: 'client_credentials',
                client_id: this.clientId,
                client_secret: this.clientSecret,
                // No scope: LumoAuth grants the client's defaults (for an
                // agent: all its capabilities, the full credential).
                ...(this.scopes.length > 0 ? { scope: this.scopes.join(' ') } : {}),
            }).toString(),
            // The body has the client secret: a 307 would send it to another host.
            redirect: 'error',
        });
        const body = (await response.json().catch(() => ({}))) as { access_token?: unknown; expires_in?: unknown };
        if (!response.ok || typeof body.access_token !== 'string') {
            const reason = typeof (body as { error?: unknown }).error === 'string' ? `: ${(body as { error: string }).error}` : '';
            throw new LumoAuthConfigError(
                this.scopes.length === 0
                    ? `LumoAuth refused the agent credentials for Token Vault (HTTP ${response.status}${reason}). ` +
                          'Check LUMOAUTH_AGENT_CLIENT_ID / LUMOAUTH_AGENT_CLIENT_SECRET: the client ID and secret of an agent (agt_…).'
                    : `LumoAuth refused the MCP server's client credentials (HTTP ${response.status}${reason}). Check ` +
                          'LUMOAUTH_MCP_CLIENT_ID / LUMOAUTH_MCP_CLIENT_SECRET and that the client has the mcp:authorize scope.',
            );
        }
        const lifetime = typeof body.expires_in === 'number' ? body.expires_in : 300;
        this.token = body.access_token;
        this.expiresAt = Date.now() + Math.max(0, lifetime - 60) * 1000;
        return body.access_token;
    }
}

/**
 * Who needs the grant for a tool when an agent acts for someone else (the
 * token names the acting agent in `act`):
 *
 * - `'agent'` (default): the acting agent, because it makes the call. What the
 *   person allows is in the scopes of the token.
 * - `'both'`: the acting agent and the subject of the token.
 * - `'subject'`: the subject of the token only. The agent is not checked.
 */
export type DelegatedCallPolicy = 'agent' | 'both' | 'subject';

export interface ToolPolicyOptions {
    /** Seconds to remember a decision. Default 30; 0 disables the cache. */
    cacheTtl?: number;
    /** Who needs the grant when an agent acts for someone else. Default `'agent'`. */
    delegatedCalls?: DelegatedCallPolicy;
}

type PolicySubject = { type: 'user' | 'agent'; id: string };

/**
 * The questions that a call of `caller` needs, in the order in which they
 * are asked. All of them must be allowed.
 *
 * LumoAuth counts a call against its limit rules when it allows the
 * question about an agent. With `'both'` the user's question comes first and
 * the agent's last, so that a use is counted only when everything else
 * allowed the call.
 */
function policyQuestions(caller: LumoCaller, mode: DelegatedCallPolicy, tool: string, approval?: 'verified'): PolicyQuestion[] {
    const subject: PolicySubject = { type: caller.isAgent ? 'agent' : 'user', id: caller.sub };
    const base = approval ? { tool, approval } : { tool };
    // Only an agent can act with grants of its own. Any other actor (for
    // example, a client that acts for the person) leaves the subject in charge.
    if (!caller.actor?.startsWith('agent_')) return [{ subject, ...base }];
    const actor: PolicySubject = { type: 'agent', id: caller.actor };
    // The user for whom the agent acts: limit rules for each user count by it.
    const agentQuestion: PolicyQuestion = { subject: actor, ...base, ...(caller.isAgent ? {} : { onBehalfOf: caller.sub }) };
    if (mode === 'subject') {
        // The question is about the user only. LumoAuth counts the limit
        // rules of the acting agent when the question names it.
        return [{ subject, ...base, ...(caller.isAgent ? {} : { actor }) }];
    }
    return mode === 'both' ? [{ subject, ...base }, agentQuestion] : [agentQuestion];
}

/** One answer of the per-tool policy. `failed`: LumoAuth could not be asked, which counts as a refusal. */
export interface ToolPolicyAnswer {
    allowed: boolean;
    reason?: string;
    failed?: boolean;
    /** The record of an allowed decision at LumoAuth (`Lumo-Action-Id`), for the outcome report. */
    actionId?: string;
    /** With the reason `limit_exceeded`: LumoAuth's sentence for the caller. */
    message?: string;
    /** With the reason `limit_exceeded`: seconds until the limit's window ends. */
    retryAfter?: number;
    /** With the reason `limit_exceeded`: the rule that refused the call. */
    limitId?: string;
}

/** What {@link ToolPolicy.check} may be told about one call. */
export interface ToolPolicyCheckOptions {
    /** The package found a person's approval for this call in the caller's token (a tool with the rule `ask`). */
    approval?: 'verified';
    /** The trace context of the request. Default: the caller's. */
    traceparent?: string;
}

/** LumoAuth's per-tool decisions, cached and failing closed. */
export class ToolPolicy {
    private readonly mcp: McpModule | undefined;
    private readonly serverToken: ServerToken | undefined;
    private readonly runtime: LumoRuntime | undefined;
    private readonly serverId: string;
    private readonly ttlMs: number;
    private readonly delegatedCalls: DelegatedCallPolicy;
    private readonly now: () => number;
    private readonly cache = new Map<string, { allowed: boolean; reason?: string; actionId?: string; until: number }>();
    /**
     * Answers to a question about a whole list. Only `tools/list` reads them.
     * LumoAuth writes no audit entry for such a question, so a `tools/call`
     * never relies on one: it asks about its tool, and LumoAuth records it.
     */
    private readonly listCache = new Map<string, { allowed: boolean; until: number }>();
    private readonly traceStore = new AsyncLocalStorage<string | undefined>();

    constructor(auth: LumoMcpAuth, fetchFn: typeof globalThis.fetch, options: ToolPolicyOptions = {}) {
        if (!auth.serverId) {
            throw new LumoAuthConfigError('The tool policy needs the registered MCP server id (LUMOAUTH_MCP_SERVER_ID).');
        }
        this.serverId = auth.serverId;
        this.now = auth.now;
        this.ttlMs = (options.cacheTtl ?? 30) * 1000;
        this.delegatedCalls = options.delegatedCalls ?? 'agent';
        if (!['agent', 'both', 'subject'].includes(this.delegatedCalls)) {
            throw new LumoAuthConfigError("delegatedCalls must be 'agent', 'both' or 'subject'.");
        }
        // With a server key, the package asks with an assertion signed with
        // that key. The key wins when client credentials are set too.
        if (auth.runtime) {
            this.runtime = auth.runtime;
            return;
        }
        if (!auth.orgId) {
            throw new LumoAuthConfigError('The tool policy needs the organization (LUMOAUTH_ORG_ID).');
        }
        if (!auth.clientId || !auth.clientSecret) {
            throw new LumoAuthConfigError(
                'The tool policy asks LumoAuth as the MCP server itself. Set LUMOAUTH_MCP_SERVER_KEY to the server key ' +
                    '(the MCP server\'s page in the LumoAuth portal, "Server key"). The older way still works: set ' +
                    'LUMOAUTH_MCP_CLIENT_ID and LUMOAUTH_MCP_CLIENT_SECRET to an OAuth client with the client_credentials ' +
                    'grant and the mcp:authorize scope, and select that client when you edit the MCP server, under ' +
                    '"Per-tool grants" ("Earlier set-up: an OAuth client instead of the server key").',
            );
        }
        const serverToken = new ServerToken(`${auth.issuer}/oauth/token`, auth.clientId, auth.clientSecret, fetchFn);
        this.serverToken = serverToken;
        const tracedFetch: typeof globalThis.fetch = (input, init) => {
            // Only LumoAuth itself may answer whether a caller has a grant.
            init = { ...init, redirect: 'error' };
            const tp = this.traceStore.getStore();
            if (!tp) return fetchFn(input, init);
            const headers = new Headers(init?.headers);
            if (!headers.has('traceparent')) headers.set('traceparent', tp);
            const mergedHeaders: Record<string, string> = {};
            headers.forEach((v, k) => {
                mergedHeaders[k] = v;
            });
            return fetchFn(input, { ...init, headers: mergedHeaders });
        };
        this.mcp = new McpModule({
            baseUrl: auth.lumoauthUrl,
            orgId: auth.orgId,
            token: () => serverToken.get(),
            fetch: tracedFetch,
        });
    }

    /**
     * Whether LumoAuth lets `caller` run `tool`. Errors count as a refusal.
     *
     * When an agent acts for someone else, the question is about the agent
     * (see {@link ToolPolicyOptions.delegatedCalls}).
     */
    async isAllowed(caller: LumoCaller, tool: string): Promise<boolean> {
        return (await this.check(caller, tool)).allowed;
    }

    /**
     * As {@link isAllowed}, with LumoAuth's reason and whether LumoAuth could
     * be asked at all. With a server key, an allowed answer carries the
     * record of the decision (`actionId`): the last question's, which is the
     * agent's when a call needs two.
     */
    async check(caller: LumoCaller, tool: string, options: ToolPolicyCheckOptions = {}): Promise<ToolPolicyAnswer> {
        const traceparent = options.traceparent ?? caller.traceparent;
        let last: ToolPolicyAnswer = { allowed: true };
        for (const question of policyQuestions(caller, this.delegatedCalls, tool, options.approval)) {
            last = await this.questionAnswer(question, traceparent);
            if (!last.allowed) return last;
        }
        return last;
    }

    /**
     * The tools, of `names`, that LumoAuth lets `caller` run: for a
     * `tools/list` answer. With a server key this is one question for the
     * whole list, and LumoAuth writes no audit entries for it. Without one,
     * each tool is asked on its own, 8 at a time. Errors count as a refusal.
     */
    async allowedTools(caller: LumoCaller, names: readonly string[]): Promise<Set<string>> {
        const wanted = [...new Set(names.filter((name) => name !== ''))];
        let allowed = new Set(wanted);
        for (const question of policyQuestions(caller, this.delegatedCalls, '')) {
            const answers = await this.subjectAnswers(question, [...allowed], caller.traceparent);
            allowed = new Set([...allowed].filter((name) => answers.get(name) === true));
            if (allowed.size === 0) break;
        }
        return allowed;
    }

    private cacheKey({ type, id }: PolicySubject, tool: string): string {
        return `${type}\u0000${id}\u0000${tool}`;
    }

    /**
     * Keep an answer for the next calls. An allowed answer is kept for
     * `maxAge` seconds at most, and not at all when `maxAge` is 0: a limit
     * rule then counts this tool, and LumoAuth must hear of every call. A
     * refusal by a limit rule is never kept, because the limit may have
     * room again a moment later.
     */
    /**
     * The cache key of one question of the single form. The answer to a
     * question with an approval is not the answer to the question without
     * it, and what LumoAuth counts depends on the user and on the actor.
     */
    private questionKey(question: PolicyQuestion): string {
        return [this.cacheKey(question.subject, question.tool), question.approval ?? '', question.onBehalfOf ?? '', question.actor?.id ?? ''].join('\u0000');
    }

    private remember(key: string, answer: PolicyAnswer): void {
        if (!answer.allowed && answer.reason === 'limit_exceeded') return;
        const ttl = answer.allowed && answer.maxAge !== undefined ? Math.min(this.ttlMs, answer.maxAge * 1000) : this.ttlMs;
        if (ttl <= 0) return;
        if (this.cache.size >= 10_000) this.cache.clear();
        this.cache.set(key, { allowed: answer.allowed, reason: answer.reason, actionId: answer.actionId, until: this.now() + ttl });
    }

    /** The answer to one question of the single form, from the cache or from LumoAuth. */
    private async questionAnswer(question: PolicyQuestion, traceparent?: string): Promise<ToolPolicyAnswer> {
        const key = this.questionKey(question);
        const cached = this.cache.get(key);
        if (cached && cached.until > this.now()) return { allowed: cached.allowed, reason: cached.reason, actionId: cached.actionId };

        let answer: PolicyAnswer;
        try {
            answer = await this.decide(question, traceparent);
        } catch (error) {
            console.warn(`[lumoauth] tool authorization failed for '${printable(question.tool)}', refusing:`, (error as Error).message);
            return { allowed: false, failed: true };
        }
        this.remember(key, answer);
        return {
            allowed: answer.allowed,
            reason: answer.reason,
            actionId: answer.actionId,
            message: answer.message,
            retryAfter: answer.retryAfter,
            limitId: answer.limitId,
        };
    }

    /** The answers for a tool list. `template` is the question of one subject, without a tool. */
    private async subjectAnswers(template: PolicyQuestion, names: string[], traceparent?: string): Promise<Map<string, boolean>> {
        const { subject } = template;
        const result = new Map<string, boolean>();
        const open: string[] = [];
        for (const name of names) {
            const key = this.cacheKey(subject, name);
            const decided = this.cache.get(this.questionKey({ ...template, tool: name }));
            const listed = this.runtime ? this.listCache.get(key) : undefined;
            if (decided && decided.until > this.now()) result.set(name, decided.allowed);
            else if (listed && listed.until > this.now()) result.set(name, listed.allowed);
            else open.push(name);
        }
        if (open.length === 0) return result;
        if (!this.runtime) {
            for (let i = 0; i < open.length; i += 8) {
                await Promise.all(
                    open.slice(i, i + 8).map(async (name) => {
                        result.set(name, (await this.questionAnswer({ ...template, tool: name }, traceparent)).allowed);
                    }),
                );
            }
            return result;
        }
        try {
            const answers = await this.runtime.authorizeBatch(subject, open, traceparent);
            for (const name of open) {
                const answer = answers.get(name) ?? { allowed: false };
                if (this.ttlMs > 0) {
                    if (this.listCache.size >= 10_000) this.listCache.clear();
                    this.listCache.set(this.cacheKey(subject, name), { allowed: answer.allowed, until: this.now() + this.ttlMs });
                }
                result.set(name, answer.allowed);
            }
        } catch (error) {
            console.warn('[lumoauth] tool authorization failed for a tool list, hiding the tools:', (error as Error).message);
            for (const name of open) result.set(name, false);
        }
        return result;
    }

    private async decide(question: PolicyQuestion, traceparent?: string): Promise<PolicyAnswer> {
        if (this.runtime) return this.runtime.authorize(question, traceparent);
        // The earlier set-up (client credentials): the question has the
        // earlier form, and LumoAuth's answer names no record.
        const { subject, tool } = question;
        const mcp = this.mcp as McpModule;
        const ask = () =>
            this.traceStore.run(traceparent, () =>
                mcp.authorizeTool({
                    serverId: this.serverId,
                    subject,
                    tool,
                }),
            );
        try {
            return { allowed: (await ask()).allowed };
        } catch (error) {
            if (!(error instanceof LumoAuthAuthenticationError)) throw error;
            // The cached server token was revoked or rotated: fetch a new one once.
            this.serverToken?.invalidate();
            return { allowed: (await ask()).allowed };
        }
    }
}

// ── Token Vault Helper ───────────────────────────────────────────────

/** Short-lived outbound OAuth access token minted by LumoAuth's Token Vault. */
export interface VaultToken {
    accessToken: string;
    tokenType: string;
    expiresAt?: string;
    scopes: string[];
    connectionId: string;
    userId?: string;
    headers(): Record<string, string>;
}

export interface VaultTokenOptions {
    /** Explicit `user_id` to pass to the Token Vault. */
    userId?: string;
    /** Verified caller (used to auto-resolve `user_id` and `traceparent`). */
    caller?: LumoCaller;
    /** Explicit W3C `traceparent` header. */
    traceparent?: string;
}

export function resolveVaultUserId(caller?: LumoCaller, explicitUserId?: string): string | undefined {
    if (typeof explicitUserId === 'string') {
        const trimmed = explicitUserId.trim();
        return trimmed || undefined;
    }
    if (!caller) return undefined;
    if (!caller.isAgent || caller.isDelegated) {
        return caller.sub || undefined;
    }
    return undefined;
}

function parseVaultOptions(extraOrCtxOrOptions?: VaultTokenOptions | unknown): VaultTokenOptions {
    if (!extraOrCtxOrOptions || typeof extraOrCtxOrOptions !== 'object') return {};
    const maybeCaller = getCaller(extraOrCtxOrOptions);
    if (maybeCaller) {
        return { caller: maybeCaller };
    }
    const bag = extraOrCtxOrOptions as Record<string, unknown>;
    if (typeof bag.sub === 'string' && Array.isArray(bag.scopes)) {
        return { caller: bag as unknown as LumoCaller };
    }
    return {
        userId: typeof bag.userId === 'string' ? bag.userId : undefined,
        caller:
            typeof bag.caller === 'object' && bag.caller !== null
                ? (bag.caller as LumoCaller)
                : undefined,
        traceparent: typeof bag.traceparent === 'string' ? bag.traceparent : undefined,
    };
}

export class VaultClient {
    private readonly issuer: string;
    private readonly fetchFn: typeof globalThis.fetch;
    private readonly ttlMs: number;
    private readonly staticToken: string | undefined;
    private readonly tokenProvider: (() => string | Promise<string>) | undefined;
    private readonly serverToken: ServerToken | undefined;
    private readonly cache = new Map<string, { token: VaultToken; until: number }>();

    /**
     * LumoAuth gives vault tokens to agents only, and only to the agent's
     * full credential (a token narrowed with `scope` is refused). So the
     * server acts as an agent: a token provider, a fixed agent token (`agk_`
     * key), or the agent's client credentials (token without `scope`,
     * renewed before it expires). The server's own MCP client
     * (`LUMOAUTH_MCP_CLIENT_ID`) is for the per-tool policy and cannot
     * fetch vault tokens.
     */
    constructor(
        auth: LumoMcpAuth,
        fetchFn: typeof globalThis.fetch,
        options: { cacheTtl?: number } = {},
    ) {
        this.issuer = auth.issuer;
        this.fetchFn = fetchFn;
        this.ttlMs = (options.cacheTtl ?? 60) * 1000;
        if (auth.agentTokenProvider) {
            this.tokenProvider = auth.agentTokenProvider;
        } else if (auth.agentToken) {
            this.staticToken = auth.agentToken;
        } else if (auth.agentClientId && auth.agentClientSecret) {
            this.serverToken = new ServerToken(
                `${auth.issuer}/oauth/token`,
                auth.agentClientId,
                auth.agentClientSecret,
                fetchFn,
                [],
            );
        } else {
            throw new LumoAuthConfigError(
                'Token Vault gives tokens to agents only: set LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET (the agent ' +
                    'that this server acts as), or LUMOAUTH_AGENT_TOKEN, or pass agentTokenProvider. The MCP client ' +
                    'credentials (LUMOAUTH_MCP_CLIENT_ID) are for the per-tool policy only.',
            );
        }
    }

    async getToken(connectionId: string, extraOrCtxOrOptions?: VaultTokenOptions | unknown): Promise<VaultToken> {
        if (typeof connectionId !== 'string' || !connectionId.trim()) {
            throw new LumoAuthValidationError('connectionId is required.', [
                { field: 'connectionId', value: connectionId },
            ]);
        }
        const conn = connectionId.trim();
        const opts = parseVaultOptions(extraOrCtxOrOptions);
        const resolvedUser = resolveVaultUserId(opts.caller, opts.userId);
        const cacheKey = `${conn}\u0000${resolvedUser ?? ''}`;

        if (this.ttlMs > 0) {
            const cached = this.cache.get(cacheKey);
            if (cached && cached.until > Date.now()) {
                return cached.token;
            }
        }

        const tp = opts.traceparent ?? opts.caller?.traceparent;
        const url = `${this.issuer}/agents/me/connections/${encodeURIComponent(conn)}/token`;
        const payload = resolvedUser ? { user_id: resolvedUser } : {};
        const body = await this.send('POST', url, payload, tp);

        if (typeof body !== 'object' || body === null || typeof (body as { access_token?: unknown }).access_token !== 'string') {
            throw new LumoAuthValidationError('Unexpected Token Vault response from LumoAuth.', []);
        }
        const record = body as Record<string, unknown>;
        const accessToken = record.access_token as string;
        const tokenType = typeof record.token_type === 'string' && record.token_type ? record.token_type : 'Bearer';
        const expiresAt = typeof record.expires_at === 'string' ? record.expires_at : undefined;
        const scopes = Array.isArray(record.scopes)
            ? record.scopes.filter((s): s is string => typeof s === 'string')
            : typeof record.scope === 'string'
              ? record.scope.split(/\s+/).filter(Boolean)
              : [];

        const vaultToken: VaultToken = {
            accessToken,
            tokenType,
            expiresAt,
            scopes,
            connectionId: conn,
            userId: resolvedUser,
            headers() {
                return { Authorization: `${tokenType} ${accessToken}` };
            },
        };

        if (this.ttlMs > 0) {
            let until = Date.now() + this.ttlMs;
            if (expiresAt) {
                const parsedMs = Date.parse(expiresAt);
                if (!Number.isNaN(parsedMs)) {
                    // Never longer than `cacheTtl`: a connection that is
                    // revoked stops working here within that time.
                    until = Math.min(until, parsedMs - 30_000);
                }
            }
            if (until > Date.now()) {
                if (this.cache.size >= 1000) this.prune();
                this.cache.set(cacheKey, { token: vaultToken, until });
            }
        }
        return vaultToken;
    }

    async listConnections(extraOrCtxOrOptions?: VaultTokenOptions | unknown): Promise<Record<string, unknown>[]> {
        const opts = parseVaultOptions(extraOrCtxOrOptions);
        const tp = opts.traceparent ?? opts.caller?.traceparent;
        const url = `${this.issuer}/agents/me/connections`;
        const body = await this.send('GET', url, undefined, tp);
        if (Array.isArray(body)) return body as Record<string, unknown>[];
        if (typeof body === 'object' && body !== null && Array.isArray((body as { connections?: unknown }).connections)) {
            return (body as { connections: Record<string, unknown>[] }).connections;
        }
        return [];
    }

    clearCache(): void {
        this.cache.clear();
    }

    /** Drop the expired tokens, and the oldest ones while the cache is still full. */
    private prune(): void {
        const now = Date.now();
        for (const [key, entry] of this.cache) if (entry.until <= now) this.cache.delete(key);
        for (const key of this.cache.keys()) {
            if (this.cache.size < 1000) break;
            this.cache.delete(key);
        }
    }

    private async send(
        method: 'GET' | 'POST',
        url: string,
        payload: Record<string, unknown> | undefined,
        traceparent?: string,
    ): Promise<unknown> {
        for (const attempt of [0, 1]) {
            const bearer = this.tokenProvider
                ? await this.tokenProvider()
                : (this.staticToken ?? (await this.serverToken!.get()));
            const headers: Record<string, string> = {
                Authorization: `Bearer ${bearer}`,
                Accept: 'application/json',
            };
            if (payload !== undefined) headers['Content-Type'] = 'application/json';
            if (traceparent) headers.traceparent = traceparent;

            let response: Response;
            try {
                response = await this.fetchFn(url, {
                    method,
                    headers,
                    body: payload !== undefined ? JSON.stringify(payload) : undefined,
                    // The answer is a credential for the caller: only LumoAuth itself may give it.
                    redirect: 'error',
                });
            } catch (error) {
                throw new LumoAuthNetworkError(
                    `Token Vault request to ${url} failed: ${(error as Error).message}`,
                    error,
                );
            }

            if (response.status === 401 && attempt === 0 && this.serverToken) {
                this.serverToken.invalidate();
                continue;
            }

            const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
            if (response.ok) return data;

            const message =
                (typeof data.error_description === 'string' && data.error_description) ||
                (typeof data.message === 'string' && data.message) ||
                (typeof data.error === 'string' && data.error) ||
                `HTTP ${response.status}`;
            if (response.status === 401) throw new LumoAuthAuthenticationError(message, data);
            if (response.status === 403) throw new LumoAuthPermissionDeniedError(message, data);
            if (response.status === 404) throw new LumoAuthNotFoundError(message, data);
            throw new LumoAuthApiError(
                message,
                typeof data.code === 'string' ? data.code : 'VAULT_ERROR',
                response.status,
                data,
            );
        }
        return {};
    }
}

/** The rules of `guard()` for one tool. See {@link ToolRules} for the members. */
export interface GuardOptions extends ToolRules {}

function refusalError(tool: string, decision: ToolCallDecision): ToolAccessDeniedError {
    const error = decision.missingDetails
        ? new InsufficientAuthorizationDetailsError(tool, decision.missingDetails, decision.message, decision.jitTokenError)
        : new ToolAccessDeniedError(decision.message ?? `Tool '${tool}' is refused.`, decision.missingScopes ?? []);
    error.reason = decision.reason;
    error.retryAfter = decision.retryAfter;
    error.limitId = decision.limitId;
    return error;
}

/** The JSON-RPC id of the call that a handler runs for: SDK v1 `extra.requestId`, SDK v2 `ctx.mcpReq.id`. */
function requestIdOf(extraOrCtx: unknown): string | number | undefined {
    if (typeof extraOrCtx !== 'object' || extraOrCtx === null) return undefined;
    const holder = extraOrCtx as { requestId?: unknown; mcpReq?: { id?: unknown } };
    const id = holder.requestId ?? holder.mcpReq?.id;
    return typeof id === 'string' || typeof id === 'number' ? id : undefined;
}

/**
 * Inside a tool handler: refuse the call unless the caller holds an approval
 * (JIT `authorization_details`) that covers `required`, and LumoAuth confirms
 * that the approval is for this call and has a use left. Use it when the
 * approval depends on the call's arguments, e.g.
 * `await ensureJit(extra, 'refund', { type: 'payment_initiation', actions: ['refund'], identifier: invoiceId })`.
 *
 * Call it in a tool of a server with `auth.secureTools(server)`, or in a
 * handler of `auth.guard()`, and await it before the tool does its work. A
 * caller without the approval makes the function throw at once
 * ({@link InsufficientAuthorizationDetailsError}). So does a call outside a
 * guard: the approval cannot be confirmed there, because only a guard has the
 * call as the client sent it and can withhold a result. The returned promise
 * rejects when LumoAuth does not confirm the approval (see `redeemGrant`). A
 * handler that does not await the promise still fails: the guard withholds
 * its result. But the work of the tool was then done already, so await it.
 */
export function ensureJit(
    extraOrCtxOrCaller: unknown,
    tool: string,
    required: string | AuthorizationDetail | AuthorizationDetail[],
): Promise<void> {
    const caller =
        getCaller(extraOrCtxOrCaller) ??
        (typeof extraOrCtxOrCaller === 'object' && extraOrCtxOrCaller !== null && 'authorizationDetails' in extraOrCtxOrCaller
            ? (extraOrCtxOrCaller as LumoCaller)
            : undefined);
    const details = normalizeAuthorizationDetails(required);
    if (!caller) throw new InsufficientAuthorizationDetailsError(tool, details);
    // Only the just-in-time grant of the X-LumoAuth-Jit-Token header counts.
    const missing = missingAuthorizationDetails(details, approvalsOf(caller));
    if (missing.length > 0) {
        const error = new InsufficientAuthorizationDetailsError(tool, missing, undefined, caller.jitTokenError);
        error.reason = 'approval_required';
        throw error;
    }
    // The call that the guard decided. Its name and its arguments are the
    // ones of the client, whatever name this function was given.
    const guarded = decidedCall.getStore();
    if (!guarded) {
        // No guard: nothing has the call as the client sent it, and nothing
        // could withhold the result of a handler that does not await. The
        // refusal is raised here and now, so that it cannot be missed.
        const auth = approvalSourceOf(caller)?.auth;
        auth?.noteOnce(
            `ensure-jit-no-guard:${tool}`,
            'error',
            `ensureJit() for the tool '${tool}' ran in a handler without a guard, so LumoAuth cannot confirm the approval for the call. The call is refused. ` +
                `Add auth.secureTools(server) where the McpServer is created, or wrap the handler with auth.guard('${tool}', handler).`,
        );
        auth?.runtime?.recordRefusal('approval_not_redeemed', tool);
        const error = new ToolAccessDeniedError(APPROVAL_NOT_CONFIRMED_MESSAGE);
        error.reason = 'approval_not_confirmed';
        throw error;
    }
    const redemption = redeemInHandler(guarded, caller, details);
    // The guard reads the result when the handler did not await it. A
    // promise that nobody awaits must not end the process either.
    const settled = redemption.then(
        () => undefined,
        (error: unknown) => error,
    );
    guarded.pending.push(settled);
    return redemption;
}

/** Step 6 for an approval that a guarded handler asked for with `ensureJit()`. Throws the refusal. */
async function redeemInHandler(guarded: DecidedCall, caller: LumoCaller, required: AuthorizationDetail[]): Promise<void> {
    const { auth, tool } = guarded;
    const refusal = await redeemGrant({
        auth,
        caller,
        tool,
        arguments: guarded.arguments,
        argumentsComplete: true,
        required,
        amount: guarded.rules.amount,
        traceparent: guarded.decision.traceparent ?? caller.traceparent,
        redeemed: guarded.decision.redeemed,
    });
    if (!refusal) return;
    const event = refusalEventOf(refusal.reason);
    if (event) auth.runtime?.recordRefusal(event, tool);
    // The guard reports what became of the call.
    throw refusalError(tool, refusal);
}

/** What a guard knows about one call besides the caller. */
export interface ToolAccessContext {
    /** The arguments of the call, as the client sent them when the guard has that form. */
    arguments?: unknown;
    /** The JSON-RPC id of the call. */
    requestId?: string | number;
    /** Reads the server's tool list into `auth.inventory` (see `ToolCall.loadTools`). */
    loadTools?: () => Promise<void>;
}

/** The call that a guard has decided, while its handler runs. */
interface DecidedCall {
    auth: LumoMcpAuth;
    tool: string;
    /** The arguments that the decision used. */
    arguments: unknown;
    rules: GuardOptions;
    decision: ToolCallDecision;
    /** The redemptions that `ensureJit()` started in the handler: each resolves to `undefined` or to the refusal. */
    pending: Promise<unknown>[];
}

const decidedCall = new AsyncLocalStorage<DecidedCall>();

/** The `tools/call` request that `secureTools()` saw before the SDK validated its arguments. */
const wireCall = new AsyncLocalStorage<{ name: unknown; arguments: unknown; id: unknown }>();

/**
 * The access checks for one call: tool pinning, the stop check, LumoAuth's
 * per-tool policy, the rules of {@link GuardOptions} and the approval of the
 * call, in the order of `authorizeToolCall`. Throws when the call is refused.
 *
 * Returns the decision, or `undefined` when an outer guard decided this call
 * already and only the rules of this guard were checked.
 */
export async function checkToolAccess(
    auth: LumoMcpAuth,
    tool: string,
    extraOrCtx: unknown,
    options: GuardOptions,
    context: ToolAccessContext = {},
): Promise<ToolCallDecision | undefined> {
    const info = getAuthInfo(extraOrCtx);
    const outer = decidedCall.getStore();
    if (outer && outer.auth === auth && outer.tool === tool) {
        // A guard() inside secureTools(): the outer guard decided this call
        // and redeemed its approvals. Only this guard's own rules are left,
        // and an approval that only this guard asks for.
        const local = info ? checkToolRules(tool, info.extra.caller, options) : undefined;
        if (local) throw refusalError(tool, local);
        if (info && options.jit) {
            await redeemInHandler(outer, info.extra.caller, normalizeAuthorizationDetails(options.jit));
        }
        return undefined;
    }
    const decision = await authorizeToolCall({
        auth,
        tool,
        info,
        arguments: context.arguments,
        requestId: context.requestId ?? requestIdOf(extraOrCtx),
        rules: options,
        loadTools: context.loadTools,
    });
    if (!decision.allowed) throw refusalError(tool, decision);
    return decision;
}

/** The class of a failure for the outcome report. Never the message. */
function failureClass(error: unknown): string {
    const name = typeof error === 'object' && error !== null ? (error as { name?: unknown }).name : undefined;
    return name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'exception';
}

// The SDK callbacks are `(args, extra)` or `(extra)`; the last argument is
// always the request context.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Handler = (...args: any[]) => unknown;

/** Wrap a tool handler with access checks. */
export function guardHandler<H extends Handler>(
    auth: LumoMcpAuth,
    tool: string,
    handler: H,
    options: GuardOptions = {},
    /** Reads the tool list of the handler's server; `secureTools()` passes it. */
    loadTools?: (extraOrCtx: unknown) => Promise<void>,
): H {
    auth.toolChecksInstalled = true;
    const existing = (handler as unknown as Record<symbol, GuardOptions | undefined>)[GUARD_OPTIONS_SYMBOL];
    const mergedOptions: GuardOptions = existing ? { ...existing, ...options } : options;
    const guarded = async (...args: unknown[]) => {
        const extra = args[args.length - 1];
        // The arguments as the client sent them, when secureTools() saw the
        // request. The SDK hands a handler its validated form, which can
        // differ (defaults, members that the schema does not name).
        const sent = wireCall.getStore();
        const wire = sent && sent.name === tool ? sent : undefined;
        const decision = await checkToolAccess(auth, tool, extra, mergedOptions, {
            arguments: wire ? wire.arguments : args.length > 1 ? args[0] : undefined,
            requestId: wire && (typeof wire.id === 'string' || typeof wire.id === 'number') ? wire.id : undefined,
            loadTools: loadTools ? () => loadTools(extra) : undefined,
        });
        // An outer guard decided this call: it also reports the outcome.
        if (!decision) return handler(...args);

        const call: DecidedCall = { auth, tool, arguments: decision.callArguments, rules: mergedOptions, decision, pending: [] };
        const started = performance.now();
        const elapsed = () => performance.now() - started;
        let result: unknown;
        try {
            result = await decidedCall.run(call, () => handler(...args));
        } catch (error) {
            // A refusal that the handler raised (ensureJit) means that the
            // tool did not do its work.
            const refusal = error instanceof ToolAccessDeniedError ? error : undefined;
            reportToolOutcome(
                auth,
                tool,
                decision,
                refusal ? { outcome: 'not_run', errorCode: refusal.reason ?? 'access_denied' } : { outcome: 'failed', durationMs: elapsed(), errorCode: failureClass(error) },
            );
            throw error;
        }
        const durationMs = elapsed();
        // An ensureJit() that the handler did not await: LumoAuth's answer
        // still counts, and the result is withheld when it was a refusal.
        const unconfirmed = (await Promise.all(call.pending)).find((entry) => entry !== undefined);
        if (unconfirmed !== undefined) {
            auth.noteOnce(
                `ensure-jit-not-awaited:${tool}`,
                'error',
                `The handler of the tool '${tool}' did not await ensureJit(), and LumoAuth then did not confirm the approval of a call. ` +
                    'The result was withheld, but the tool had run. Write "await ensureJit(…)" before the tool does its work.',
            );
            reportToolOutcome(auth, tool, decision, {
                outcome: 'failed',
                durationMs,
                errorCode: unconfirmed instanceof ToolAccessDeniedError && unconfirmed.reason ? unconfirmed.reason : 'exception',
            });
            throw unconfirmed;
        }
        const failed = typeof result === 'object' && result !== null && (result as { isError?: unknown }).isError === true;
        reportToolOutcome(auth, tool, decision, failed ? { outcome: 'failed', durationMs, errorCode: 'tool_error' } : { outcome: 'succeeded', durationMs });
        return result;
    };
    (guarded as unknown as Record<symbol, GuardOptions>)[GUARD_OPTIONS_SYMBOL] = mergedOptions;
    return guarded as unknown as H;
}

export interface SecureToolsOptions extends Omit<GuardOptions, 'scopes' | 'jit' | 'amount'> {
    /** Scopes per tool name. */
    scopes?: Record<string, string[]>;
    /**
     * Per tool name: the amount and the currency of a call, for an approval
     * that carries an amount, e.g.
     * `{ refund: (args) => ({ amount: args.amount, currency: args.currency }) }`.
     * See `ToolRules.amount`.
     */
    amount?: Record<string, AmountSource>;
    /** JIT / RAR `authorization_details` requirement per tool name, or a default for all tools. */
    jit?:
        | string
        | AuthorizationDetail
        | AuthorizationDetail[]
        | Record<string, string | AuthorizationDetail | AuthorizationDetail[]>;
    /**
     * Also filter `tools/list` responses so callers only see tools they are
     * permitted to run. Default `true`. Tool pinning hides unapproved tools
     * in the mode `enforce` whatever this option says.
     */
    filterList?: boolean;
    /**
     * When `true`, `tools/list` also hides tools whose `jit` requirement is not
     * yet present on the caller's token. Default `false` so agents can discover
     * the tool and trigger JIT step-up on `tools/call`.
     */
    hideJitUntilGranted?: boolean;
}

function resolveToolJit(
    jitOption: SecureToolsOptions['jit'],
    toolName: string,
): string | AuthorizationDetail | AuthorizationDetail[] | undefined {
    if (!jitOption) return undefined;
    if (typeof jitOption === 'string' || Array.isArray(jitOption)) return jitOption;
    if (typeof (jitOption as AuthorizationDetail).type === 'string') {
        return jitOption as AuthorizationDetail;
    }
    return (jitOption as Record<string, string | AuthorizationDetail | AuthorizationDetail[]>)[toolName];
}

type ListResult = { tools?: unknown[]; nextCursor?: unknown } | undefined;
type ListHandler = (request: unknown, extra: unknown) => Promise<unknown>;

/** The handler of a task tool (SDK v1, `experimental.tasks.registerToolTask`). */
interface TaskHandlerLike {
    createTask: Handler;
    getTask?: Handler;
    getTaskResult?: Handler;
}

interface SdkServerLike {
    registerTool?: (name: string, config: unknown, callback: Handler) => unknown;
    tool?: (name: string, ...rest: unknown[]) => unknown;
    setToolRequestHandlers?: () => void;
    _registeredTools?: Record<
        string,
        {
            handler?: Handler | TaskHandlerLike;
            update?: (updates: { callback: Handler | TaskHandlerLike }) => void;
        }
    >;
    server?: {
        setRequestHandler?: (...args: unknown[]) => unknown;
        _requestHandlers?: Map<string, ListHandler>;
        /** SDK v2: the codec of the negotiated protocol revision. */
        _negotiatedWireCodec?: () => { encodeResult?: (method: string, result: unknown) => unknown };
    };
}

/**
 * The tools of a `tools/list` result as a client receives them: what the
 * hash of a tool definition covers. SDK v2 changes a result on its way out
 * (for a client of the 2025 revisions it wraps an `outputSchema` whose root
 * is not an object), and JSON drops members that are `undefined`.
 */
function wireToolList(target: SdkServerLike, result: { tools: unknown[] }): unknown[] {
    let tools: unknown = result.tools;
    try {
        const codec = target.server?._negotiatedWireCodec?.();
        if (codec && typeof codec.encodeResult === 'function') {
            const encoded = codec.encodeResult('tools/list', result) as { tools?: unknown } | undefined;
            if (Array.isArray(encoded?.tools) && encoded.tools.length === result.tools.length) tools = encoded.tools;
        }
    } catch {
        tools = result.tools;
    }
    try {
        const wire: unknown = JSON.parse(JSON.stringify(tools));
        if (Array.isArray(wire) && wire.length === result.tools.length) return wire;
    } catch {
        // A definition that JSON cannot carry has no hash either.
    }
    return result.tools;
}

/**
 * Guard every tool on `server` (`registerTool` and the older `tool()` of SDK v1,
 * plus any tools already registered before `secureServerTools` was called) and
 * filter `tools/list` responses so unauthorized tools are hidden.
 *
 * With a server key, this is also the line that pins the tools: every
 * definition is hashed as a client receives it, the list is reported to
 * LumoAuth, and in the mode `enforce` a tool that is not approved is left
 * out of `tools/list` and its calls are refused.
 *
 * A callback that `tool.update()` replaces, a renamed tool and a task tool
 * are guarded too: each `tools/call` makes sure of it before the tool runs.
 * For a task tool the check is made when the task is created, and the
 * outcome report says what became of that step.
 */
export function secureServerTools<S extends object>(auth: LumoMcpAuth, server: S, options: SecureToolsOptions = {}): S {
    const target = server as SdkServerLike;
    if (typeof target.registerTool !== 'function') {
        throw new LumoAuthConfigError(
            'auth.secureTools() takes the McpServer of the MCP SDK. It cannot guard the tools of a low-level Server. For such a server, ' +
                'leave auth.secureTools() out: auth.protect() and auth.gate() then check each tool call, with a server key ' +
                '(LUMOAUTH_MCP_SERVER_KEY). Or wrap the work of each tool with auth.guard().',
        );
    }
    auth.toolChecksInstalled = true;

    const toolOptionsMap = new Map<string, GuardOptions>();

    const guardOptions = (name: string, cb?: Handler): GuardOptions => {
        const attached = cb
            ? (cb as unknown as Record<symbol, GuardOptions | undefined>)[GUARD_OPTIONS_SYMBOL]
            : undefined;
        const combined: GuardOptions = {
            ...options,
            ...attached,
            scopes: options.scopes?.[name] ?? attached?.scopes,
            jit: resolveToolJit(options.jit, name) ?? attached?.jit,
            amount: (options.amount && Object.prototype.hasOwnProperty.call(options.amount, name) ? options.amount[name] : undefined) ?? attached?.amount,
        };
        toolOptionsMap.set(name, combined);
        return combined;
    };

    // What was put in place of each tool's handler, so that a handler that
    // is not ours, or is ours for another name, is seen when a call arrives.
    type ToolEntry = NonNullable<SdkServerLike['_registeredTools']>[string];
    const secured = new WeakMap<object, { name: string; raw: Handler | TaskHandlerLike; guarded: Handler | TaskHandlerLike }>();
    const guardAny = (name: string, raw: Handler | TaskHandlerLike): Handler | TaskHandlerLike => {
        if (typeof raw === 'function') return guardHandler(auth, name, raw, guardOptions(name, raw), loadTools);
        return {
            createTask: guardHandler(auth, name, raw.createTask.bind(raw), guardOptions(name, raw.createTask), loadTools),
            getTask: raw.getTask?.bind(raw),
            getTaskResult: raw.getTaskResult?.bind(raw),
        };
    };
    const secureEntry = (name: string, entry: ToolEntry): void => {
        const known = secured.get(entry);
        const current = entry.handler;
        if (known && known.guarded === current && known.name === name) return;
        const raw = known && known.guarded === current ? known.raw : current;
        const guardable = typeof raw === 'function' || (typeof raw === 'object' && raw !== null && typeof raw.createTask === 'function');
        if (!guardable) throw new LumoAuthConfigError(`auth.secureTools() cannot guard the tool '${name}': its handler has an unknown form.`);
        const guarded = guardAny(name, raw);
        if (typeof entry.update === 'function') entry.update({ callback: guarded });
        else entry.handler = guarded;
        secured.set(entry, { name, raw, guarded });
    };

    let originalList: ListHandler | undefined;
    const ensureListFilterInstalled = () => {
        if (originalList) return;
        const handlers = target.server?._requestHandlers;
        if (!handlers) return;
        let found = handlers.get('tools/list');
        if (!found && typeof target.setToolRequestHandlers === 'function') {
            try {
                target.setToolRequestHandlers();
                found = handlers.get('tools/list');
            } catch {
                // Will retry on first tool registration
            }
        }
        if (!found) return;
        const listTools = found;
        originalList = listTools;

        // Keep each tools/call as the client sent it while its handler runs:
        // the digest of a call that needs an approval is computed over the
        // arguments that were sent, not over the form that the SDK validated.
        const callTool = handlers.get('tools/call');
        if (callTool) {
            const guardedCall: ListHandler = async (request: unknown, extra: unknown) => {
                const { id, params } = (request ?? {}) as { id?: unknown; params?: { name?: unknown; arguments?: unknown } | null };
                const tools = target._registeredTools;
                if (typeof params?.name === 'string' && tools && Object.prototype.hasOwnProperty.call(tools, params.name)) {
                    secureEntry(params.name, tools[params.name]);
                }
                return wireCall.run({ name: params?.name, arguments: params?.arguments, id }, () => callTool(request, extra));
            };
            handlers.set('tools/call', guardedCall);
            // From here on no tool of this server runs unchecked, so
            // protect() leaves the decision to this handler.
            auth.allToolsSecured = true;
            const low = target.server;
            const setHandler = low?.setRequestHandler;
            if (low && typeof setHandler === 'function') {
                low.setRequestHandler = (...args: unknown[]) => {
                    const result = setHandler.apply(low, args);
                    if (handlers.get('tools/call') !== guardedCall) {
                        handlers.set('tools/call', guardedCall);
                        throw new LumoAuthConfigError(
                            'auth.secureTools() guards the tools of this McpServer, so its tools/call handler cannot be replaced. Register the tool with registerTool().',
                        );
                    }
                    return result;
                };
            }
        }

        handlers.set('tools/list', async (request: unknown, extra: unknown) => {
            const result = (await listTools(request, extra)) as ListResult;
            if (!result || !Array.isArray(result.tools)) return result;
            const tools = result.tools;
            const wire = wireToolList(target, { tools });
            const cursor = (request as { params?: { cursor?: unknown } } | undefined)?.params?.cursor;
            const complete = result.nextCursor === undefined && cursor === undefined;
            const info = getAuthInfo(extra);

            let shown: unknown[];
            if (options.filterList === false) {
                // Only tool pinning applies: it hides unapproved tools in the mode `enforce`.
                shown = auth.inventory.screen(wire, { complete });
                if (auth.runtime && !auth.runtime.config) shown = [];
            } else {
                shown = await filterToolList({
                    auth,
                    info,
                    tools: wire,
                    complete,
                    rulesFor: (name) => toolOptionsMap.get(name) ?? guardOptions(name),
                    allowUnauthenticated: options.allowUnauthenticated,
                    hideJitUntilGranted: options.hideJitUntilGranted,
                });
            }
            if (shown.length === tools.length) return result;
            // The SDK sends its own objects: keep those whose wire form passed.
            const kept = new Set(shown);
            return { ...result, tools: tools.filter((_, index) => kept.has(wire[index])) };
        });
    };

    /** Read this server's tool list into the inventory, for a call that arrives before any list. */
    const loadTools = async (extra: unknown): Promise<void> => {
        ensureListFilterInstalled();
        if (!originalList) return;
        const meta = (extra as { mcpReq?: { _meta?: unknown } } | undefined)?.mcpReq?._meta;
        const request = {
            jsonrpc: '2.0',
            id: 'lumoauth-inventory',
            method: 'tools/list',
            params: meta === undefined ? {} : { _meta: meta },
        };
        const result = (await originalList(request, extra)) as ListResult;
        if (result && Array.isArray(result.tools)) {
            auth.inventory.observe(wireToolList(target, { tools: result.tools }), { complete: result.nextCursor === undefined });
        }
    };

    // Wrap any tools that were already registered before secureServerTools() was called
    if (target._registeredTools && typeof target._registeredTools === 'object') {
        for (const [name, entry] of Object.entries(target._registeredTools)) {
            if (entry) secureEntry(name, entry);
        }
    }

    ensureListFilterInstalled();

    const remember = (name: string, raw: Handler, guarded: Handler, entry: unknown) => {
        if (typeof entry === 'object' && entry !== null) secured.set(entry, { name, raw, guarded });
    };
    const register = target.registerTool.bind(server);
    target.registerTool = (name, config, callback) => {
        const guarded = guardHandler(auth, name, callback, guardOptions(name, callback), loadTools);
        const res = register(name, config, guarded);
        remember(name, callback, guarded, res);
        ensureListFilterInstalled();
        return res;
    };
    if (typeof target.tool === 'function') {
        const legacy = target.tool.bind(server);
        target.tool = (name: string, ...rest: unknown[]) => {
            const callback = rest.pop();
            if (typeof callback !== 'function') return legacy(name, ...rest, callback);
            const guarded = guardHandler(auth, name, callback as Handler, guardOptions(name, callback as Handler), loadTools);
            const res = legacy(name, ...rest, guarded);
            remember(name, callback as Handler, guarded, res);
            ensureListFilterInstalled();
            return res;
        };
    }
    return server;
}

/**
 * An SDK v2 `scopeChallenge` with LumoAuth's wildcard rule: the SDK answers
 * `403 insufficient_scope` naming `scopes`, so the client can step up.
 */
export function lumoScopeChallenge(...scopes: [string, ...string[]]) {
    return ({ authInfo }: { authInfo?: { scopes: string[] } }) => {
        if (!authInfo) return undefined; // the authentication gate answers first
        return missingScopes(scopes, authInfo.scopes).length > 0 ? { scopes } : undefined;
    };
}
