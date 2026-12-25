import { createHash } from 'node:crypto';
import type { AuthorizationDetail } from './details';
import { ToolInventory, type ToolReport, type ToolReportAnswer } from './inventory';
import { SERVER_KEY_HINT, type ServerKey } from './server-key';

/**
 * What the package asks LumoAuth as the MCP server, with the server key
 * (`LUMOAUTH_MCP_SERVER_KEY`):
 *
 * - `GET  …/runtime/config`        the registration, the checks and the tool approvals
 * - `POST …/runtime/tools`         the tool inventory (see ./inventory)
 * - `POST …/runtime/token-status`  whether a caller's token is still active (the stop check)
 * - `POST …/runtime/events`        counts of refused requests and the outcomes of tool calls
 * - `POST …/tools/authorize`       per-tool decisions, one tool or a list
 *
 * Every request carries a new assertion signed with the server key, never
 * the key. A caller's token goes to `runtime/token-status` and nowhere else.
 * A request that an incoming MCP request causes carries that request's
 * `traceparent`; the background calls (configuration, tool report, events)
 * carry none.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export type Logger = (level: LogLevel, message: string) => void;

export const defaultLogger: Logger = (level, message) => {
    const write = level === 'error' ? console.error : level === 'warn' ? console.warn : level === 'debug' ? console.debug : console.info;
    write(`[lumoauth] ${message}`);
};

/**
 * The kind of a tool, as LumoAuth sorts it (the tiers of the LumoAuth Guard).
 * `execute` is also the kind of a tool that LumoAuth does not recognise.
 */
export type ToolTier = 'read' | 'write' | 'execute' | 'external' | 'destructive' | 'admin';
export type ToolEffect = 'everyone' | 'grant' | 'ask' | 'block';

export interface RuntimeToolConfig {
    name: string;
    /** The hash of the approved definition; `null`: never approved. */
    approvedHash: string | null;
    /** LumoAuth's kind of the tool. `undefined`: LumoAuth sent none. A kind that this release does not know is `execute`. */
    tier?: ToolTier;
    /** What the per-tool policy says for this tool, when the policy is on. */
    effect?: ToolEffect;
    /** The approval that an agent needs for a tool with the effect `ask`. */
    approval?: AuthorizationDetail;
}

/** `GET runtime/config`, as the package uses it. */
export interface RuntimeConfig {
    serverId?: string;
    /** `active`, `inactive` or `suspended`. */
    status: string;
    resource?: string;
    requireDpop?: boolean;
    scopesSupported?: string[];
    tokenLifetime?: number;
    /** Seconds. Upper bounds: the package's own options may be lower. */
    checks: { strictTtl: number; relaxedTtl: number; refreshInterval: number };
    toolPolicy: { enabled: boolean; rules: Record<string, ToolEffect> };
    toolPinning: { mode: 'enforce' | 'record'; baselineAt: string | null };
    tools: Map<string, RuntimeToolConfig>;
    reviewUrl?: string;
}

export const DEFAULT_CHECKS = { strictTtl: 5, relaxedTtl: 60, refreshInterval: 60 } as const;
export const DEFAULT_OUTAGE_GRACE = 30;

/** Milliseconds to wait for an answer of LumoAuth. */
const TIMEOUT_MS = 3000;
/** After a call that failed, the next token check is not tried for this long. */
const OUTAGE_RETRY_MS = 5000;
const TOKEN_CACHE_SIZE = 10_000;
const BATCH_SIZE = 200;

export type RuntimeFailure =
    /** Network error, timeout, HTTP 5xx or 429. */
    | 'unreachable'
    /** HTTP 401: LumoAuth does not accept the assertion. */
    | 'key_refused'
    /** HTTP 404: LumoAuth has no such MCP server. */
    | 'not_found'
    /** Another answer that the package cannot use. */
    | 'rejected';

export class RuntimeCallError extends Error {
    constructor(
        public readonly kind: RuntimeFailure,
        message: string,
        public readonly status?: number,
        /** Seconds, from `Retry-After`. */
        public readonly retryAfter?: number,
        /** LumoAuth's own sentence about the refusal, when it must be shown as it is (the clock of this machine). */
        public readonly description?: string,
    ) {
        super(message);
        this.name = 'RuntimeCallError';
    }
}

export type CheckLevel = 'strict' | 'relaxed';
export type TokenStatus = 'active' | 'inactive' | 'unreachable';

export type RefusalReason =
    | 'missing_token'
    | 'invalid_token'
    | 'token_inactive'
    | 'insufficient_scope'
    | 'tool_not_approved'
    | 'tool_not_granted'
    | 'tool_blocked'
    | 'approval_required'
    | 'lumoauth_unreachable'
    /** A limit rule of LumoAuth refused the call. */
    | 'limit_exceeded'
    /** LumoAuth did not confirm the approval of the call (see `redeemGrant`). */
    | 'approval_not_redeemed';

export interface PolicySubject {
    type: 'user' | 'agent';
    id: string;
}

/** One question of the single form of `tools/authorize`. */
export interface PolicyQuestion {
    subject: PolicySubject;
    tool: string;
    /** The package found a person's approval for this call in the caller's token (a tool with the rule `ask`). */
    approval?: 'verified';
    /** The user for whom the agent of `subject` acts: the `sub` of a delegated token. */
    onBehalfOf?: string;
    /** The agent that acts for the user of `subject`, when the question is about the user only. */
    actor?: PolicySubject;
}

export interface PolicyAnswer {
    allowed: boolean;
    reason?: string;
    /** Seconds for which an allowed answer may be used again. `0`: ask for every call. `undefined`: LumoAuth did not say. */
    maxAge?: number;
    /** `Lumo-Action-Id` of an allowed answer: the record that an outcome report names. */
    actionId?: string;
    /** With the reason `limit_exceeded`: LumoAuth's sentence for the caller. */
    message?: string;
    /** With the reason `limit_exceeded`: seconds until the limit's window ends. */
    retryAfter?: number;
    /** With the reason `limit_exceeded`: the rule that refused the call. */
    limitId?: string;
}

const ACTION_ID = /^act_[0-9a-f]{24}$/;

/** LumoAuth's text for people, on one line and bounded. */
export function plainText(value: unknown, limit = 400): string | undefined {
    if (typeof value !== 'string') return undefined;
    // eslint-disable-next-line no-control-regex
    const text = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
    return text === '' ? undefined : text.slice(0, limit);
}

/** What a refusal by a limit rule carries, from a `tools/authorize` or a redeem answer. */
export function limitRefusal(body: Record<string, unknown>, header: string | null): Pick<PolicyAnswer, 'message' | 'retryAfter' | 'limitId'> {
    const seconds = typeof body.retry_after === 'number' ? body.retry_after : header !== null && header.trim() !== '' ? Number(header) : Number.NaN;
    const limit = isRecord(body.limit) ? body.limit : {};
    return {
        message: plainText(body.message) ?? plainText(body.error_description),
        retryAfter: Number.isFinite(seconds) && seconds >= 0 ? Math.ceil(seconds) : undefined,
        limitId: typeof limit.limit_id === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(limit.limit_id) ? limit.limit_id : undefined,
    };
}

export interface RuntimeOptions {
    /** `{issuer}/mcp/servers/{serverId}`. */
    base: string;
    serverId: string;
    /** The organization issuer: the audience of the assertion. */
    issuer: string;
    key: ServerKey;
    fetch: typeof globalThis.fetch;
    /** Milliseconds since the epoch. */
    now: () => number;
    log: Logger;
    inventory: ToolInventory;
    stopChecks: boolean;
    /** Seconds. */
    outageGrace: number;
    strictTtl?: number;
    relaxedTtl?: number;
    clientInfo: { name: string; version: string };
    /** Send the outcome of each decided tool call to LumoAuth. Default `true`. */
    reportOutcomes?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function seconds(value: unknown, fallback: number, minimum = 0): number {
    return typeof value === 'number' && Number.isFinite(value) && value >= minimum ? value : fallback;
}

const EFFECTS: readonly ToolEffect[] = ['everyone', 'grant', 'ask', 'block'];
const TIERS: readonly ToolTier[] = ['read', 'write', 'execute', 'external', 'destructive', 'admin'];

/** Read a `runtime/config` answer. Throws for a document without a `status`. */
export function parseRuntimeConfig(document: unknown): RuntimeConfig {
    if (!isRecord(document) || typeof document.status !== 'string') {
        throw new RuntimeCallError('rejected', 'LumoAuth sent a runtime configuration without a status.');
    }
    const checks = isRecord(document.checks) ? document.checks : {};
    const policy = isRecord(document.tool_policy) ? document.tool_policy : {};
    const pinning = isRecord(document.tool_pinning) ? document.tool_pinning : {};
    const rules: Record<string, ToolEffect> = {};
    if (isRecord(policy.rules)) {
        for (const [tier, effect] of Object.entries(policy.rules)) {
            if (EFFECTS.includes(effect as ToolEffect)) rules[tier] = effect as ToolEffect;
        }
    }
    const tools = new Map<string, RuntimeToolConfig>();
    for (const item of Array.isArray(document.tools) ? document.tools : []) {
        if (!isRecord(item) || typeof item.name !== 'string' || item.name === '') continue;
        const approval = isRecord(item.approval) && typeof item.approval.type === 'string' ? (item.approval as AuthorizationDetail) : undefined;
        tools.set(item.name, {
            name: item.name,
            approvedHash: typeof item.approved_hash === 'string' && item.approved_hash !== '' ? item.approved_hash : null,
            // A kind that this release does not know is read as `execute`, the kind of a tool that is not
            // recognised. It is never read as "no kind": only `read` and no kind allow the relaxed stop check.
            tier: item.tier === undefined ? undefined : TIERS.includes(item.tier as ToolTier) ? (item.tier as ToolTier) : 'execute',
            // A value that this release does not know is read as `grant`: ask LumoAuth, deny by default.
            effect: item.effect === undefined ? undefined : EFFECTS.includes(item.effect as ToolEffect) ? (item.effect as ToolEffect) : 'grant',
            approval,
        });
    }
    return {
        serverId: typeof document.server_id === 'string' ? document.server_id : undefined,
        status: document.status,
        resource: typeof document.resource === 'string' ? document.resource : undefined,
        requireDpop: typeof document.require_dpop === 'boolean' ? document.require_dpop : undefined,
        scopesSupported: Array.isArray(document.scopes_supported)
            ? document.scopes_supported.filter((scope): scope is string => typeof scope === 'string' && scope !== '')
            : undefined,
        tokenLifetime: typeof document.token_lifetime === 'number' ? document.token_lifetime : undefined,
        checks: {
            strictTtl: seconds(checks.strict_ttl, DEFAULT_CHECKS.strictTtl),
            relaxedTtl: seconds(checks.relaxed_ttl, DEFAULT_CHECKS.relaxedTtl),
            refreshInterval: seconds(checks.refresh_interval, DEFAULT_CHECKS.refreshInterval, 5),
        },
        toolPolicy: { enabled: policy.enabled === true, rules },
        // Any value but `record` is read as `enforce`.
        toolPinning: {
            mode: pinning.mode === 'record' ? 'record' : 'enforce',
            baselineAt: typeof pinning.baseline_at === 'string' && pinning.baseline_at !== '' ? pinning.baseline_at : null,
        },
        tools,
        reviewUrl: typeof document.review_url === 'string' ? document.review_url : undefined,
    };
}

interface TokenEntry {
    /** When LumoAuth last said that the token is active (ms), or 0. */
    positiveAt: number;
    /** LumoAuth said that the token is not active; kept until this time (ms). */
    inactiveUntil?: number;
}

export class LumoRuntime {
    readonly kid: string;
    readonly stopChecks: boolean;
    readonly outageGrace: number;
    readonly inventory: ToolInventory;
    readonly events: RuntimeEvents;
    /** `true` when the outcome of each decided tool call is sent to LumoAuth. */
    readonly reportOutcomes: boolean;
    /** The last configuration that LumoAuth sent, if any. */
    config: RuntimeConfig | undefined;
    /** Why the last read of the configuration failed, if it did. */
    configFailure: RuntimeFailure | undefined;
    /** LumoAuth's sentence about that failure, when it is about the clock of this machine and not about the key. */
    configFailureDescription: string | undefined;

    private readonly options: RuntimeOptions;
    private readonly tokens = new Map<string, TokenEntry>();
    private readonly pendingChecks = new Map<string, Promise<TokenStatus>>();
    private unreachableUntil = 0;
    private outageLogged = false;

    constructor(options: RuntimeOptions) {
        this.options = options;
        this.kid = options.key.kid;
        this.stopChecks = options.stopChecks;
        this.outageGrace = options.outageGrace;
        this.inventory = options.inventory;
        this.inventory.attach({
            send: async (report) => {
                const answer = await this.reportTools(report);
                // LumoAuth now has these tools: read their kinds and rules at
                // once, so that the first list after a report is decided on
                // what LumoAuth holds now.
                await this.loadConfig().catch(() => undefined);
                return answer;
            },
            clientInfo: options.clientInfo,
        });
        this.reportOutcomes = options.reportOutcomes ?? true;
        this.events = new RuntimeEvents((events) => this.sendEvents(events), options.now, options.log);
    }

    /** Seconds that a positive answer is used again, per level. */
    get ttl(): { strict: number; relaxed: number } {
        const checks = this.config?.checks ?? DEFAULT_CHECKS;
        return {
            strict: Math.min(this.options.strictTtl ?? checks.strictTtl, checks.strictTtl),
            relaxed: Math.min(this.options.relaxedTtl ?? checks.relaxedTtl, checks.relaxedTtl),
        };
    }

    /** Seconds between two reads of the configuration. */
    get refreshInterval(): number {
        return (this.config?.checks ?? DEFAULT_CHECKS).refreshInterval;
    }

    // ── HTTP ──────────────────────────────────────────────────────────

    private async call(
        method: 'GET' | 'POST',
        path: string,
        body?: unknown,
        traceparent?: string,
    ): Promise<{ status: number; body: unknown; headers: Headers }> {
        const { base, serverId, issuer, key, now } = this.options;
        const headers: Record<string, string> = {
            Accept: 'application/json',
            // A new assertion for every request, also for one that is tried
            // again: LumoAuth takes an assertion once where a request
            // changes something.
            Authorization: `Bearer ${key.assertion(serverId, issuer, Math.floor(now() / 1000))}`,
        };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (traceparent) headers.traceparent = traceparent;
        let response: Response;
        try {
            response = await this.options.fetch(`${base}${path}`, {
                method,
                headers,
                body: body === undefined ? undefined : JSON.stringify(body),
                // An answer that sends the request elsewhere is not followed:
                // the assertion and a caller's token stay at LumoAuth.
                redirect: 'error',
                signal: AbortSignal.timeout(TIMEOUT_MS),
            });
        } catch (error) {
            const cause = (error as { cause?: { code?: unknown } }).cause;
            const detail = typeof cause?.code === 'string' ? cause.code : (error as Error).name;
            throw new RuntimeCallError('unreachable', `LumoAuth cannot be reached at ${base} (${detail}).`);
        }
        const answer: unknown = await response.json().catch(() => undefined);
        if (response.status === 401) {
            const refusal = isRecord(answer) ? answer : {};
            const description = plainText(refusal.error_description);
            if (refusal.error === 'assertion_used') {
                // The key is good; this request reached LumoAuth twice.
                throw new RuntimeCallError('rejected', `LumoAuth answered that the assertion of ${path} was used before.`, 401);
            }
            // The signature is good and the times are not: the key is not the
            // problem, so LumoAuth's sentence is shown as it is.
            if (description && /clock/i.test(description)) {
                throw new RuntimeCallError(
                    'key_refused',
                    `LumoAuth does not accept the assertion of the server key (key id ${this.kid}): ${description}`,
                    401,
                    undefined,
                    description,
                );
            }
            throw new RuntimeCallError('key_refused', `LumoAuth does not accept the server key (key id ${this.kid}). ${SERVER_KEY_HINT}`, 401);
        }
        if (response.status === 404) {
            throw new RuntimeCallError('not_found', `LumoAuth has no MCP server '${serverId}' at ${issuer}.`, 404);
        }
        if (response.status === 429 || response.status >= 500) {
            const retryAfter = Number(response.headers.get('retry-after'));
            throw new RuntimeCallError(
                'unreachable',
                `LumoAuth answered HTTP ${response.status} for ${path}.`,
                response.status,
                Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
            );
        }
        return { status: response.status, body: answer, headers: response.headers };
    }

    // ── Configuration ─────────────────────────────────────────────────

    /** Read `runtime/config` and keep it. Throws {@link RuntimeCallError}; the last good configuration stays. */
    async loadConfig(): Promise<RuntimeConfig> {
        try {
            const { status, body } = await this.call('GET', '/runtime/config');
            if (status !== 200) throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /runtime/config.`, status);
            const config = parseRuntimeConfig(body);
            this.config = config;
            this.configFailure = undefined;
            this.configFailureDescription = undefined;
            this.inventory.applyConfig(config);
            return config;
        } catch (error) {
            this.configFailure = error instanceof RuntimeCallError ? error.kind : 'rejected';
            this.configFailureDescription = error instanceof RuntimeCallError ? error.description : undefined;
            throw error;
        }
    }

    // ── Stop check ────────────────────────────────────────────────────

    /**
     * Whether the caller's token is still active at LumoAuth.
     *
     * A positive answer is used again for the level's time: 5 seconds for
     * `strict`, 60 seconds for `relaxed`. A negative answer is kept until the
     * token expires. When LumoAuth cannot be reached, `relaxed` passes on the
     * local verification, and `strict` passes only while the last positive
     * answer for this token is at most `outageGrace` seconds old.
     *
     * @param expiresAt The token's `exp`, seconds since the epoch.
     * @param traceparent The trace context of the request that causes the check.
     */
    async confirmToken(token: string, expiresAt: number, level: CheckLevel, traceparent?: string): Promise<TokenStatus> {
        if (!this.stopChecks) return 'active';
        const key = createHash('sha256').update(token, 'utf8').digest('hex');
        const now = this.options.now();
        const entry = this.touch(key);
        if (entry?.inactiveUntil !== undefined) {
            if (now < entry.inactiveUntil) return 'inactive';
            this.tokens.delete(key);
        } else if (entry && entry.positiveAt > 0) {
            const ttl = (level === 'strict' ? this.ttl.strict : this.ttl.relaxed) * 1000;
            if (now - entry.positiveAt < ttl) return 'active';
        }

        let status: TokenStatus;
        if (now < this.unreachableUntil) {
            status = 'unreachable';
        } else {
            let pending = this.pendingChecks.get(key);
            if (!pending) {
                pending = this.askTokenStatus(key, token, expiresAt, traceparent).finally(() => this.pendingChecks.delete(key));
                this.pendingChecks.set(key, pending);
            }
            status = await pending;
        }
        if (status !== 'unreachable') return status;

        if (level === 'relaxed') return 'active';
        const last = this.tokens.get(key);
        const grace = this.outageGrace * 1000;
        return last && last.positiveAt > 0 && this.options.now() - last.positiveAt <= grace ? 'active' : 'unreachable';
    }

    private touch(key: string): TokenEntry | undefined {
        const entry = this.tokens.get(key);
        if (entry) {
            // Most recently used last: the first key is the one to drop.
            this.tokens.delete(key);
            this.tokens.set(key, entry);
        }
        return entry;
    }

    private remember(key: string, change: (entry: TokenEntry) => void): void {
        const entry = this.tokens.get(key) ?? { positiveAt: 0 };
        change(entry);
        this.tokens.delete(key);
        this.tokens.set(key, entry);
        while (this.tokens.size > TOKEN_CACHE_SIZE) {
            const oldest = this.tokens.keys().next().value;
            if (oldest === undefined) break;
            this.tokens.delete(oldest);
        }
    }

    private async askTokenStatus(key: string, token: string, expiresAt: number, traceparent?: string): Promise<TokenStatus> {
        let answer: unknown;
        try {
            const { status, body } = await this.call('POST', '/runtime/token-status', { token }, traceparent);
            if (status !== 200 || !isRecord(body) || typeof body.active !== 'boolean') {
                throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /runtime/token-status.`, status);
            }
            answer = body;
        } catch (error) {
            this.unreachableUntil = this.options.now() + OUTAGE_RETRY_MS;
            const refused = error instanceof RuntimeCallError && error.kind === 'key_refused';
            // The read of the configuration already said that the key is refused.
            if (refused && this.configFailure === 'key_refused') this.outageLogged = true;
            if (!this.outageLogged) {
                this.outageLogged = true;
                this.options.log(
                    error instanceof RuntimeCallError && error.kind === 'key_refused' ? 'error' : 'warn',
                    `${(error as Error).message} Tokens cannot be confirmed: state-changing tool calls are refused ` +
                        `after ${this.outageGrace} s, other requests pass on the local check of the token.`,
                );
            }
            return 'unreachable';
        }
        if (this.outageLogged) {
            this.outageLogged = false;
            this.options.log('info', 'LumoAuth answers again: tokens are confirmed as before.');
        }
        const now = this.options.now();
        const { active, reason } = answer as { active: boolean; reason?: unknown };
        if (active) {
            this.remember(key, (entry) => {
                entry.positiveAt = now;
                entry.inactiveUntil = undefined;
            });
            return 'active';
        }
        // A negative answer is final for the token. The one exception is a
        // switched-off MCP server: the token works again when the server does.
        const until = reason === 'server_inactive' ? now + this.ttl.strict * 1000 : Math.max(now, expiresAt * 1000) + 60_000;
        this.remember(key, (entry) => {
            entry.positiveAt = 0;
            entry.inactiveUntil = until;
        });
        return 'inactive';
    }

    // ── Per-tool decisions ────────────────────────────────────────────

    /**
     * One decision (the single form). LumoAuth writes an audit entry for it
     * and counts the call against its limit rules, so the answer is for one
     * call unless `maxAge` says otherwise. Throws {@link RuntimeCallError}.
     */
    async authorize(question: PolicyQuestion, traceparent?: string): Promise<PolicyAnswer> {
        const request: Record<string, unknown> = { subject: question.subject, tool: question.tool };
        if (question.approval) request.approval = question.approval;
        if (question.onBehalfOf) request.on_behalf_of = question.onBehalfOf;
        if (question.actor) request.actor = question.actor;
        const { status, body, headers } = await this.call('POST', '/tools/authorize', request, traceparent);
        if ((status !== 200 && status !== 403) || !isRecord(body) || typeof body.allowed !== 'boolean' || body.allowed !== (status === 200)) {
            throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /tools/authorize.`, status);
        }
        const reason = typeof body.reason === 'string' ? body.reason : undefined;
        if (!body.allowed) {
            return { allowed: false, reason, ...(reason === 'limit_exceeded' ? limitRefusal(body, headers.get('retry-after')) : {}) };
        }
        const actionId = headers.get('lumo-action-id')?.trim();
        return {
            allowed: true,
            reason,
            maxAge: typeof body.max_age === 'number' && Number.isFinite(body.max_age) && body.max_age >= 0 ? body.max_age : undefined,
            actionId: actionId && ACTION_ID.test(actionId) ? actionId : undefined,
        };
    }

    /** Decisions for a list of tools (list filtering; no audit entries). A tool without an answer is not allowed. */
    async authorizeBatch(subject: PolicySubject, tools: string[], traceparent?: string): Promise<Map<string, PolicyAnswer>> {
        const answers = new Map<string, PolicyAnswer>();
        for (let i = 0; i < tools.length; i += BATCH_SIZE) {
            const names = tools.slice(i, i + BATCH_SIZE);
            const { status, body } = await this.call('POST', '/tools/authorize', { subject, tools: names }, traceparent);
            if (status !== 200 || !isRecord(body) || !isRecord(body.decisions)) {
                throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /tools/authorize.`, status);
            }
            for (const name of names) {
                const decision = body.decisions[name];
                answers.set(name, {
                    allowed: isRecord(decision) && decision.allowed === true,
                    reason: isRecord(decision) && typeof decision.reason === 'string' ? decision.reason : undefined,
                });
            }
        }
        return answers;
    }

    // ── Inventory and events ──────────────────────────────────────────

    private async reportTools(report: ToolReport): Promise<ToolReportAnswer> {
        const { status, body } = await this.call('POST', '/runtime/tools', report);
        if (status !== 200 || !isRecord(body)) {
            throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /runtime/tools.`, status);
        }
        return body as ToolReportAnswer;
    }

    private async sendEvents(events: RuntimeEvent[]): Promise<void> {
        const { status } = await this.call('POST', '/runtime/events', { events });
        if (status < 200 || status >= 300) {
            throw new RuntimeCallError('rejected', `LumoAuth answered HTTP ${status} for /runtime/events.`, status);
        }
    }

    /**
     * Count a refused request for LumoAuth's audit log. Never waits and never
     * fails. No caller data is sent: only the reason, a count and the tool
     * name when LumoAuth or the tool list knows that name.
     */
    recordRefusal(reason: RefusalReason, tool?: string): void {
        const known = tool !== undefined && tool.length <= 128 && (this.inventory.knows(tool) || this.config?.tools.has(tool) === true);
        this.events.record(reason, known ? tool : undefined);
    }

    /**
     * Queue the outcome of a tool call that LumoAuth allowed, for the record
     * `actionId` of that decision. Never waits and never fails. Only these
     * members are sent: no arguments, no results and no error messages.
     */
    recordOutcome(outcome: {
        actionId: string | undefined;
        tool: string;
        outcome: ToolOutcome;
        /** Milliseconds that the tool ran. Left out for `not_run`. */
        durationMs?: number;
        /** A short class of the failure, or the refusal reason of a call that did not run. */
        errorCode?: string;
        traceparent?: string;
    }): void {
        if (!this.reportOutcomes || !outcome.actionId || !ACTION_ID.test(outcome.actionId)) return;
        if (outcome.tool === '' || outcome.tool.length > 128) return;
        const event: ToolOutcomeEvent = { type: 'tool_outcome', action_id: outcome.actionId, tool: outcome.tool, outcome: outcome.outcome };
        const duration = outcome.durationMs;
        if (outcome.outcome !== 'not_run' && typeof duration === 'number' && Number.isFinite(duration) && duration >= 0) {
            event.duration_ms = Math.min(Math.round(duration), MAX_DURATION_MS);
        }
        if (outcome.outcome !== 'succeeded' && outcome.errorCode && ERROR_CODE.test(outcome.errorCode)) event.error_code = outcome.errorCode;
        if (outcome.traceparent) event.traceparent = outcome.traceparent;
        this.events.outcome(event);
    }

    /** Wait for the calls that run in the background (tests, shutdown). */
    async settled(): Promise<void> {
        await Promise.all([this.inventory.settled(), this.events.settled()]);
    }

    /** Stop the timers and send what still waits (outcome reports, refusal counts). The promise resolves when that is done. */
    close(): Promise<void> {
        this.inventory.close();
        return this.events.close();
    }
}

export interface RefusalEvent {
    type: 'request_refused';
    reason: RefusalReason;
    tool?: string;
    count: number;
}

export type ToolOutcome = 'succeeded' | 'failed' | 'not_run';

/** The outcome of one tool call that LumoAuth allowed. These are all the members that the package sends. */
export interface ToolOutcomeEvent {
    type: 'tool_outcome';
    action_id: string;
    tool: string;
    outcome: ToolOutcome;
    duration_ms?: number;
    error_code?: string;
    traceparent?: string;
}

export type RuntimeEvent = RefusalEvent | ToolOutcomeEvent;

const ERROR_CODE = /^[A-Za-z0-9_.:-]{1,64}$/;
const MAX_DURATION_MS = 86_400_000;

/** Milliseconds between two calls that carry refusal counts. */
const EVENT_INTERVAL_MS = 60_000;
/** Milliseconds after which waiting outcomes are sent. */
const OUTCOME_INTERVAL_MS = 5000;
/** LumoAuth reads at most this many events of one call, */
const EVENTS_PER_CALL = 100;
/** and at most this many refusal counts among them. */
const REFUSALS_PER_CALL = 20;
/** Calls in a minute that a refusal may cause. */
const REFUSAL_CALLS_PER_MINUTE = 10;
/** Calls in a minute, of every kind. LumoAuth takes 120 for one server. */
const EVENT_CALLS_PER_MINUTE = 100;
const MAX_PENDING_EVENTS = 200;
const MAX_PENDING_OUTCOMES = 1000;
const MAX_KNOWN_PAIRS = 1000;

/** The reporters that hold events, so that a process that ends sends them first. */
const waitingReporters = new Set<RuntimeEvents>();
let exitHookInstalled = false;

function installExitHook(): void {
    if (exitHookInstalled || typeof process === 'undefined' || typeof process.on !== 'function') return;
    exitHookInstalled = true;
    process.on('beforeExit', () => {
        for (const reporter of [...waitingReporters]) reporter.flush();
    });
}

/**
 * What the package reports to LumoAuth (`POST runtime/events`).
 *
 * Refusals are counted. The first refusal of a pair of reason and tool is
 * sent at once, so that a first test shows in the audit log within a second
 * or two. After that, counts are sent at most once in 60 seconds, and they
 * are dropped when LumoAuth cannot be reached.
 *
 * Outcomes of tool calls are sent when 100 wait, every 5 seconds while one
 * waits, and when the reporter is closed. At most 1000 wait: beyond that the
 * oldest is dropped. A call that fails is tried once more with the same
 * outcomes, then they are dropped.
 *
 * Nothing here delays or fails a tool call.
 */
export class RuntimeEvents {
    private readonly pending = new Map<string, RefusalEvent>();
    private outcomes: { event: ToolOutcomeEvent; tried: boolean }[] = [];
    private readonly known = new Set<string>();
    private readonly inFlight = new Set<Promise<void>>();
    private refusalCalls: number[] = [];
    private calls: number[] = [];
    private timer: ReturnType<typeof setTimeout> | undefined;
    private outcomeTimer: ReturnType<typeof setTimeout> | undefined;
    private dropped = 0;
    private closed = false;

    constructor(
        private readonly send: (events: RuntimeEvent[]) => Promise<void>,
        private readonly now: () => number,
        private readonly log: Logger = () => undefined,
    ) {}

    /** Outcomes that wait to be sent. */
    get waitingOutcomes(): number {
        return this.outcomes.length;
    }

    record(reason: RefusalReason, tool?: string): void {
        const key = `${reason}\u0000${tool ?? ''}`;
        let entry = this.pending.get(key);
        if (!entry) {
            if (this.pending.size >= MAX_PENDING_EVENTS) return;
            entry = { type: 'request_refused', reason, count: 0 };
            if (tool !== undefined) entry.tool = tool;
            this.pending.set(key, entry);
        }
        entry.count += 1;
        this.watch();
        const first = !this.known.has(key) && this.known.size < MAX_KNOWN_PAIRS;
        if (first) {
            this.known.add(key);
            this.flush();
        } else {
            this.arm();
        }
    }

    /** Queue the outcome of one tool call. */
    outcome(event: ToolOutcomeEvent): void {
        this.outcomes.push({ event, tried: false });
        if (this.outcomes.length > MAX_PENDING_OUTCOMES) {
            this.outcomes.splice(0, this.outcomes.length - MAX_PENDING_OUTCOMES);
            this.drop(1);
        }
        this.watch();
        if (this.outcomes.length >= EVENTS_PER_CALL) this.flushOutcomes();
        else this.armOutcomes();
    }

    /** Send the refusal counts, and the outcomes that fit beside them, when the call budget allows it. */
    flush(): void {
        if (this.pending.size === 0) {
            this.flushOutcomes();
            return;
        }
        const now = this.now();
        this.refusalCalls = this.refusalCalls.filter((at) => now - at < 60_000);
        if (this.refusalCalls.length >= REFUSAL_CALLS_PER_MINUTE || !this.budget(now)) {
            this.arm();
            return;
        }
        this.refusalCalls.push(now);
        this.dispatch(true);
        if (this.pending.size > 0) this.arm();
    }

    /** Send the outcomes that wait, when the call budget allows it. */
    private flushOutcomes(): void {
        if (this.outcomes.length === 0) return;
        if (!this.budget(this.now())) {
            this.armOutcomes();
            return;
        }
        this.dispatch(false);
        if (this.outcomes.length > 0) this.armOutcomes();
    }

    private budget(now: number): boolean {
        this.calls = this.calls.filter((at) => now - at < 60_000);
        if (this.calls.length >= EVENT_CALLS_PER_MINUTE) return false;
        this.calls.push(now);
        return true;
    }

    /** One call: at most 20 refusal counts and, with them, at most 100 events. */
    private dispatch(withRefusals: boolean): Promise<void> {
        const batch: RuntimeEvent[] = [];
        if (withRefusals) {
            for (const [key, event] of this.pending) {
                batch.push(event);
                this.pending.delete(key);
                if (batch.length >= REFUSALS_PER_CALL) break;
            }
        }
        const sent = this.outcomes.splice(0, EVENTS_PER_CALL - batch.length);
        for (const { event } of sent) batch.push(event);
        if (this.outcomes.length === 0 && this.outcomeTimer) {
            clearTimeout(this.outcomeTimer);
            this.outcomeTimer = undefined;
        }
        const call = this.send(batch)
            .catch(() => {
                // Refusal counts are dropped. Outcomes get one more try.
                const again = sent.filter((entry) => !entry.tried);
                this.drop(sent.length - again.length);
                for (const entry of again) entry.tried = true;
                if (again.length > 0) {
                    this.outcomes.unshift(...again);
                    if (this.outcomes.length > MAX_PENDING_OUTCOMES) {
                        this.drop(this.outcomes.length - MAX_PENDING_OUTCOMES);
                        this.outcomes.length = MAX_PENDING_OUTCOMES;
                    }
                    if (!this.closed) this.armOutcomes();
                }
            })
            .finally(() => {
                this.inFlight.delete(call);
                this.watch();
            });
        this.inFlight.add(call);
        return call;
    }

    private drop(count: number): void {
        if (count <= 0) return;
        this.dropped += count;
        this.log('debug', `Outcome reports for LumoAuth were dropped: ${count} now, ${this.dropped} since this process started.`);
    }

    /** Keep this reporter known to the exit hook while it holds events. */
    private watch(): void {
        if (this.pending.size > 0 || this.outcomes.length > 0) {
            waitingReporters.add(this);
            installExitHook();
        } else {
            waitingReporters.delete(this);
        }
    }

    private arm(): void {
        if (this.closed || this.timer || this.pending.size === 0) return;
        this.timer = setTimeout(() => {
            this.timer = undefined;
            this.flush();
        }, EVENT_INTERVAL_MS);
        this.timer.unref?.();
    }

    private armOutcomes(): void {
        if (this.closed || this.outcomeTimer || this.outcomes.length === 0) return;
        this.outcomeTimer = setTimeout(() => {
            this.outcomeTimer = undefined;
            this.flushOutcomes();
        }, OUTCOME_INTERVAL_MS);
        this.outcomeTimer.unref?.();
    }

    async settled(): Promise<void> {
        await Promise.all([...this.inFlight]);
    }

    /**
     * Stop the timers and send what waits: every outcome, in calls of 100,
     * each tried twice at most, and the refusal counts once.
     */
    async close(): Promise<void> {
        this.closed = true;
        if (this.timer) clearTimeout(this.timer);
        if (this.outcomeTimer) clearTimeout(this.outcomeTimer);
        this.timer = undefined;
        this.outcomeTimer = undefined;
        await this.settled();
        // 1000 outcomes in calls of 100, each tried twice at most, and the refusal counts.
        for (let round = 0; round < 32 && (this.pending.size > 0 || this.outcomes.length > 0); round++) {
            await this.dispatch(true);
        }
        this.pending.clear();
        this.outcomes = [];
        this.closed = false;
        this.watch();
    }
}
