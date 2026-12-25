import { createHash } from 'node:crypto';
import { approvalSourceOf, approvalsOf } from './approval';
import type { LumoAuthInfo, LumoCaller, LumoMcpAuth } from './auth';
import { callAmount, callDigest, type CallAmount } from './call-digest';
import { missingAuthorizationDetails, normalizeAuthorizationDetails, type AuthorizationDetail } from './details';
import { limitRefusal, type CheckLevel, type RefusalReason, type ToolEffect, type ToolOutcome } from './runtime';
import { capabilityCovered, missingScopes } from './scopes';
import { requestTraceparent } from './trace';

/**
 * The decision for one `tools/call`, and the filter for one `tools/list`.
 *
 * `secureTools()`, `guard()`, `lumoauth secure` (HTTP and stdio) and
 * `lumoauth ext-authz` all decide a tool call with {@link authorizeToolCall},
 * so the entry points cannot drift apart. The steps run in this order:
 *
 * 1. Caller: a verified caller exists.
 * 2. Pin: with tool pinning in the mode `enforce`, the tool's current
 *    definition is the approved one.
 * 3. Stop check: LumoAuth confirms that the token is still active.
 * 4. Policy: the per-tool policy of LumoAuth, when it applies.
 * 5. Local rules: scopes, people or agents only, an approval (JIT).
 * 6. Redeem: for a call that needed a person's approval, LumoAuth confirms
 *    that the approval is for this call and still has a use left
 *    ({@link redeemGrant}).
 *
 * Every call to LumoAuth that a decision makes carries the trace context of
 * the request. When LumoAuth allowed a call, the decision keeps the id of
 * LumoAuth's record, and the entry point reports what became of the call
 * ({@link reportToolOutcome}).
 */

/**
 * The amount of a call, read from its arguments, for an approval that
 * carries an amount. Return `undefined` for a call without an amount.
 */
// The arguments have the shape of the tool's input schema, which this package does not know.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AmountSource = (args: any) => CallAmount | undefined;

/** Local rules for one tool. `GuardOptions` of `guard()` has the same members. */
export interface ToolRules {
    /** Scopes the tool needs; a wildcard grant counts. */
    scopes?: string[];
    /** Only AI agents (with these capabilities, when given). */
    agents?: boolean | string[];
    /** Only human users; `'delegated'` also admits an agent acting for a user. */
    users?: boolean | 'delegated';
    /** Require a task-bound JIT grant (RFC 9396 `authorization_details`). */
    jit?: string | AuthorizationDetail | AuthorizationDetail[];
    /**
     * The amount and the currency of a call, for an approval that carries an
     * amount: `(args) => ({ amount: args.amount, currency: args.currency })`.
     * The package sends them when it redeems the approval, and LumoAuth
     * refuses a call above the approved amount. The amount is a decimal
     * string such as `"50.00"`; the function receives the arguments as the
     * client sent them.
     */
    amount?: AmountSource;
    /**
     * LumoAuth's per-tool policy. `true`: always ask. Left out: the policy
     * follows the switch on the registration (with a server key), or it is on
     * when the server's client credentials are set (without one).
     */
    policy?: boolean;
    /** Run the handler when there is no auth info (stdio). Default `false`: refuse. */
    allowUnauthenticated?: boolean;
}

export interface ToolCall {
    auth: LumoMcpAuth;
    /** The tool name of the call (`params.name`). */
    tool: string;
    /** The verified request: the caller and the token. `undefined` when there is none. */
    info: LumoAuthInfo | undefined;
    /**
     * The arguments of the call (`params.arguments`), as the client sent
     * them when the entry point has that form. The digest of the call that
     * step 6 sends is computed over them.
     */
    arguments?: unknown;
    /**
     * `false`: the entry point does not have the whole arguments of the call
     * (`lumoauth ext-authz` behind a proxy that cuts the body). A call that
     * needs an approval is then refused, because its digest cannot be computed.
     */
    argumentsComplete?: boolean;
    /** The JSON-RPC id of the call, when the entry point knows it. */
    requestId?: string | number;
    /**
     * The trace context for the calls to LumoAuth. Default: the caller's
     * (`caller.traceparent`), which `authenticate()` sets for each request.
     */
    traceparent?: string;
    /**
     * `request`: the call is decided on the HTTP request, before the MCP
     * server reads it (`protect()` and `gate()` without `secureTools()`). A
     * guard inside the server that decides the same call afterwards uses
     * this decision: LumoAuth is asked once and an approval is redeemed once.
     */
    stage?: 'request';
    /** How a refusal names the setting for the amount of a call. Default: the `amount` option of `secureTools()` and `guard()`. */
    amountOption?: string;
    rules?: ToolRules;
    /**
     * Reads the server's tool list into `auth.inventory`. The decision calls
     * it when the inventory has no list yet, does not know the tool, or was
     * read long ago.
     */
    loadTools?: () => Promise<void>;
    /**
     * How step 2 pins. `definition` (default): the hash of the tool as last
     * listed. `name`: only the name must be approved at LumoAuth, for an
     * entry point that never sees the tool list (`lumoauth ext-authz`).
     */
    pin?: 'definition' | 'name';
}

export type ToolRefusal =
    | 'no_caller'
    | 'not_configured'
    | 'tool_not_approved'
    | 'token_inactive'
    | 'lumoauth_unreachable'
    | 'tool_blocked'
    | 'tool_not_granted'
    | 'approval_required'
    | 'insufficient_scope'
    /** A limit rule of LumoAuth refused the call. */
    | 'limit_exceeded'
    /** The approval is for a call with other arguments. */
    | 'approval_call_mismatch'
    /** Every use of the approval is spent. */
    | 'approval_used'
    /** The call asks for more than the approved amount, or for another currency. */
    | 'approval_amount_mismatch'
    /** The approval carries an amount and the package has no amount of the call to send. */
    | 'approval_amount_required'
    /** The approval expired or was withdrawn. */
    | 'approval_not_active'
    /** LumoAuth did not confirm the approval. */
    | 'approval_not_confirmed';

export interface ToolCallDecision {
    allowed: boolean;
    reason?: ToolRefusal;
    /** The text for the client. */
    message?: string;
    missingScopes?: string[];
    /**
     * The approvals (RFC 9396 entries) that the caller lacks, or, for the
     * reasons `approval_used`, `approval_call_mismatch` and
     * `approval_not_active`, the approval to ask for again.
     */
    missingDetails?: AuthorizationDetail[];
    /** Why the request's `X-LumoAuth-Jit-Token` was not accepted. */
    jitTokenError?: string;
    /** With the reason `limit_exceeded`: seconds until the limit's window ends, when LumoAuth said so. */
    retryAfter?: number;
    /** With the reason `limit_exceeded`: the rule that refused the call. */
    limitId?: string;
    /**
     * The id of LumoAuth's record of the decision that allowed the call
     * (`Lumo-Action-Id`), when LumoAuth sent one. The outcome report names it.
     */
    actionId?: string;
    /** The trace context that the calls to LumoAuth for this decision carried. */
    traceparent?: string;
    /** The arguments that the decision used: the client's, when a decision on the request held them. */
    callArguments?: unknown;
    /** SHA-256 of the tokens whose approval was redeemed for this call. */
    redeemed?: Set<string>;
}

export const NOT_CONFIGURED_MESSAGE = 'This MCP server is not fully configured';
/** The registration asks for a server key and none is configured: what the client and the log are told. */
export const KEY_REQUIRED_MESSAGE =
    "This MCP server's registration needs its server key, so tool calls are refused. Set LUMOAUTH_MCP_SERVER_KEY to the key " +
    "from the MCP server's page in the LumoAuth portal ('Server key'), or switch off 'Per-tool grants' there.";
export const UNREACHABLE_MESSAGE = 'LumoAuth cannot be reached, so this tool is refused. Try again shortly.';
export const INACTIVE_TOKEN_MESSAGE = 'The access token is no longer active';
/**
 * Per-tool rules are on at LumoAuth, no `secureTools()` guards the tools, and
 * the request body did not reach `protect()`: what the client and the log are
 * told. The request is refused, because nothing can check a tool call in it.
 */
export const UNCHECKED_BODY_MESSAGE =
    'This MCP server cannot check tool calls, so the request is refused. LumoAuth has per-tool grants or tool pinning switched on for ' +
    'the server, and the server gives the LumoAuth package neither its tools nor the request body. Add auth.secureTools(server) where ' +
    'the McpServer is created, or put app.use(express.json()) before auth.protect() together with transport.handleRequest(req, res, req.body).';
export const APPROVAL_NOT_CONFIRMED_MESSAGE = 'LumoAuth did not confirm the approval, so the tool was not run.';

/** Milliseconds after which the in-process tool list is read again before a call. */
const LIST_MAX_AGE_MS = 60_000;

/** How the per-tool policy applies to one entry point. */
export type PolicyMode =
    /** Always on, whatever the registration says (`policy: true`, `--tool-policy`, or client credentials are set). */
    | 'forced'
    /** With a server key: on when the registration's switch is on. */
    | 'registration'
    | 'off';

/**
 * @param explicit The `policy` option of the entry point, when it was given.
 */
export function policyMode(auth: LumoMcpAuth, explicit: boolean | undefined): PolicyMode {
    if (explicit === true) return 'forced';
    // Client credentials without a word about the policy have always meant "on".
    if (explicit === undefined && auth.hasToolPolicy) return 'forced';
    // The switch on the registration is the administrator's. A local `false` does not overrule it.
    return auth.hasServerKey ? 'registration' : 'off';
}

/**
 * `true` when the registration asks for a server key and none is configured.
 * Every `tools/call` is then refused. The server's own client credentials of
 * the earlier set-up change nothing here: LumoAuth marks a registration with
 * such a client only after its key was used, and a server that then runs
 * without the key would run without stop checks and without tool pinning.
 *
 * @param explicit Not read. Kept for callers of 2.1.0 pre-releases.
 */
export function keyMissing(auth: LumoMcpAuth, explicit?: boolean): boolean {
    void explicit;
    return auth.serverKeyRequired;
}

/** What the policy says for one tool: an effect, `none` (the policy does not apply) or `unknown` (LumoAuth was never read). */
export function toolEffect(auth: LumoMcpAuth, tool: string, mode: PolicyMode): ToolEffect | 'none' | 'unknown' {
    if (mode === 'off') return 'none';
    const runtime = auth.runtime;
    if (!runtime) return 'grant';
    const config = runtime.config;
    if (!config) return mode === 'forced' ? 'grant' : 'unknown';
    if (!config.toolPolicy.enabled) return mode === 'forced' ? 'grant' : 'none';
    // A tool that LumoAuth does not list needs a grant: deny by default.
    return config.tools.get(tool)?.effect ?? 'grant';
}

/** `true` for an agent, and for a person's token that an agent uses. */
function actsAsAgent(caller: LumoCaller): boolean {
    return caller.isAgent || Boolean(caller.actor?.startsWith('agent_'));
}

/** The approval that an agent needs for a tool with the effect `ask`. */
function approvalFor(auth: LumoMcpAuth, tool: string, resource: string): AuthorizationDetail {
    return auth.runtime?.config?.tools.get(tool)?.approval ?? { type: 'mcp_tool', actions: [tool], locations: [resource] };
}

const EVENT_REASONS: Partial<Record<ToolRefusal, RefusalReason>> = {
    tool_not_approved: 'tool_not_approved',
    token_inactive: 'token_inactive',
    lumoauth_unreachable: 'lumoauth_unreachable',
    tool_blocked: 'tool_blocked',
    tool_not_granted: 'tool_not_granted',
    approval_required: 'approval_required',
    insufficient_scope: 'insufficient_scope',
    limit_exceeded: 'limit_exceeded',
    approval_call_mismatch: 'approval_not_redeemed',
    approval_used: 'approval_not_redeemed',
    approval_amount_mismatch: 'approval_not_redeemed',
    approval_amount_required: 'approval_not_redeemed',
    approval_not_active: 'approval_not_redeemed',
    approval_not_confirmed: 'approval_not_redeemed',
};

/**
 * The local rules of one tool for one caller: the first that fails, or
 * `undefined`. `withJit: false` leaves the approval (JIT) rule out.
 */
export function checkToolRules(tool: string, caller: LumoCaller, rules: ToolRules, withJit = true): ToolCallDecision | undefined {
    if (rules.scopes && rules.scopes.length > 0) {
        const missing = missingScopes(rules.scopes, caller.scopes);
        if (missing.length > 0) {
            return {
                allowed: false,
                reason: 'insufficient_scope',
                message: `Tool '${tool}' needs the scope ${missing.join(', ')}.`,
                missingScopes: missing,
            };
        }
    }
    if (rules.agents) {
        const capabilities = Array.isArray(rules.agents) ? rules.agents : [];
        if (!caller.isAgent || !capabilities.every((capability) => capabilityCovered(capability, caller.capabilities))) {
            return { allowed: false, reason: 'tool_not_granted', message: `Tool '${tool}' is for AI agents with the required capabilities.` };
        }
    }
    if (rules.users) {
        if (caller.isAgent || (caller.isDelegated && rules.users !== 'delegated')) {
            return { allowed: false, reason: 'tool_not_granted', message: `Tool '${tool}' can only be run by a person.` };
        }
    }
    if (withJit && rules.jit) {
        // Only the just-in-time grant of the X-LumoAuth-Jit-Token header is an
        // approval. Entries of the access token itself do not count.
        const missing = missingAuthorizationDetails(normalizeAuthorizationDetails(rules.jit), approvalsOf(caller));
        if (missing.length > 0) {
            return { allowed: false, reason: 'approval_required', missingDetails: missing, jitTokenError: caller.jitTokenError };
        }
    }
    return undefined;
}

/** How a limit refusal reads for the client: LumoAuth's sentence, and when to try again. */
function limitMessage(tool: string, refusal: { message?: string; retryAfter?: number }): string {
    const text = refusal.message ?? `A limit in LumoAuth does not allow '${tool}' now.`;
    const again = refusal.retryAfter !== undefined ? ` Try again in ${refusal.retryAfter} ${refusal.retryAfter === 1 ? 'second' : 'seconds'}.` : '';
    return `${text}${/[.!?]$/.test(text) ? '' : '.'}${again}`;
}

const tokenKey = (token: string): string => createHash('sha256').update(token, 'utf8').digest('hex');


/** A refusal that tells the client which approval to ask for again. */
function approvalRefusal(reason: ToolRefusal, sentence: string, required: AuthorizationDetail[]): ToolCallDecision {
    const hint = required[0];
    return {
        allowed: false,
        reason,
        message: hint ? `${sentence} authorization_details_hint=${JSON.stringify(hint)}` : sentence,
        missingDetails: hint ? required : undefined,
    };
}

/**
 * Step 6: redeem the approval that a call needed.
 *
 * A person's approval (a JIT grant) can be for one call, for a number of
 * uses, and for an amount. The package cannot tell from the token whether a
 * use is left, so LumoAuth is asked before the tool runs:
 * `POST {issuer}/jit/redeem` with the token that carries the approval as the
 * bearer, the digest of the call (see ./call-digest) and, when the tool has
 * an `amount` rule, the amount and the currency of the call.
 *
 * The tool runs only after LumoAuth answered HTTP 200 with `redeemed: true`.
 * Every other answer, no answer within 5 seconds, and a call whose digest
 * cannot be computed are a refusal. There is one attempt and no outage
 * grace: a second attempt could spend two uses.
 *
 * A call that needed no approval is never redeemed: `required` is then
 * empty and the function returns `undefined`. It also returns `undefined`
 * when LumoAuth confirmed the approval.
 */
export async function redeemGrant(call: {
    auth: LumoMcpAuth;
    caller: LumoCaller;
    tool: string;
    /** The arguments of the call, as the client sent them. */
    arguments: unknown;
    /** The approval that a rule asked for and that the caller holds. Empty or left out: nothing is redeemed. */
    required?: AuthorizationDetail[];
    /** The tool's `amount` rule. */
    amount?: AmountSource;
    /** How a refusal names the setting for the amount. */
    amountOption?: string;
    /** `false`: the entry point does not have the whole arguments. */
    argumentsComplete?: boolean;
    traceparent?: string;
    /** SHA-256 of the tokens that were redeemed for this call already. A token that this call redeems is added. */
    redeemed?: Set<string>;
}): Promise<ToolCallDecision | undefined> {
    const required = call.required ?? [];
    if (required.length === 0) return undefined;
    const { auth, caller, tool } = call;
    const notConfirmed = (logKey: string, why: string): ToolCallDecision => {
        auth.noteOnce(logKey, 'error', `An approval for the tool '${tool}' cannot be redeemed: ${why} The call is refused.`);
        return { allowed: false, reason: 'approval_not_confirmed', message: APPROVAL_NOT_CONFIRMED_MESSAGE };
    };

    // The token of the X-LumoAuth-Jit-Token header, when its entries cover
    // the approval. The caller's access token is never sent to jit/redeem.
    const source = approvalSourceOf(caller);
    const token = source?.jitToken && missingAuthorizationDetails(required, source.jitDetails).length === 0 ? source.jitToken : undefined;
    if (!token) {
        return notConfirmed(
            'redeem-no-token',
            'the package does not hold a JIT token that carries it (the X-LumoAuth-Jit-Token header of a caller that auth.protect() or auth.gate() verified).',
        );
    }
    if (call.argumentsComplete === false) {
        return notConfirmed(
            'redeem-no-arguments',
            'this code does not receive the whole arguments of the call as the client sent them, so it cannot compute the digest of the call.',
        );
    }
    const body: Record<string, string> = {};
    try {
        body.call_sha256 = callDigest(tool, call.arguments);
    } catch (error) {
        return notConfirmed('redeem-no-digest', `the call has no digest (${(error as Error).message}).`);
    }
    if (call.amount) {
        const option = call.amountOption ?? 'the amount option of auth.secureTools() or auth.guard()';
        let value: unknown;
        try {
            value = call.amount(call.arguments ?? {});
        } catch {
            value = null;
        }
        if (value !== undefined) {
            const amount = typeof value === 'object' && value !== null ? callAmount(value as { amount?: unknown; currency?: unknown }) : undefined;
            if (!amount) {
                return {
                    allowed: false,
                    reason: 'approval_amount_required',
                    message:
                        `The amount of this call of '${tool}' cannot be read, so LumoAuth cannot compare it with the approved amount. ` +
                        `${option} must give a decimal string such as "50.00" and a currency code such as "USD".`,
                };
            }
            body.amount = amount.amount;
            body.currency = amount.currency;
        }
    }

    // One redemption for a call: two rules that the same token satisfies spend one use.
    const key = tokenKey(token);
    if (call.redeemed?.has(key)) return undefined;
    let answer: { status: number; body: Record<string, unknown>; retryAfter: string | null };
    try {
        answer = await auth.redeemApproval(token, body, call.traceparent);
    } catch {
        return { allowed: false, reason: 'approval_not_confirmed', message: APPROVAL_NOT_CONFIRMED_MESSAGE };
    }
    const { status } = answer;
    const error = typeof answer.body.error === 'string' ? answer.body.error : '';
    if (status === 200 && answer.body.redeemed === true) {
        call.redeemed?.add(key);
        return undefined;
    }
    if (status === 409 && error === 'call_mismatch') {
        return approvalRefusal(
            'approval_call_mismatch',
            'The approval is for another call: the arguments differ from the approved ones. Ask for a new approval for this call.',
            required,
        );
    }
    if (status === 409 && error === 'grant_used') {
        return approvalRefusal('approval_used', 'This approval was used already. Ask for a new approval.', required);
    }
    if (status === 410 && error === 'grant_not_active') {
        return approvalRefusal('approval_not_active', 'This approval is no longer active. Ask for a new approval.', required);
    }
    if (status === 409 && error === 'amount_mismatch') {
        return {
            allowed: false,
            reason: 'approval_amount_mismatch',
            message: 'The approval does not cover the amount of this call: the amount is above the approved one, or the currency differs. Ask for a new approval for this call.',
        };
    }
    if (status === 400 && error === 'amount_required') {
        return {
            allowed: false,
            reason: 'approval_amount_required',
            message:
                `The approval carries an amount, and this MCP server did not send the amount of the call of '${tool}'. ` +
                `The developer of the server must give the amount of this tool's call: ${call.amountOption ?? 'the amount option of auth.secureTools() or auth.guard()'}.`,
        };
    }
    if (status === 429 && error === 'limit_exceeded') {
        const limit = limitRefusal(answer.body, answer.retryAfter);
        return { allowed: false, reason: 'limit_exceeded', message: limitMessage(tool, limit), retryAfter: limit.retryAfter, limitId: limit.limitId };
    }
    return { allowed: false, reason: 'approval_not_confirmed', message: APPROVAL_NOT_CONFIRMED_MESSAGE };
}

/** A call that was decided on the HTTP request, kept for the guard that decides it again inside the MCP server. */
interface RequestDecision {
    tool: string;
    id: string | number | undefined;
    /** The arguments as the client sent them. */
    arguments: unknown;
    /** The question that LumoAuth allowed: none, the plain one, or the one with a verified approval. */
    asked: '' | 'plain' | 'verified';
    actionId?: string;
    traceparent: string;
    redeemed: Set<string>;
}

const requestDecisions = new WeakMap<object, RequestDecision[]>();

/** The decision on the request for this call, once. Each `tools/call` of a request body has one. */
function takeRequestDecision(info: LumoAuthInfo, tool: string, requestId: string | number | undefined): RequestDecision | undefined {
    const decided = requestDecisions.get(info);
    if (!decided) return undefined;
    let index = requestId === undefined ? -1 : decided.findIndex((entry) => entry.tool === tool && entry.id === requestId);
    if (index < 0) index = decided.findIndex((entry) => entry.tool === tool && (requestId === undefined || entry.id === undefined));
    return index < 0 ? undefined : decided.splice(index, 1)[0];
}

/** The counter of LumoAuth's audit log for a refusal reason, when it has one. */
export function refusalEventOf(reason: string | undefined): RefusalReason | undefined {
    return reason === undefined ? undefined : EVENT_REASONS[reason as ToolRefusal];
}

/**
 * Decide one `tools/call`. The steps and their order are in the comment at
 * the top of this file. A refusal with a tool name is counted for LumoAuth's
 * audit log, except a denial that LumoAuth itself made and recorded.
 */
export async function authorizeToolCall(call: ToolCall): Promise<ToolCallDecision> {
    const { auth, tool } = call;
    const rules = call.rules ?? {};
    const runtime = auth.runtime;
    const inventory = auth.inventory;
    let actionId: string | undefined;
    let traceparent = call.traceparent;
    const refuse = (reason: ToolRefusal, message: string | undefined, extra: Partial<ToolCallDecision> = {}, audited = false): ToolCallDecision => {
        const event = EVENT_REASONS[reason];
        if (event && !audited) runtime?.recordRefusal(event, tool);
        // LumoAuth allowed the call and a later step refuses it: LumoAuth's
        // record of the decision learns that the tool did not run.
        if (actionId) runtime?.recordOutcome({ actionId, tool, outcome: 'not_run', errorCode: reason, traceparent });
        return { ...extra, allowed: false, reason, message, traceparent };
    };

    // 1. Caller.
    const info = call.info;
    if (!info) {
        if (rules.allowUnauthenticated) return { allowed: true };
        return refuse('no_caller', `Tool '${tool}' needs a verified caller. Put auth.protect() in front of the MCP endpoint.`);
    }
    const caller = info.extra.caller;
    // The decision that protect() or gate() made on the request for this
    // same call, when there is one.
    const prior = call.stage === 'request' ? undefined : takeRequestDecision(info, tool, call.requestId);
    traceparent ??= prior?.traceparent ?? caller.traceparent ?? requestTraceparent();
    // LumoAuth's record of that decision: a refusal from here on tells it
    // that the tool did not run.
    actionId = prior?.actionId;
    const callArguments = prior ? prior.arguments : call.arguments;

    const listAge = auth.now() - inventory.observedAt;
    if (call.loadTools && runtime && (!inventory.knows(tool) || listAge > LIST_MAX_AGE_MS)) {
        await call.loadTools().catch(() => undefined);
    }
    // A report of the tool list that is on its way: its answer comes first.
    if (runtime) await inventory.settled();

    // The registration asks for a server key and this server has none.
    // Without the key the package cannot ask LumoAuth for a grant, so no tool
    // runs, a read-only one included (deny by default).
    if (keyMissing(auth, rules.policy)) return refuse('not_configured', KEY_REQUIRED_MESSAGE);

    // 2. Pin.
    if (runtime) {
        if (!runtime.config) {
            // LumoAuth was never read, so the pinning mode and the policy
            // switch are unknown. Nothing is assumed.
            return runtime.configFailure === 'key_refused' || runtime.configFailure === 'not_found'
                ? refuse('not_configured', NOT_CONFIGURED_MESSAGE)
                : refuse('lumoauth_unreachable', UNREACHABLE_MESSAGE);
        }
        if (inventory.enforcing) {
            const approved = call.pin === 'name' ? inventory.hasApprovedName(tool) : inventory.pinState(tool) === 'approved';
            if (!approved && call.pin !== 'name' && !call.loadTools && !inventory.hasList) {
                auth.noteOnce(
                    'guard-without-list',
                    'error',
                    'Tool pinning is on for this MCP server, and auth.guard() alone cannot read the tool definitions. ' +
                        'Add auth.secureTools(server) where the server is built. Until then the guarded tools are refused.',
                );
            }
            if (!approved) {
                return refuse(
                    'tool_not_approved',
                    `Tool '${tool}' is not approved yet: its definition is new or changed. An administrator approves it in LumoAuth.`,
                );
            }
        }
    }

    // 3. Stop check: strict, unless the tool is known to be read-only.
    if (runtime?.stopChecks) {
        const level: CheckLevel = inventory.isReadOnly(tool) ? 'relaxed' : 'strict';
        const status = await runtime.confirmToken(info.token, info.expiresAt, level, traceparent);
        if (status === 'inactive') return refuse('token_inactive', `${INACTIVE_TOKEN_MESSAGE}.`);
        if (status === 'unreachable') return refuse('lumoauth_unreachable', UNREACHABLE_MESSAGE);
    }

    // 4. Policy.
    // Each rule that asked for an approval, and found it on the caller.
    const approvals: AuthorizationDetail[][] = [];
    const mode = policyMode(auth, rules.policy);
    let effect = toolEffect(auth, tool, mode);
    let question: '' | 'plain' | 'verified' = '';
    if (effect === 'unknown') return refuse('lumoauth_unreachable', UNREACHABLE_MESSAGE);
    if (effect === 'block') return refuse('tool_blocked', `Tool '${tool}' is blocked by policy in LumoAuth.`);
    if (effect === 'ask') {
        if (actsAsAgent(caller)) {
            const config = await auth.ready();
            const required = normalizeAuthorizationDetails(approvalFor(auth, tool, config.resource));
            // The approval of a person is the just-in-time grant of the
            // X-LumoAuth-Jit-Token header, and nothing else.
            const missing = missingAuthorizationDetails(required, approvalsOf(caller));
            if (missing.length > 0) {
                return refuse('approval_required', undefined, { missingDetails: missing, jitTokenError: caller.jitTokenError });
            }
            approvals.push(required);
            // LumoAuth hears of the approved call: it writes the audit entry
            // and counts the call against its limit rules.
            question = 'verified';
        } else {
            // A person who calls directly needs a grant.
            effect = 'grant';
        }
    }
    if (effect === 'grant') question = 'plain';
    // LumoAuth is asked, unless it answered this question for this call a
    // moment ago, on the request.
    if (question !== '' && prior?.asked !== question) {
        const answer = await auth.toolPolicy().check(caller, tool, { approval: question === 'verified' ? 'verified' : undefined, traceparent });
        if (!answer.allowed) {
            const message = `LumoAuth policy does not allow this caller to run '${tool}'. An administrator grants the tool in LumoAuth.`;
            // With a server key, a failed question means that LumoAuth could not be asked.
            if (answer.failed) return refuse('lumoauth_unreachable', runtime ? UNREACHABLE_MESSAGE : message);
            if (answer.reason === 'limit_exceeded') {
                return refuse('limit_exceeded', limitMessage(tool, answer), { retryAfter: answer.retryAfter, limitId: answer.limitId });
            }
            // LumoAuth made this decision and wrote its own audit entry.
            return refuse('tool_not_granted', message, {}, true);
        }
        actionId = answer.actionId ?? actionId;
    }

    // 5. Local rules.
    const local = checkToolRules(tool, caller, rules);
    if (local) return refuse(local.reason as ToolRefusal, local.message, local);
    if (rules.jit) approvals.push(normalizeAuthorizationDetails(rules.jit));

    // 6. Redeem: an approval that the call needed is confirmed by LumoAuth
    // for this call, once for each token.
    const redeemed = new Set<string>(prior?.redeemed);
    for (const required of approvals) {
        const refusal = await redeemGrant({
            auth,
            caller,
            tool,
            arguments: callArguments,
            required,
            amount: rules.amount,
            amountOption: call.amountOption,
            argumentsComplete: prior ? true : call.argumentsComplete,
            traceparent,
            redeemed,
        });
        if (refusal) return refuse(refusal.reason as ToolRefusal, refusal.message, refusal);
    }

    if (call.stage === 'request') {
        const decided = requestDecisions.get(info) ?? [];
        decided.push({ tool, id: call.requestId, arguments: call.arguments, asked: question, actionId, traceparent, redeemed });
        requestDecisions.set(info, decided);
    }
    return { allowed: true, actionId, traceparent, callArguments, redeemed };
}

/**
 * Tell LumoAuth what became of a tool call that it allowed. The entry point
 * calls this after the tool ran: `succeeded` for a result that is not an
 * error, `failed` when the tool threw or returned `isError`. A call that a
 * later step refused is reported by {@link authorizeToolCall} itself.
 *
 * Nothing is sent without the id of LumoAuth's record (`decision.actionId`),
 * without a server key, or when the reports are switched off
 * (`reportOutcomes: false`, `LUMOAUTH_MCP_REPORT_OUTCOMES=0`). The report
 * holds the record id, the tool name, the outcome, the run time, a short
 * class of the failure and the trace context. It never holds arguments,
 * results or error messages. The call returns at once and never throws.
 */
export function reportToolOutcome(
    auth: LumoMcpAuth,
    tool: string,
    decision: Pick<ToolCallDecision, 'actionId' | 'traceparent'>,
    result: {
        outcome: ToolOutcome;
        /** Milliseconds that the tool ran. */
        durationMs?: number;
        /** `tool_error`, `exception`, `upstream_unreachable`, `timeout`, or the refusal reason of a call that did not run. */
        errorCode?: string;
    },
): void {
    try {
        auth.runtime?.recordOutcome({ actionId: decision.actionId, tool, traceparent: decision.traceparent, ...result });
    } catch {
        // A report never fails a tool call.
    }
}

export interface ToolList<T> {
    auth: LumoMcpAuth;
    info: LumoAuthInfo | undefined;
    /** The tools of a `tools/list` result, as the client would receive them. */
    tools: readonly T[];
    /** `false` for one page of a list. */
    complete: boolean;
    /** The rules of one tool. Default: none, with the policy of `policy`. */
    rulesFor?: (name: string) => ToolRules;
    /** The `policy` option of the entry point, for tools without rules of their own. */
    policy?: boolean;
    allowUnauthenticated?: boolean;
    /** Also hide a tool whose approval (JIT) the caller does not hold yet. Default `false`. */
    hideJitUntilGranted?: boolean;
}

function toolName(tool: unknown): string {
    const name = typeof tool === 'object' && tool !== null ? (tool as { name?: unknown }).name : undefined;
    return typeof name === 'string' ? name : '';
}

/**
 * The tools of a `tools/list` result that this caller may see.
 *
 * With tool pinning in the mode `enforce`, unapproved tools are dropped
 * first. Then the local rules apply. With the per-tool policy on, `block`
 * tools are dropped, `everyone` tools stay, `grant` tools need a grant (one
 * question to LumoAuth for the whole list, kept for 30 seconds), and `ask`
 * tools stay for agents and need a grant for a person.
 */
export async function filterToolList<T>(list: ToolList<T>): Promise<T[]> {
    const { auth } = list;
    const runtime = auth.runtime;
    // Pin: the inventory remembers the definitions and reports them.
    let tools = auth.inventory.screen(list.tools, { complete: list.complete });
    if (runtime && auth.inventory.reportInFlight) {
        // A new or changed list is on its way to LumoAuth. Its answer says
        // which tools are approved, and LumoAuth decides grants on the tools
        // that it has: wait for it (3 seconds at most), then look again.
        await auth.inventory.settled();
        tools = auth.inventory.screen(list.tools, { complete: list.complete });
    }
    if (runtime && !runtime.config) return [];

    const info = list.info;
    if (!info) return list.allowUnauthenticated ? tools : [];
    const caller = info.extra.caller;

    const needGrant: string[] = [];
    const kept: T[] = [];
    for (const tool of tools) {
        const name = toolName(tool);
        if (!name) continue;
        const rules = list.rulesFor?.(name) ?? { policy: list.policy };
        if (checkToolRules(name, caller, rules, Boolean(list.hideJitUntilGranted))) continue;
        let effect = toolEffect(auth, name, policyMode(auth, rules.policy));
        if (effect === 'block' || effect === 'unknown') continue;
        if (effect === 'ask' && !actsAsAgent(caller)) effect = 'grant';
        if (effect === 'grant') needGrant.push(name);
        kept.push(tool);
    }
    tools = kept;
    if (needGrant.length === 0) return tools;

    const allowed = await auth.toolPolicy().allowedTools(caller, needGrant);
    const asked = new Set(needGrant);
    return tools.filter((tool) => {
        const name = toolName(tool);
        return !asked.has(name) || allowed.has(name);
    });
}

/**
 * The tool names, of `names`, that the per-tool policy lets `caller` run.
 * `policy` is the option of the entry point (see {@link policyMode}).
 */
export async function policyAllowedNames(
    auth: LumoMcpAuth,
    caller: LumoCaller,
    names: readonly string[],
    policy: boolean | undefined = true,
): Promise<Set<string>> {
    const mode = policyMode(auth, policy);
    const result = new Set<string>();
    const needGrant: string[] = [];
    for (const name of names) {
        if (!name) continue;
        let effect = toolEffect(auth, name, mode);
        if (effect === 'block' || effect === 'unknown') continue;
        if (effect === 'ask' && !actsAsAgent(caller)) effect = 'grant';
        if (effect === 'grant') needGrant.push(name);
        else result.add(name);
    }
    if (needGrant.length > 0) {
        for (const name of await auth.toolPolicy().allowedTools(caller, needGrant)) result.add(name);
    }
    return result;
}

/**
 * The stop check that a request needs before the package looks at tools:
 * `strict` unless the package positively knows that the request runs no
 * state-changing tool. A POST whose body was not read is `strict`.
 *
 * @param body The parsed JSON-RPC body (one message or a batch), or `undefined`.
 */
export function requestCheckLevel(auth: LumoMcpAuth, method: string, body: unknown): CheckLevel {
    if (method.toUpperCase() !== 'POST') return 'relaxed';
    return toolCallsNeedingCare(auth, body) === 'none' ? 'relaxed' : 'strict';
}

/** The `tools/call` messages of a parsed JSON-RPC body that name a tool. `id` is `undefined` for a message without a usable id. */
export function toolCallsIn(body: unknown): { id: string | number | undefined; name: string; arguments: unknown }[] {
    const calls: { id: string | number | undefined; name: string; arguments: unknown }[] = [];
    for (const message of Array.isArray(body) ? body : [body]) {
        if (typeof message !== 'object' || message === null) continue;
        const { id, method, params } = message as { id?: unknown; method?: unknown; params?: { name?: unknown; arguments?: unknown } | null };
        if (method !== 'tools/call' || typeof params !== 'object' || params === null || typeof params.name !== 'string') continue;
        calls.push({ id: typeof id === 'string' || typeof id === 'number' ? id : undefined, name: params.name, arguments: params.arguments });
    }
    return calls;
}

/**
 * `none`: the body is readable and calls no tool, or only tools that are
 * known to be read-only. `some`: it calls another tool. `unreadable`: the
 * package cannot tell.
 *
 * @param readOnlyCounts `true`: a call of a read-only tool counts as `some` too.
 */
export function toolCallsNeedingCare(auth: LumoMcpAuth, body: unknown, readOnlyCounts = false): 'none' | 'some' | 'unreadable' {
    if (body === undefined || body === null) return 'unreadable';
    const messages = Array.isArray(body) ? body : [body];
    if (messages.length === 0) return 'unreadable';
    let result: 'none' | 'some' = 'none';
    for (const message of messages) {
        if (typeof message !== 'object' || message === null || Array.isArray(message)) return 'unreadable';
        const { method, params } = message as { method?: unknown; params?: { name?: unknown } | null };
        if (method === undefined) continue; // an answer of the client
        if (typeof method !== 'string') return 'unreadable';
        if (method !== 'tools/call') continue;
        const name = typeof params === 'object' && params !== null ? params.name : undefined;
        if (readOnlyCounts || typeof name !== 'string' || !auth.inventory.isReadOnly(name)) result = 'some';
    }
    return result;
}
