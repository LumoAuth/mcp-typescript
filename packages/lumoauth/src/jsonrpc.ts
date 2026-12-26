/**
 * Just enough JSON-RPC to apply the tool rules in front of a server
 * whose code we do not touch: find `tools/call` and `tools/list` requests
 * in a request body, answer a refused call, and screen `tools/list` results
 * in JSON and Server-Sent Events responses.
 *
 * The decision is only worth something when the MCP server reads the same
 * message as we do. So a body that this module cannot read for certain is a
 * refusal, never "no tool call found": see `unreadable` below.
 */

import { InsufficientAuthorizationDetailsError, type AuthorizationDetail } from '@lumoauth/mcp';
import type { SseEvent } from './sse';

export type JsonRpcId = string | number | null;

/** Why a request is refused before its content is looked at. */
export interface Unreadable {
    /** HTTP status of the refusal. */
    status: 400 | 413 | 415;
    /** JSON-RPC error code: `-32700` parse error, `-32600` invalid request. */
    code: -32700 | -32600;
    message: string;
}

export interface Inspection {
    /** `tools/call` requests: id, tool name and arguments. */
    toolCalls: Array<{ id: JsonRpcId; name: string; arguments?: unknown }>;
    /** Ids (JSON-encoded) of `tools/list` requests, whose results get filtered. */
    toolListIds: Set<string>;
    /** Of `toolListIds`, the requests for a later page of the list (`params.cursor`). */
    pagedListIds: Set<string>;
    /** W3C `traceparent` found in `params._meta.traceparent`, if any. */
    traceparent?: string;
    isBatch: boolean;
    /** Set when the body must not be passed on: no rule can be applied to it. */
    unreadable?: Unreadable;
}

/** The request headers that change how a body is read. */
export interface BodyHeaders {
    contentEncoding?: string;
    contentType?: string;
}

function asId(value: unknown): JsonRpcId {
    return typeof value === 'string' || typeof value === 'number' ? value : null;
}

/**
 * One spelling for keys that a case-insensitive JSON reader takes for the
 * same field (Go's `encoding/json` folds case, `\u017f` and `\u212a` included).
 */
export function fold(key: string): string {
    return key.toUpperCase().toLowerCase();
}

/**
 * Whether an object in this (valid) JSON text names a key twice. Readers
 * differ in which of the two they keep, so the server could run another
 * tool than the one that was checked.
 */
export function hasDuplicateKeys(text: string): boolean {
    // One entry per open container: a set of keys for an object, null for an array.
    const open: Array<Set<string> | null> = [];
    let expectKey = false;
    for (let i = 0; i < text.length; i++) {
        const char = text[i];
        if (char === '"') {
            const start = i;
            for (i++; text[i] !== '"'; i++) {
                if (text[i] === '\\') i++;
                if (i >= text.length) return false;
            }
            if (!expectKey) continue;
            expectKey = false;
            const keys = open[open.length - 1];
            const key = JSON.parse(text.slice(start, i + 1)) as string;
            if (keys?.has(key)) return true;
            keys?.add(key);
        } else if (char === '{') {
            open.push(new Set());
            expectKey = true;
        } else if (char === '[') {
            open.push(null);
            expectKey = false;
        } else if (char === '}' || char === ']') {
            open.pop();
            expectKey = false;
        } else if (char === ',') {
            expectKey = open[open.length - 1] instanceof Set;
        }
    }
    return false;
}

/** Whether `value` has `name` under another spelling, such as `Method` for `method`. */
function hasVariantOf(value: object, names: readonly string[]): boolean {
    return Object.keys(value).some((key) => !names.includes(key) && names.includes(fold(key)));
}

const invalid = (message: string): Unreadable => ({ status: 400, code: -32600, message });

function inspectMessage(message: unknown, result: Inspection): Unreadable | undefined {
    if (typeof message !== 'object' || message === null || Array.isArray(message)) {
        return invalid('A JSON-RPC message must be an object');
    }
    if (hasVariantOf(message, ['jsonrpc', 'id', 'method', 'params'])) {
        return invalid('The JSON-RPC field names must be in lower case');
    }
    const { id, method, params } = message as { id?: unknown; method?: unknown; params?: unknown };
    if (method !== undefined && typeof method !== 'string') return invalid('method must be a string');
    const fields = (typeof params === 'object' && params !== null ? params : {}) as {
        name?: unknown;
        arguments?: unknown;
        cursor?: unknown;
        _meta?: { traceparent?: unknown } | null;
    };
    if (!result.traceparent && typeof fields._meta?.traceparent === 'string') {
        result.traceparent = fields._meta.traceparent;
    }
    if (method === 'tools/call') {
        // A server may run a call that asks for no answer, so it is never just skipped.
        if (asId(id) === null) return invalid('tools/call needs an id');
        if (typeof fields.name !== 'string' || hasVariantOf(fields, ['name'])) {
            return invalid('tools/call needs the name of one tool');
        }
        // The approval is redeemed for `arguments`: a server that also reads
        // `Arguments` would run the call with other values.
        if (hasVariantOf(fields, ['arguments'])) return invalid('The field arguments must be in lower case');
        result.toolCalls.push({ id: asId(id), name: fields.name, arguments: fields.arguments });
    } else if (method === 'tools/list' && id !== undefined) {
        result.toolListIds.add(JSON.stringify(id));
        if (fields.cursor !== undefined && fields.cursor !== null) result.pagedListIds.add(JSON.stringify(id));
    }
    return undefined;
}

/**
 * Look at the body of a request that the rules apply to.
 *
 * `unreadable` is set when the body is empty, encoded, not UTF-8, not JSON,
 * not JSON-RPC, or ambiguous. The caller must then refuse the request.
 */
export function inspect(body: Uint8Array, headers: BodyHeaders = {}): Inspection {
    const result: Inspection = { toolCalls: [], toolListIds: new Set(), pagedListIds: new Set(), isBatch: false };
    const refuse = (unreadable: Unreadable): Inspection => ({
        toolCalls: [],
        toolListIds: new Set(),
        pagedListIds: new Set(),
        isBatch: result.isBatch,
        unreadable,
    });

    const encoding = headers.contentEncoding?.trim().toLowerCase();
    if (encoding && encoding !== 'identity') {
        return refuse({ status: 415, code: -32600, message: 'Send the request without Content-Encoding' });
    }
    const charset = /;\s*charset\s*=\s*"?([^\s;"]*)/i.exec(headers.contentType ?? '')?.[1].toLowerCase();
    if (charset !== undefined && charset !== 'utf-8' && charset !== 'utf8' && charset !== 'us-ascii') {
        return refuse({ status: 415, code: -32600, message: 'Send the request as UTF-8' });
    }

    let text: string;
    let parsed: unknown;
    try {
        // `ignoreBOM: true` keeps a byte order mark in the text, where JSON.parse refuses it.
        text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
        parsed = JSON.parse(text);
    } catch {
        return refuse({ status: 400, code: -32700, message: 'The request body is not JSON in UTF-8' });
    }
    if (hasDuplicateKeys(text)) return refuse(invalid('The request body names a field twice'));

    result.isBatch = Array.isArray(parsed);
    const messages = Array.isArray(parsed) ? (parsed as unknown[]) : [parsed];
    if (messages.length === 0) return refuse(invalid('The batch is empty'));
    for (const message of messages) {
        const unreadable = inspectMessage(message, result);
        if (unreadable) return refuse(unreadable);
    }
    return result;
}

/** The JSON-RPC answer to a request that could not be read. */
export function unreadableBody(unreadable: Unreadable): Record<string, unknown> {
    return { jsonrpc: '2.0', id: null, error: { code: unreadable.code, message: unreadable.message } };
}

/**
 * A refused `tools/call`: an error result the model can read. `meta`
 * carries what a client can act on without reading the text, such as
 * `{ error: 'limit_exceeded', retry_after: 30, limit_id: 'lim_…' }`.
 */
export function refusedToolResult(id: JsonRpcId, message: string, meta?: Record<string, unknown>): Record<string, unknown> {
    const result: Record<string, unknown> = { content: [{ type: 'text', text: message }], isError: true };
    if (meta && Object.keys(meta).length > 0) result._meta = meta;
    return { jsonrpc: '2.0', id, result };
}

/** The structured part of a refusal that a limit rule of LumoAuth caused. */
export function limitMeta(decision: { reason?: string; retryAfter?: number; limitId?: string }): Record<string, unknown> | undefined {
    if (decision.reason !== 'limit_exceeded') return undefined;
    const meta: Record<string, unknown> = { error: 'limit_exceeded' };
    if (decision.retryAfter !== undefined) meta.retry_after = decision.retryAfter;
    if (decision.limitId !== undefined) meta.limit_id = decision.limitId;
    return meta;
}

/**
 * A refused `tools/call` due to missing JIT / RFC 9396 `authorization_details`.
 * The hint is ONE object, as LumoAuth's own error and `POST /jit/request` use.
 * `message` replaces the usual text: an approval that LumoAuth did not
 * confirm (used already, for another call, no longer active) says so.
 */
export function refusedJitToolResult(
    id: JsonRpcId,
    tool: string,
    requiredDetails: AuthorizationDetail[],
    jitTokenError?: string,
    message?: string,
): { body: Record<string, unknown>; headerValue: string } {
    const refusal = new InsufficientAuthorizationDetailsError(tool, requiredDetails, message, jitTokenError);
    return {
        headerValue: refusal.headerValue,
        body: {
            jsonrpc: '2.0',
            id,
            result: {
                content: [{ type: 'text', text: refusal.message }],
                isError: true,
                _meta: {
                    error: 'insufficient_authorization_details',
                    authorization_details_hint: refusal.hint,
                    'Insufficient-Authorization-Details': refusal.headerValue,
                },
            },
        },
    };
}

/**
 * An answer of the upstream without the members that spell a field of
 * JSON-RPC or of a tool list in another case (`Tools` beside `tools`). A
 * client that ignores case would read them, and nothing here screens them.
 */
export function withoutVariants<T extends object>(message: T): T {
    const drop = <R extends object>(record: R, names: string[]): R =>
        hasVariantOf(record, names) ? (Object.fromEntries(Object.entries(record).filter(([key]) => names.includes(key) || !names.includes(fold(key)))) as R) : record;
    const clean = drop(message, ['jsonrpc', 'id', 'method', 'params', 'result', 'error']);
    const result = (clean as { result?: unknown }).result;
    if (typeof result !== 'object' || result === null || Array.isArray(result)) return clean;
    const inner = drop(result, ['tools', 'nextcursor', 'nextCursor']);
    return inner === result ? clean : { ...clean, result: inner };
}

type Decide = (toolNames: string[]) => Promise<Set<string>>;

/** Filter the tools of one JSON-RPC message when it answers a `tools/list` request. */
async function filterMessage(message: unknown, ids: Set<string>, decide: Decide): Promise<unknown> {
    if (typeof message !== 'object' || message === null) return message;
    const response = (Array.isArray(message) ? message : withoutVariants(message)) as { id?: unknown; result?: { tools?: unknown } };
    if (!ids.has(JSON.stringify(response.id)) || !Array.isArray(response.result?.tools)) return response;
    const tools = response.result.tools as Array<{ name?: unknown }>;
    const allowed = await decide(tools.map((t) => (typeof t.name === 'string' ? t.name : '')));
    return { ...response, result: { ...response.result, tools: tools.filter((t) => typeof t.name === 'string' && allowed.has(t.name)) } };
}

/** Filter a JSON response body (one message or a batch). */
export async function filterJsonBody(body: string, ids: Set<string>, decide: Decide): Promise<string> {
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch {
        return body;
    }
    const filtered = Array.isArray(parsed)
        ? await Promise.all(parsed.map((m) => filterMessage(m, ids, decide)))
        : await filterMessage(parsed, ids, decide);
    return JSON.stringify(filtered);
}

/**
 * Filter one Server-Sent Event. Events without a `data:` payload that
 * answers a pending `tools/list` request come back unchanged.
 */
export async function filterSseEvent(event: string, ids: Set<string>, decide: Decide): Promise<string> {
    const lines = event.split(/\r?\n/);
    const dataLines = lines.filter((line) => line.startsWith('data:'));
    if (dataLines.length === 0) return event;
    const data = dataLines.map((line) => line.slice(5).replace(/^ /, '')).join('\n');
    let message: unknown;
    try {
        message = JSON.parse(data);
    } catch {
        return event;
    }
    const filtered = await filterMessage(message, ids, decide);
    if (filtered === message) return event;
    const others = lines.filter((line) => !line.startsWith('data:') && line !== '');
    return [...others, `data: ${JSON.stringify(filtered)}`].join('\n');
}

// ── Answers of the upstream ───────────────────────────────────────────

/** One JSON-RPC message of an answer, as far as the proxy reads it. */
export interface AnswerMessage {
    id?: unknown;
    method?: unknown;
    result?: { tools?: unknown; nextCursor?: unknown; isError?: unknown } | null;
    error?: unknown;
}

/** What the proxy does with the messages of an answer. */
export interface AnswerRules {
    /** Whether this message is a `tools/list` result that must be screened. */
    isList: (message: AnswerMessage) => boolean;
    /** The tools, of a list result, that the caller may receive. */
    screen: (tools: unknown[], message: AnswerMessage) => Promise<unknown[]>;
    /** Called when the upstream says that its tool list changed. */
    onListChanged?: () => void;
    /** Called for every message of the answer, before it is screened (outcome reports). */
    onMessage?: (message: AnswerMessage) => void;
}

export const LIST_CHANGED = 'notifications/tools/list_changed';

/** A message that has `result.tools` as a list: the shape of a `tools/list` result. */
export function looksLikeToolList(message: AnswerMessage): boolean {
    return typeof message.result === 'object' && message.result !== null && Array.isArray(message.result.tools);
}

async function screenOne(message: unknown, rules: AnswerRules): Promise<unknown> {
    if (typeof message !== 'object' || message === null || Array.isArray(message)) return message;
    const answer = withoutVariants(message as AnswerMessage);
    rules.onMessage?.(answer);
    if (answer.method === LIST_CHANGED) rules.onListChanged?.();
    if (!looksLikeToolList(answer) || !rules.isList(answer)) return answer;
    const result = answer.result as { tools: unknown[] };
    const tools = await rules.screen(result.tools, answer);
    return { ...answer, result: { ...result, tools } };
}

/** Screen one parsed answer: a message, or a batch of messages. */
export async function screenAnswer(parsed: unknown, rules: AnswerRules): Promise<unknown> {
    if (!Array.isArray(parsed)) return screenOne(parsed, rules);
    const out: unknown[] = [];
    for (const message of parsed) out.push(await screenOne(message, rules));
    return out;
}

/**
 * Screen one event of an event stream. `undefined`: the event is dropped,
 * because it claims to be a message and the proxy cannot read it as JSON.
 */
export async function screenSseEvent(event: SseEvent, rules: AnswerRules): Promise<SseEvent | undefined> {
    if (event.data === undefined) return event;
    const isMessage = event.event === undefined || event.event === '' || event.event === 'message';
    if (!isMessage) return event;
    // The stream may start with an event that only carries an id.
    if (event.data.trim() === '') return event;
    let parsed: unknown;
    try {
        parsed = JSON.parse(event.data);
    } catch {
        return undefined;
    }
    return { ...event, data: JSON.stringify(await screenAnswer(parsed, rules)) };
}
