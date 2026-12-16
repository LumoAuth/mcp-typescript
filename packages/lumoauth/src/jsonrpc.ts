/**
 * Just enough JSON-RPC to enforce per-tool policy in front of a server
 * whose code we do not touch: find `tools/call` and `tools/list` requests
 * in a request body, answer a refused call, and filter `tools/list` results
 * in JSON and Server-Sent Events responses.
 *
 * The decision is only worth something when the MCP server reads the same
 * message as we do. So a body that this module cannot read for certain is a
 * refusal, never "no tool call found": see `unreadable` below.
 */

import { InsufficientAuthorizationDetailsError, type AuthorizationDetail } from '@lumoauth/mcp';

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
    /** `tools/call` requests: id and tool name. */
    toolCalls: Array<{ id: JsonRpcId; name: string }>;
    /** Ids (JSON-encoded) of `tools/list` requests, whose results get filtered. */
    toolListIds: Set<string>;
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
function fold(key: string): string {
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
        result.toolCalls.push({ id: asId(id), name: fields.name });
    } else if (method === 'tools/list' && id !== undefined) {
        result.toolListIds.add(JSON.stringify(id));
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
    const result: Inspection = { toolCalls: [], toolListIds: new Set(), isBatch: false };
    const refuse = (unreadable: Unreadable): Inspection => ({
        toolCalls: [],
        toolListIds: new Set(),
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

/** A refused `tools/call`: an error result the model can read. */
export function refusedToolResult(id: JsonRpcId, message: string): Record<string, unknown> {
    return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: message }], isError: true } };
}

/**
 * A refused `tools/call` due to missing JIT / RFC 9396 `authorization_details`.
 * The hint is ONE object, as LumoAuth's own error and `POST /jit/request` use.
 */
export function refusedJitToolResult(
    id: JsonRpcId,
    tool: string,
    requiredDetails: AuthorizationDetail[],
    jitTokenError?: string,
): { body: Record<string, unknown>; headerValue: string } {
    const refusal = new InsufficientAuthorizationDetailsError(tool, requiredDetails, undefined, jitTokenError);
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

type Decide = (toolNames: string[]) => Promise<Set<string>>;

/** Filter the tools of one JSON-RPC message when it answers a `tools/list` request. */
async function filterMessage(message: unknown, ids: Set<string>, decide: Decide): Promise<unknown> {
    if (typeof message !== 'object' || message === null) return message;
    const response = message as { id?: unknown; result?: { tools?: unknown } };
    if (!ids.has(JSON.stringify(response.id)) || !Array.isArray(response.result?.tools)) return message;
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
