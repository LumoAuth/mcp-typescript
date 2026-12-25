import { readSse } from './sse';

/**
 * The proxy's own `tools/list` requests to the upstream MCP server.
 *
 * The proxy asks for the tool list itself in three cases: at start-up, when
 * the upstream says that its list changed, and when a caller names a tool
 * that the proxy has not seen in a list. These requests never carry a
 * caller's token. They carry the session id and the protocol version of the
 * session that they belong to, and the identity headers of that session's
 * caller when the proxy sends identity headers.
 */

export interface UpstreamSession {
    /** `Mcp-Session-Id` of the session to ask in, when the upstream uses sessions. */
    sessionId?: string;
    /** `MCP-Protocol-Version` of that session. */
    protocolVersion?: string;
    /** `X-LumoAuth-*` identity headers of the session's caller. */
    identity?: Record<string, string>;
}

export interface UpstreamListOptions {
    fetch?: typeof globalThis.fetch;
    /** Milliseconds for the whole list, pages included. Default 10000. */
    timeoutMs?: number;
}

const MAX_PAGES = 50;
const MAX_TOOLS = 5000;
let sequence = 0;

/** An id that no MCP client uses: the answer cannot be taken for a client's. */
function nextId(): string {
    sequence += 1;
    return `lumoauth-inventory-${process.pid}-${sequence}`;
}

interface Answer {
    result?: Record<string, unknown>;
    error?: { message?: unknown };
}

async function rpc(
    url: string,
    session: UpstreamSession,
    message: Record<string, unknown>,
    fetchFn: typeof globalThis.fetch,
    signal: AbortSignal,
): Promise<{ answer?: Answer; response: Response }> {
    const headers: Record<string, string> = {
        ...(session.identity ?? {}),
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'accept-encoding': 'identity',
    };
    if (session.sessionId) headers['mcp-session-id'] = session.sessionId;
    if (session.protocolVersion) headers['mcp-protocol-version'] = session.protocolVersion;
    const response = await fetchFn(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(message),
        redirect: 'manual',
        signal,
    });
    if (message.id === undefined) {
        await response.body?.cancel().catch(() => undefined);
        return { response };
    }
    if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new Error(`the MCP server answered HTTP ${response.status} to ${String(message.method)}`);
    }
    const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
    const mine = (candidate: unknown): candidate is Answer =>
        typeof candidate === 'object' && candidate !== null && (candidate as { id?: unknown }).id === message.id;
    if (contentType.includes('text/event-stream') && response.body) {
        for await (const event of readSse(response.body)) {
            if (event.data === undefined || event.data.trim() === '') continue;
            let parsed: unknown;
            try {
                parsed = JSON.parse(event.data);
            } catch {
                continue;
            }
            const found = (Array.isArray(parsed) ? parsed : [parsed]).find(mine);
            if (found) {
                await response.body.cancel().catch(() => undefined);
                return { answer: found, response };
            }
        }
        throw new Error(`the MCP server closed the stream without an answer to ${String(message.method)}`);
    }
    const parsed: unknown = await response.json();
    const found = (Array.isArray(parsed) ? parsed : [parsed]).find(mine);
    if (!found) throw new Error(`the MCP server sent no answer to ${String(message.method)}`);
    return { answer: found, response };
}

function resultOf(answer: Answer | undefined, method: string): Record<string, unknown> {
    if (!answer || typeof answer.result !== 'object' || answer.result === null) {
        const detail = typeof answer?.error?.message === 'string' ? `: ${answer.error.message}` : '';
        throw new Error(`the MCP server refused ${method}${detail}`);
    }
    return answer.result;
}

/** The whole tool list of the upstream, every page of it. Throws when the upstream does not give one. */
export async function listUpstreamTools(url: string, session: UpstreamSession = {}, options: UpstreamListOptions = {}): Promise<unknown[]> {
    const fetchFn = options.fetch ?? globalThis.fetch;
    const signal = AbortSignal.timeout(options.timeoutMs ?? 10_000);
    const tools: unknown[] = [];
    let cursor: unknown;
    for (let page = 0; page < MAX_PAGES; page++) {
        const message: Record<string, unknown> = { jsonrpc: '2.0', id: nextId(), method: 'tools/list' };
        if (cursor !== undefined) message.params = { cursor };
        const { answer } = await rpc(url, session, message, fetchFn, signal);
        const result = resultOf(answer, 'tools/list');
        if (!Array.isArray(result.tools)) throw new Error('the MCP server sent a tools/list result without tools');
        tools.push(...(result.tools as unknown[]));
        if (tools.length > MAX_TOOLS) throw new Error(`the MCP server lists more than ${MAX_TOOLS} tools`);
        cursor = result.nextCursor;
        if (cursor === undefined || cursor === null || cursor === '') return tools;
    }
    throw new Error(`the tool list of the MCP server has more than ${MAX_PAGES} pages`);
}

/**
 * Read the tool list as a client of its own: open a session, list the
 * tools, close the session. For the start-up of the proxy, before any
 * caller has a session. No identity headers and no token are sent.
 */
export async function readUpstreamToolsAsClient(
    url: string,
    clientInfo: { name: string; version: string },
    options: UpstreamListOptions = {},
): Promise<unknown[]> {
    const fetchFn = options.fetch ?? globalThis.fetch;
    const timeoutMs = options.timeoutMs ?? 5000;
    const signal = AbortSignal.timeout(timeoutMs);
    const session: UpstreamSession = {};
    const { answer, response } = await rpc(
        url,
        session,
        {
            jsonrpc: '2.0',
            id: nextId(),
            method: 'initialize',
            params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo },
        },
        fetchFn,
        signal,
    );
    const result = resultOf(answer, 'initialize');
    session.sessionId = response.headers.get('mcp-session-id') ?? undefined;
    if (typeof result.protocolVersion === 'string') session.protocolVersion = result.protocolVersion;
    try {
        await rpc(url, session, { jsonrpc: '2.0', method: 'notifications/initialized' }, fetchFn, signal);
        return await listUpstreamTools(url, session, { fetch: fetchFn, timeoutMs });
    } finally {
        if (session.sessionId) {
            const headers: Record<string, string> = { 'mcp-session-id': session.sessionId };
            if (session.protocolVersion) headers['mcp-protocol-version'] = session.protocolVersion;
            await fetchFn(url, { method: 'DELETE', headers, redirect: 'manual', signal: AbortSignal.timeout(2000) })
                .then((gone) => gone.body?.cancel())
                .catch(() => undefined);
        }
    }
}
