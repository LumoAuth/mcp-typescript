// A small MCP server over Streamable HTTP for the proxy tests, written by
// hand so that a test can change its tools while it runs and can make it
// misbehave. It has no authentication of its own.
import '../../mcp/tests/network-guard.mjs';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';

export const tool = (name, description, extra = {}) => ({ name, description, inputSchema: { type: 'object' }, ...extra });

/**
 * `startFakeUpstream({ tools, answers })` -> `{ url, state, seen, push, close }`.
 *
 * - `state.tools`: the tool definitions, changeable at any time.
 * - `state.answers`: `'sse'` or `'json'`, how POST answers are sent.
 * - `state.lineEnd`: the line end of the event streams (`\n`, `\r\n` or `\r`).
 * - `state.listId(id)`: the id that a `tools/list` answer carries (default: the request's).
 * - `state.alsoSend`: messages added to every POST answer.
 * - `state.callAnswer(params)`: the `result` of a `tools/call`, or `{ error }` for a JSON-RPC error (default: `ran <name>`).
 * - `state.delayMs`: wait before a POST is answered.
 * - `state.hangUp`: close the connection of a POST without an answer.
 * - `seen`: every request (method, headers, parsed body).
 * - `push(message)`: send a message on every open GET stream.
 */
export async function startFakeUpstream({ tools = [], answers = 'sse' } = {}) {
    const state = {
        tools,
        answers,
        lineEnd: '\n',
        listId: (id) => id,
        alsoSend: [],
        pageSize: 0,
        jsonContentType: 'application/json',
        callAnswer: undefined,
        delayMs: 0,
        hangUp: false,
    };
    const seen = [];
    const streams = new Set();
    const sessions = new Set();

    const sse = (message) => `event: message${state.lineEnd}data: ${JSON.stringify(message)}${state.lineEnd}${state.lineEnd}`;

    function answerTo(message) {
        const { id, method, params } = message;
        if (method === 'initialize') {
            return {
                jsonrpc: '2.0',
                id,
                result: {
                    protocolVersion: params?.protocolVersion ?? '2025-06-18',
                    capabilities: { tools: { listChanged: true } },
                    serverInfo: { name: 'fake-upstream', version: '1.0.0' },
                },
            };
        }
        if (method === 'tools/list') {
            let page = state.tools;
            let nextCursor;
            if (state.pageSize > 0) {
                const start = Number(params?.cursor ?? 0);
                page = state.tools.slice(start, start + state.pageSize);
                if (start + state.pageSize < state.tools.length) nextCursor = String(start + state.pageSize);
            }
            return { jsonrpc: '2.0', id: state.listId(id), result: { tools: page, ...(nextCursor ? { nextCursor } : {}) } };
        }
        if (method === 'tools/call') {
            const own = state.callAnswer?.(params);
            if (own !== undefined) return own.error ? { jsonrpc: '2.0', id, error: own.error } : { jsonrpc: '2.0', id, result: own };
            const known = state.tools.some((entry) => entry.name === params?.name);
            return known
                ? { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `ran ${params.name}` }] } }
                : { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${params?.name}` } };
        }
        if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
        return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
    }

    const server = createServer((req, res) => {
        const chunks = [];
        req.on('data', (chunk) => chunks.push(chunk));
        req.on('end', async () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let body;
            try {
                body = text ? JSON.parse(text) : undefined;
            } catch {
                body = undefined;
            }
            seen.push({ method: req.method, url: req.url, headers: { ...req.headers }, body, text });
            if (req.url === '/health') {
                res.setHeader('content-type', 'application/json');
                res.end('{"ok":true}');
                return;
            }
            if (req.method === 'GET') {
                res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
                res.write(`: open${state.lineEnd}${state.lineEnd}`);
                streams.add(res);
                res.on('close', () => streams.delete(res));
                return;
            }
            if (req.method === 'DELETE') {
                sessions.delete(req.headers['mcp-session-id']);
                res.statusCode = 200;
                res.end();
                return;
            }
            const messages = Array.isArray(body) ? body : [body];
            const requests = messages.filter((message) => message && message.id !== undefined && message.method);
            if (requests.length === 0) {
                res.statusCode = 202;
                res.end();
                return;
            }
            if (state.hangUp) {
                req.socket.destroy();
                return;
            }
            if (state.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, state.delayMs));
            const replies = [...requests.map(answerTo), ...state.alsoSend];
            if (requests.some((message) => message.method === 'initialize')) {
                const id = randomUUID();
                sessions.add(id);
                res.setHeader('mcp-session-id', id);
            }
            if (state.answers === 'json') {
                res.setHeader('content-type', state.jsonContentType);
                res.end(JSON.stringify(Array.isArray(body) || replies.length > 1 ? replies : replies[0]));
                return;
            }
            res.writeHead(200, { 'content-type': 'text/event-stream' });
            res.end(replies.map(sse).join(''));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}/mcp`,
        state,
        seen,
        sessions,
        push(message) {
            for (const stream of streams) stream.write(sse(message));
        },
        close() {
            for (const stream of streams) stream.destroy();
            server.close();
            server.closeAllConnections?.();
        },
    };
}

/** The first JSON-RPC answer (a result or an error) of a proxy response, JSON or event stream. */
export async function rpcBody(response) {
    const text = await response.text();
    if ((response.headers.get('content-type') ?? '').includes('text/event-stream')) {
        return text
            .split('\n')
            .filter((line) => line.startsWith('data:'))
            .map((line) => JSON.parse(line.slice(5).trim()))
            .find((message) => 'result' in message || 'error' in message);
    }
    return JSON.parse(text);
}

/** Read an event stream until `predicate(message)` holds for a message; returns every message read. */
export async function readStreamUntil(response, predicate, timeoutMs = 3000) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const messages = [];
    let buffer = '';
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const left = deadline - Date.now();
        if (left <= 0) throw new Error('timed out reading the event stream');
        const { value, done } = await Promise.race([
            reader.read(),
            new Promise((_, reject) => setTimeout(() => reject(new Error('timed out reading the event stream')), left)),
        ]);
        if (done) return messages;
        buffer += decoder.decode(value, { stream: true });
        let end;
        while ((end = buffer.indexOf('\n\n')) >= 0) {
            const event = buffer.slice(0, end);
            buffer = buffer.slice(end + 2);
            const data = event
                .split('\n')
                .filter((line) => line.startsWith('data:'))
                .map((line) => line.slice(5).trim())
                .join('\n');
            if (!data) continue;
            const message = JSON.parse(data);
            messages.push(message);
            if (predicate(message)) {
                await reader.cancel().catch(() => undefined);
                return messages;
            }
        }
    }
}
