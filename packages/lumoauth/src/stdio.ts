import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
    LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    isInitializeRequest,
    type JSONRPCMessage,
} from '@modelcontextprotocol/sdk/types.js';
import { filterToolList, type LumoAuthInfo, type LumoCaller, type LumoMcpAuth } from '@lumoauth/mcp';
import type { CallOutcomes } from './outcomes';

/**
 * Serves a stdio MCP server over Streamable HTTP: one child process per MCP
 * session, so callers never share a process, and each session belongs to
 * the caller that opened it.
 *
 * The HTTP side is the MCP SDK's own transport. A client that asks for a
 * protocol revision the transport does not serve gets the latest one it
 * does, through normal version negotiation.
 *
 * With `auth`, the bridge screens every tool list of the child: tool
 * pinning, the local rules and LumoAuth's per-tool policy. With a server
 * key it also reads the child's tool list itself, once the client has
 * finished the handshake and whenever the child says that its list changed.
 */

export interface StdioBridgeOptions {
    command: string[];
    /** The LumoAuth integration: tool lists are screened with it (tool pinning, per-tool policy). */
    auth?: LumoMcpAuth;
    /** With `auth`: `true` always asks LumoAuth's per-tool policy; else the policy follows the registration (see `ProxyOptions.toolPolicy`). */
    toolPolicy?: boolean;
    /** Without `auth`: filters `tools/list` answers by name; returns the allowed names. */
    filterTools?: (caller: LumoCaller, names: string[]) => Promise<Set<string>>;
    log?: (line: string) => void;
}

/** A `tools/list` request of the bridge itself, with the pages read so far. */
interface OwnList {
    tools: unknown[];
    done: () => void;
}

interface Session {
    http: StreamableHTTPServerTransport;
    child: StdioClientTransport;
    owner: string;
    /** `tools/list` requests in flight: JSON-encoded id → who asked, and whether for a later page. */
    listRequests: Map<string, { info: LumoAuthInfo; paged: boolean }>;
    /** The verified caller of the last message of this session. */
    lastInfo?: LumoAuthInfo;
    /** The bridge's own `tools/list` requests in flight, by id. */
    own: Map<string, OwnList>;
    /** The bridge's own read of the tool list, while it runs. */
    reading?: Promise<void>;
    /** When that read last started (ms). */
    readAt: number;
    /** Progress tokens in flight → the request they report on. */
    progress: Map<string | number, string | number>;
    /** Tool calls that the proxy decided and whose answers have not come yet (outcome reports). */
    outcomes: Set<CallOutcomes>;
}

type MessageRecord = Record<string, unknown> & { id?: string | number; method?: string; params?: Record<string, unknown> };

function principal(caller: LumoCaller): string {
    return JSON.stringify([caller.issuer, caller.sub, caller.clientId ?? null]);
}

function jsonRpcError(res: ServerResponse, status: number, message: string): void {
    const body = JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message } });
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(body);
}

export class StdioBridge {
    private readonly sessions = new Map<string, Session>();
    private readonly log: (line: string) => void;

    constructor(private readonly options: StdioBridgeOptions) {
        this.log = options.log ?? ((line) => console.error(line));
    }

    /** `true` when the bridge reads the child's tool list itself: a server key is set, or the registration asks for one. */
    private get watching(): boolean {
        const auth = this.options.auth;
        return auth !== undefined && (auth.hasServerKey || auth.serverKeyRequired);
    }

    /**
     * Read the tool list of the session's child into the inventory, for a
     * call that names a tool which no list has shown. At most one read in 5
     * seconds for a session.
     */
    async loadTools(sessionId: string | undefined): Promise<void> {
        const session = sessionId === undefined ? undefined : this.sessions.get(sessionId);
        if (!session || !this.watching) return;
        if (session.reading) return session.reading;
        if (Date.now() - session.readAt < 5000) return;
        return this.readTools(session);
    }

    /** Ask the child for its tool list, as the bridge itself. */
    private readTools(session: Session): Promise<void> {
        if (session.reading) return session.reading;
        session.readAt = Date.now();
        const reading = new Promise<void>((resolve) => {
            let timer: ReturnType<typeof setTimeout> | undefined;
            const done = () => {
                if (timer) clearTimeout(timer);
                resolve();
            };
            timer = setTimeout(done, 10_000);
            timer.unref?.();
            this.askPage(session, { tools: [], done }, undefined);
        }).finally(() => {
            if (session.reading === reading) session.reading = undefined;
        });
        session.reading = reading;
        return reading;
    }

    private askPage(session: Session, list: OwnList, cursor: unknown): void {
        // An id that no MCP client uses, so the answer is never taken for a client's.
        const id = `lumoauth-inventory-${randomUUID()}`;
        session.own.set(id, list);
        const message = { jsonrpc: '2.0', id, method: 'tools/list', ...(cursor === undefined ? {} : { params: { cursor } }) };
        session.child.send(message as JSONRPCMessage).catch((error: unknown) => {
            session.own.delete(id);
            this.log(`lumoauth: cannot read the tool list of the stdio server: ${(error as Error).message}`);
            list.done();
        });
    }

    /** An answer to one of the bridge's own requests. It is not passed on to the client. */
    private takeOwnAnswer(session: Session, id: string, record: MessageRecord): void {
        const list = session.own.get(id) as OwnList;
        session.own.delete(id);
        const result = record.result as { tools?: unknown; nextCursor?: unknown } | undefined;
        if (!result || !Array.isArray(result.tools)) {
            this.log('lumoauth: the stdio server did not answer tools/list with a tool list');
            list.done();
            return;
        }
        list.tools.push(...(result.tools as unknown[]));
        const more = result.nextCursor !== undefined && result.nextCursor !== null && result.nextCursor !== '';
        if (more && list.tools.length < 5000) {
            this.askPage(session, list, result.nextCursor);
            return;
        }
        this.options.auth?.inventory.observe(list.tools, { complete: !more });
        list.done();
    }

    /** `true` when `sessionId` is a session of this bridge that `caller` opened. */
    owns(sessionId: string, caller: LumoCaller): boolean {
        return this.sessions.get(sessionId)?.owner === principal(caller);
    }

    /**
     * Pass one HTTP request to the session's child. `outcomes` holds the
     * tool calls of the request that the proxy decided: the bridge gives it
     * the child's answers, so that LumoAuth learns what became of each call.
     */
    async handle(req: IncomingMessage, res: ServerResponse, info: LumoAuthInfo, body: unknown, outcomes?: CallOutcomes): Promise<void> {
        const caller = info.extra.caller;
        const request = req as IncomingMessage & { auth?: LumoAuthInfo };
        request.auth = info;
        const sessionId = req.headers['mcp-session-id'];
        if (typeof sessionId === 'string') {
            const session = this.sessions.get(sessionId);
            if (!session || session.owner !== principal(caller)) {
                outcomes?.end('not_run', 'upstream_unreachable');
                jsonRpcError(res, 404, 'Session not found');
                return;
            }
            if (outcomes && outcomes.size > 0) {
                session.outcomes.add(outcomes);
                outcomes.start();
            }
            await session.http.handleRequest(request, res, body);
            return;
        }
        // No session: the child receives nothing of this request.
        outcomes?.end('not_run', 'upstream_unreachable');
        if (req.method !== 'POST' || !isInitializeRequest(body)) {
            jsonRpcError(res, 400, 'Bad Request: start a session with an initialize request');
            return;
        }
        const params = (body as { params: { protocolVersion: string } }).params;
        if (!SUPPORTED_PROTOCOL_VERSIONS.includes(params.protocolVersion)) {
            params.protocolVersion = LATEST_PROTOCOL_VERSION;
        }
        const session = await this.open(principal(caller));
        await session.http.handleRequest(request, res, body);
    }

    private async open(owner: string): Promise<Session> {
        const [command, ...args] = this.options.command;
        const env: Record<string, string> = { ...getDefaultEnvironment() };
        for (const [name, value] of Object.entries(process.env)) if (value !== undefined) env[name] = value;
        const child = new StdioClientTransport({ command, args, env, stderr: 'inherit' });
        let session: Session | undefined;
        const http = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (id) => {
                if (session) this.sessions.set(id, session);
            },
            onsessionclosed: (id) => {
                this.sessions.delete(id);
                void child.close();
            },
        });
        session = { http, child, owner, listRequests: new Map(), progress: new Map(), own: new Map(), readAt: 0, outcomes: new Set() };
        const current = session;

        http.onmessage = (message, extra) => {
            const record = message as MessageRecord;
            const info = extra?.authInfo as LumoAuthInfo | undefined;
            if (info?.extra?.caller) {
                current.lastInfo = info;
                if (record.method === 'tools/list' && record.id !== undefined && (this.options.auth || this.options.filterTools)) {
                    const cursor = record.params?.cursor;
                    current.listRequests.set(JSON.stringify(record.id), { info, paged: cursor !== undefined && cursor !== null });
                }
            }
            const meta = record.params?._meta as { progressToken?: string | number } | undefined;
            if (meta?.progressToken !== undefined && record.id !== undefined) current.progress.set(meta.progressToken, record.id);
            child.send(message).catch((error: unknown) => this.log(`lumoauth: cannot reach the stdio server: ${(error as Error).message}`));
            // The handshake is done: the bridge reads the tool list itself,
            // so that the inventory does not wait for a client to ask.
            if (record.method === 'notifications/initialized' && this.watching) void this.readTools(current);
        };
        child.onmessage = (message) => {
            void this.relay(current, message);
        };
        http.onclose = () => {
            void child.close();
        };
        child.onclose = () => {
            // The child stopped: the calls that it did not answer may have run.
            for (const waiting of current.outcomes) waiting.end('failed', 'upstream_unreachable');
            current.outcomes.clear();
            void http.close();
        };
        child.onerror = (error) => this.log(`lumoauth: stdio server error: ${error.message}`);
        await child.start();
        await http.start();
        return current;
    }

    private async relay(session: Session, message: JSONRPCMessage): Promise<void> {
        const record = message as MessageRecord;
        let outgoing: JSONRPCMessage = message;
        if (record.id !== undefined && !('method' in record)) {
            if (typeof record.id === 'string' && session.own.has(record.id)) {
                this.takeOwnAnswer(session, record.id, record);
                return;
            }
            // A response: the outcome of a tool call that the proxy decided.
            for (const waiting of session.outcomes) {
                waiting.message(record);
                if (waiting.size === 0) session.outcomes.delete(waiting);
            }
            // Screen tools/list answers, forget its progress token.
            const key = JSON.stringify(record.id);
            const pending = session.listRequests.get(key);
            session.listRequests.delete(key);
            const result = record.result as { tools?: Array<{ name?: unknown }>; nextCursor?: unknown } | undefined;
            const auth = this.options.auth;
            if (result && Array.isArray(result.tools)) {
                // With a server key, whatever has the shape of a tool list is
                // screened, also when its id matches no tools/list request.
                const info = pending?.info ?? (this.watching ? session.lastInfo : undefined);
                if (auth && (pending || this.watching)) {
                    const whole = Boolean(pending) && !pending?.paged && (result.nextCursor === undefined || result.nextCursor === null);
                    const tools = await filterToolList({ auth, info, tools: result.tools, complete: whole, policy: this.options.toolPolicy ?? false });
                    outgoing = { ...record, result: { ...result, tools } } as unknown as JSONRPCMessage;
                } else if (pending && this.options.filterTools) {
                    const names = result.tools.map((tool) => (typeof tool.name === 'string' ? tool.name : ''));
                    const allowed = await this.options.filterTools(pending.info.extra.caller, names);
                    outgoing = {
                        ...record,
                        result: { ...result, tools: result.tools.filter((t) => typeof t.name === 'string' && allowed.has(t.name)) },
                    } as unknown as JSONRPCMessage;
                }
            }
            for (const [token, requestId] of session.progress) if (requestId === record.id) session.progress.delete(token);
        }
        if (record.method === 'notifications/tools/list_changed' && this.watching) {
            this.log('lumoauth: the stdio server says that its tool list changed; reading the list');
            // A read that is under way may have the old list: read once more after it.
            void (session.reading ?? Promise.resolve()).then(() => this.readTools(session));
        }
        let relatedRequestId: string | number | undefined;
        if (record.method === 'notifications/progress') {
            const token = (record.params as { progressToken?: string | number } | undefined)?.progressToken;
            if (token !== undefined) relatedRequestId = session.progress.get(token);
        }
        await session.http
            .send(outgoing, relatedRequestId !== undefined ? { relatedRequestId } : undefined)
            .catch((error: unknown) => this.log(`lumoauth: cannot deliver a message to the client: ${(error as Error).message}`));
    }

    async close(): Promise<void> {
        await Promise.all([...this.sessions.values()].map((s) => s.http.close()));
        this.sessions.clear();
    }
}
