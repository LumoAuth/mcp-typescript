import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';
import {
    INACTIVE_TOKEN_MESSAGE,
    LumoAuthChallenge,
    authorizeToolCall,
    filterToolList,
    parseTraceparent,
    policyAllowedNames,
    printable,
    reportToolOutcome,
    requestTraceparent,
    writeChallenge,
    type AuthorizationDetail,
    type LumoAuthInfo,
    type LumoCaller,
    type LumoMcpAuth,
    type SimpleResponse,
    type ToolCallDecision,
} from '@lumoauth/mcp';
import {
    filterJsonBody,
    filterSseEvent,
    inspect,
    limitMeta,
    looksLikeToolList,
    refusedJitToolResult,
    refusedToolResult,
    screenAnswer,
    screenSseEvent,
    unreadableBody,
    type AnswerRules,
    type Inspection,
    type JsonRpcId,
} from './jsonrpc';
import { CallOutcomes, amountFromArguments, unansweredOutcome, type AmountArguments, type DecidedCall } from './outcomes';
import { isPublicRequest } from './public-path';
import { readSse, writeSse } from './sse';
import type { StdioBridge } from './stdio';
import { listUpstreamTools, type UpstreamSession } from './upstream-tools';

/**
 * An authenticating reverse proxy for an MCP server that has no
 * authentication of its own.
 *
 * Protocol-agnostic on purpose: it reads JSON-RPC only to apply the
 * per-tool policy, and streams everything else, so it works with any MCP
 * revision and any server implementation.
 *
 * - Serves the RFC 9728 discovery document and answers `401` challenges.
 * - Verifies LumoAuth tokens (Bearer and DPoP) before anything reaches the
 *   upstream, and never forwards them: the upstream gets the verified
 *   identity in `X-LumoAuth-*` headers instead (token passthrough is
 *   forbidden by the MCP specification).
 * - Binds each `Mcp-Session-Id` to the caller that opened it.
 * - With the tool policy on, refuses `tools/call` for tools LumoAuth does
 *   not allow and removes them from `tools/list` answers.
 * - With a server key (`LUMOAUTH_MCP_SERVER_KEY`), pins the tools: it hashes
 *   every tool definition that the upstream lists and reports the list to
 *   LumoAuth. In the mode `enforce`, a tool that is new or changed is left
 *   out of `tools/list` answers and its calls are refused, until an
 *   administrator approves it. LumoAuth also confirms each token (the stop
 *   check), and the per-tool policy follows the registration's switch.
 * - With a server key, the tool policy or `jit` on, refuses a request body
 *   that it cannot read for certain, because no rule could be applied to it.
 * - Redeems a person's approval at LumoAuth before the call reaches the
 *   upstream: the approval is for the exact call that the client sent, and
 *   a used approval does not run a tool again.
 * - With a server key, tells LumoAuth what became of each call that
 *   LumoAuth allowed (see ./outcomes). Arguments, results and error
 *   messages never leave the proxy for that.
 */

export interface ProxyOptions {
    auth: LumoMcpAuth;
    /** Absolute URL of the upstream MCP endpoint, e.g. `http://127.0.0.1:8000/mcp`. */
    upstream?: string;
    /** Serve a stdio MCP server instead of forwarding to an upstream URL. */
    bridge?: StdioBridge;
    /** Public path of the MCP endpoint on this proxy, e.g. `/mcp`. */
    path: string;
    /**
     * `true`: always ask LumoAuth's per-tool policy. `false`: with a server
     * key the policy follows the switch on the registration; without one it
     * is off.
     */
    toolPolicy: boolean;
    /** Send `X-LumoAuth-*` identity headers to the upstream. */
    identityHeaders: boolean;
    /** Paths forwarded without authentication (health checks). */
    publicPaths: string[];
    /** Optional per-tool JIT / RAR `authorization_details` requirements. */
    jit?: Record<string, string | AuthorizationDetail | AuthorizationDetail[]>;
    /**
     * Per tool: the names of the arguments that hold the amount and the
     * currency of a call (`--jit-amount`). The proxy sends both values when
     * it redeems an approval, and LumoAuth refuses a call above the approved amount.
     */
    jitAmount?: Record<string, AmountArguments>;
    /**
     * Optional Token Vault connections (`{ providerSlug: connectionId }`) whose
     * short-lived outbound tokens are injected as `X-LumoAuth-Vault-<Slug>-Token`
     * headers on upstream requests.
     */
    vaultConnections?: Record<string, string>;
    /** Largest request body to buffer (default 4 MiB). */
    maxBodyBytes?: number;
    log?: (line: string) => void;
    /** Called for each tool call that LumoAuth allowed or refused (`lumoauth dev` prints them). */
    onDecision?: (call: { tool: string; allowed: boolean; approval: boolean; reason?: string }) => void;
}

// Hop-by-hop and length headers are never copied; fetch decodes bodies, so
// content-encoding is dropped from upstream answers too.
const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'];
const REQUEST_DROP = new Set([...HOP_BY_HOP, 'host', 'content-length', 'authorization', 'dpop', 'accept-encoding']);
// The upstream does not say where a client signs in: its WWW-Authenticate
// could name another authorization server.
const RESPONSE_DROP = new Set([...HOP_BY_HOP, 'content-length', 'content-encoding', 'set-cookie', 'www-authenticate']);
const IDENTITY_PREFIX = 'x-lumoauth-';

const MAX_SESSIONS = 50_000;
const MAX_SESSIONS_OF_OWNER = 1000;

class SessionOwners {
    private readonly owners = new Map<string, string>();
    /** The sessions of each owner, oldest first. */
    private readonly byOwner = new Map<string, Set<string>>();

    /** `true` when `owner` may use `sessionId`; an unknown session is bound to it. */
    claim(sessionId: string, owner: string): boolean {
        const current = this.owners.get(sessionId);
        if (current === undefined) {
            this.bind(sessionId, owner);
            return true;
        }
        return current === owner;
    }

    bind(sessionId: string, owner: string): void {
        this.forget(sessionId);
        // A caller with many sessions loses its own oldest one, never the
        // session of somebody else, whom a later request could then replace.
        const mine = this.byOwner.get(owner);
        if (mine && mine.size >= MAX_SESSIONS_OF_OWNER) this.forgetOldest(mine);
        if (this.owners.size >= MAX_SESSIONS) this.forgetOldest(this.owners.keys());
        this.owners.set(sessionId, owner);
        const sessions = this.byOwner.get(owner);
        if (sessions) sessions.add(sessionId);
        else this.byOwner.set(owner, new Set([sessionId]));
    }

    forget(sessionId: string): void {
        const owner = this.owners.get(sessionId);
        if (owner === undefined) return;
        this.owners.delete(sessionId);
        const sessions = this.byOwner.get(owner);
        sessions?.delete(sessionId);
        if (sessions?.size === 0) this.byOwner.delete(owner);
    }

    private forgetOldest(sessions: Iterable<string>): void {
        for (const sessionId of sessions) {
            this.forget(sessionId);
            return;
        }
    }
}

function principal(caller: LumoCaller): string {
    return JSON.stringify([caller.issuer, caller.sub, caller.clientId ?? null]);
}

/** The entry of `name` in a table of settings by tool name. A tool name such as `constructor` finds nothing. */
function own<T>(table: Record<string, T> | undefined, name: string): T | undefined {
    return table !== undefined && Object.prototype.hasOwnProperty.call(table, name) ? table[name] : undefined;
}

function headerOf(req: IncomingMessage, name: string): string | undefined {
    const value = req.headers[name];
    return Array.isArray(value) ? value[0] : value;
}

function writeSimple(res: ServerResponse, response: SimpleResponse): void {
    res.statusCode = response.status;
    for (const [name, value] of Object.entries(response.headers)) res.setHeader(name, value);
    res.end(response.body);
}

function writeJson(res: ServerResponse, status: number, body: unknown): void {
    const text = JSON.stringify(body);
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Length', Buffer.byteLength(text));
    res.end(text);
}

class BodyTooLargeError extends Error {}

async function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
        size += (chunk as Buffer).length;
        if (size > limit) throw new BodyTooLargeError();
        chunks.push(chunk as Buffer);
    }
    return Buffer.concat(chunks);
}

async function* sseEvents(body: ReadableStream<Uint8Array>, transform: (event: string) => Promise<string>) {
    const decoder = new TextDecoder();
    let buffer = '';
    for await (const chunk of Readable.fromWeb(body as unknown as NodeReadableStream<Uint8Array>)) {
        buffer += decoder.decode(chunk as Uint8Array, { stream: true });
        let match: RegExpExecArray | null;
        while ((match = /\r?\n\r?\n/.exec(buffer)) !== null) {
            const event = buffer.slice(0, match.index);
            buffer = buffer.slice(match.index + match[0].length);
            yield (await transform(event)) + match[0];
        }
    }
    buffer += decoder.decode();
    if (buffer) yield buffer;
}

/** The events of an upstream stream, each read, screened and written again in one plain form. */
async function* screenedSse(body: ReadableStream<Uint8Array>, rules: AnswerRules, log: (line: string) => void) {
    let warned = false;
    for await (const event of readSse(body)) {
        const screened = await screenSseEvent(event, rules);
        if (screened) {
            yield writeSse(screened);
        } else if (!warned) {
            warned = true;
            log('lumoauth: dropped an event of the MCP server: its data is not JSON, so no tool rule could be applied to it');
        }
    }
}

/**
 * The tool names, of `names`, that LumoAuth's per-tool policy lets `caller`
 * run. With a server key this is one question for the whole list; without
 * one, each tool is asked on its own, 8 at a time.
 */
export async function allowedToolNames(auth: LumoMcpAuth, caller: LumoCaller, names: string[]): Promise<Set<string>> {
    return policyAllowedNames(auth, caller, names, true);
}

/** The `X-LumoAuth-*` headers that tell the upstream who the verified caller is. */
export function identityHeadersFor(caller: LumoCaller): Record<string, string> {
    const headers: Record<string, string> = {
        'x-lumoauth-subject': caller.sub,
        'x-lumoauth-subject-type': caller.isAgent ? 'agent' : 'user',
    };
    if (caller.agentId) headers['x-lumoauth-agent-id'] = caller.agentId;
    if (caller.actor) headers['x-lumoauth-actor'] = caller.actor;
    if (caller.clientId) headers['x-lumoauth-client-id'] = caller.clientId;
    headers['x-lumoauth-scopes'] = caller.scopes.join(' ');
    if (caller.traceId) headers['x-lumoauth-trace-id'] = caller.traceId;
    if (caller.isJit) headers['x-lumoauth-is-jit'] = 'true';
    return headers;
}

/** Milliseconds between two reads of the upstream's tool list that a call for an unknown tool starts. */
const UNKNOWN_TOOL_REFRESH_MS = 5000;

export function createSecureProxy(options: ProxyOptions): Server {
    const { auth } = options;
    const log = options.log ?? ((line: string) => console.error(line));
    if (!options.upstream && !options.bridge) throw new Error('createSecureProxy needs an upstream URL or a stdio bridge');
    const upstream = new URL(options.upstream ?? 'http://stdio.invalid/');
    const maxBody = options.maxBodyBytes ?? 4 * 1024 * 1024;
    const sessions = new SessionOwners();

    /** `true` when the proxy reads every body: a server key is set, or the registration asks for one. */
    const watching = () => auth.hasServerKey || auth.serverKeyRequired;

    // ── The proxy's own reads of the upstream's tool list ─────────────

    let refreshing: Promise<void> | undefined;
    let queued: UpstreamSession | undefined;
    let lastRefreshAt = 0;
    let refreshFailed = false;

    /**
     * Read the tool list from the upstream, in `session`, and hand it to
     * the inventory. One read runs at a time. `force` (the upstream said
     * that its list changed) runs one more read after the current one.
     */
    function refreshTools(session: UpstreamSession, force: boolean): Promise<void> {
        if (options.bridge || !options.upstream) return Promise.resolve();
        if (refreshing) {
            if (force) queued = session;
            return refreshing;
        }
        if (!force && Date.now() - lastRefreshAt < UNKNOWN_TOOL_REFRESH_MS) return Promise.resolve();
        lastRefreshAt = Date.now();
        refreshing = listUpstreamTools(targetFor(options.path, ''), session)
            .then((tools) => {
                refreshFailed = false;
                auth.inventory.observe(tools, { complete: true });
            })
            .catch((error: unknown) => {
                if (!refreshFailed) log(`lumoauth: cannot read the tool list of the MCP server: ${(error as Error).message}`);
                refreshFailed = true;
            })
            .finally(() => {
                refreshing = undefined;
                if (queued) {
                    const next = queued;
                    queued = undefined;
                    void refreshTools(next, true);
                }
            });
        return refreshing;
    }

    function sessionOf(req: IncomingMessage, caller: LumoCaller, sessionId = headerOf(req, 'mcp-session-id')): UpstreamSession {
        return {
            sessionId,
            protocolVersion: headerOf(req, 'mcp-protocol-version'),
            identity: options.identityHeaders ? identityHeadersFor(caller) : undefined,
        };
    }

    /** The answer to a refused `tools/call`. */
    async function writeRefusal(
        res: ServerResponse,
        decision: ToolCallDecision,
        refused: { id: JsonRpcId; name: string },
        inspection: Inspection,
    ): Promise<void> {
        if (decision.reason === 'token_inactive') {
            // The token was stopped at LumoAuth: the client must get a new one.
            writeChallenge(res, auth.challenge(await auth.ready(), 401, { error: 'invalid_token', description: INACTIVE_TOKEN_MESSAGE }));
            return;
        }
        // Batches (MCP 2025-03-26 only) are refused whole.
        const ids = inspection.isBatch ? inspection.toolCalls.map((call) => call.id) : [refused.id];
        let bodies: Array<Record<string, unknown>>;
        if (decision.missingDetails) {
            const details = decision.missingDetails;
            // An approval that LumoAuth did not confirm has its own sentence (decision.message).
            const first = refusedJitToolResult(refused.id, refused.name, details, decision.jitTokenError, decision.message);
            res.setHeader('Insufficient-Authorization-Details', first.headerValue);
            bodies = ids.map((id) => refusedJitToolResult(id, refused.name, details, decision.jitTokenError, decision.message).body);
        } else {
            const message = decision.message ?? `Tool '${refused.name}' is refused.`;
            const meta = limitMeta(decision);
            if (decision.retryAfter !== undefined) res.setHeader('Retry-After', String(decision.retryAfter));
            bodies = ids.map((id) => refusedToolResult(id, message, meta));
        }
        writeJson(res, 200, inspection.isBatch ? bodies : bodies[0]);
    }

    function targetFor(pathname: string, search: string): string {
        const target = new URL(upstream.href);
        target.pathname = pathname === options.path ? upstream.pathname : pathname;
        target.search = search;
        return target.href;
    }

    async function forward(
        req: IncomingMessage,
        res: ServerResponse,
        url: URL,
        body: Buffer | undefined,
        info: LumoAuthInfo | undefined,
        inspection: Inspection | undefined,
        outcomes?: CallOutcomes,
    ): Promise<void> {
        const caller = info?.extra.caller;
        const headers = new Headers();
        for (const [name, value] of Object.entries(req.headers)) {
            const lower = name.toLowerCase();
            // CGI, WSGI and PHP read `x_lumoauth_subject` and `x-lumoauth-subject` as one name.
            const read = lower.replace(/_/g, '-');
            if (value === undefined || REQUEST_DROP.has(read) || read.startsWith(IDENTITY_PREFIX)) continue;
            for (const item of Array.isArray(value) ? value : [value]) headers.append(lower, item);
        }
        headers.set('accept-encoding', 'identity');
        if (req.headers.host) headers.set('x-forwarded-host', req.headers.host);
        const remote = req.socket.remoteAddress;
        if (remote) headers.set('x-forwarded-for', [headerOf(req, 'x-forwarded-for'), remote].filter(Boolean).join(', '));
        if (caller && options.identityHeaders) {
            for (const [name, value] of Object.entries(identityHeadersFor(caller))) headers.set(name, value);
        }
        // The trace context that the calls to LumoAuth carried goes to the
        // upstream too. A traceparent header of the client is passed on as it is.
        if (caller?.traceparent && !headers.has('traceparent')) {
            headers.set('traceparent', caller.traceparent);
        }
        if (caller && options.vaultConnections) {
            for (const [slug, connectionId] of Object.entries(options.vaultConnections)) {
                const cleanSlug = slug.trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
                if (!cleanSlug || !connectionId) continue;
                const vaultToken = await auth.vaultToken(connectionId, caller);
                headers.set(`x-lumoauth-vault-${cleanSlug}-token`, vaultToken.accessToken);
            }
        }

        const controller = new AbortController();
        // `true` when the client closed the connection before it had the whole answer.
        let clientGone = false;
        res.on('close', () => {
            if (!res.writableFinished) clientGone = true;
            controller.abort();
        });
        let answer: Response;
        outcomes?.start();
        try {
            answer = await fetch(targetFor(url.pathname, url.search), {
                method: req.method,
                headers,
                // undici takes a Buffer; the DOM typings only list ArrayBuffer views.
                body: body && body.length > 0 ? (body as unknown as BodyInit) : undefined,
                redirect: 'manual',
                signal: controller.signal,
            });
        } catch (error) {
            if (controller.signal.aborted) {
                outcomes?.forget();
                return;
            }
            const unanswered = unansweredOutcome(error);
            outcomes?.end(unanswered.outcome, unanswered.errorCode);
            log(`lumoauth: upstream ${upstream.origin} is not reachable: ${(error as Error).message}`);
            writeJson(res, 502, { error: 'bad_gateway', error_description: 'The MCP server is not reachable' });
            return;
        }

        const sessionId = answer.headers.get('mcp-session-id');
        if (sessionId && caller) {
            if (req.method === 'DELETE' && answer.ok) sessions.forget(sessionId);
            else sessions.bind(sessionId, principal(caller));
        }

        res.statusCode = answer.status;
        answer.headers.forEach((value, name) => {
            if (!RESPONSE_DROP.has(name)) res.setHeader(name, value);
        });
        const cookies = answer.headers.getSetCookie();
        if (cookies.length > 0) res.setHeader('set-cookie', cookies);

        // The calls that got no answer when the upstream's answer is complete.
        const unanswered = () => {
            if (clientGone) outcomes?.forget();
            else outcomes?.end('failed', answer.ok ? 'no_answer' : 'http_error');
        };
        if (!answer.body) {
            unanswered();
            res.end();
            return;
        }
        const listIds = inspection?.toolListIds;
        const contentType = (answer.headers.get('content-type') ?? '').toLowerCase();
        if (info && caller && watching()) {
            // With a server key the proxy reads every answer of the MCP
            // endpoint. Whatever has the shape of a tool list is screened,
            // wherever the upstream puts it, and the client receives what
            // the proxy read, written again.
            const stream = sessionOf(req, caller, headerOf(req, 'mcp-session-id') ?? sessionId ?? undefined);
            const rules: AnswerRules = {
                isList: looksLikeToolList,
                screen: (tools, message) => {
                    const key = JSON.stringify(message.id);
                    const whole =
                        Boolean(listIds?.has(key)) &&
                        !inspection?.pagedListIds.has(key) &&
                        (message.result?.nextCursor === undefined || message.result.nextCursor === null);
                    return filterToolList({ auth, info, tools, complete: whole, policy: options.toolPolicy });
                },
                onListChanged: () => {
                    log('lumoauth: the MCP server says that its tool list changed; reading the list');
                    void refreshTools(stream, true);
                },
                onMessage: outcomes ? (message) => outcomes.message(message) : undefined,
            };
            if (contentType.includes('application/json')) {
                let text: string;
                try {
                    text = await answer.text();
                } catch (error) {
                    // The answer broke off: the upstream may have run the tool.
                    if (clientGone) outcomes?.forget();
                    else outcomes?.end('failed', 'upstream_unreachable');
                    throw error;
                }
                let out = text;
                if (text.trim() !== '') {
                    let parsed: unknown;
                    let readable = true;
                    try {
                        parsed = JSON.parse(text);
                    } catch {
                        readable = false;
                    }
                    if (readable) {
                        out = JSON.stringify(await screenAnswer(parsed, rules));
                    } else if (answer.ok) {
                        unanswered();
                        log('lumoauth: refused an answer of the MCP server: it is marked as JSON and is not JSON');
                        for (const name of res.getHeaderNames()) res.removeHeader(name);
                        writeJson(res, 502, { error: 'bad_gateway', error_description: 'The MCP server sent an answer that cannot be checked' });
                        return;
                    }
                }
                unanswered();
                res.setHeader('content-length', Buffer.byteLength(out));
                res.end(out);
                return;
            }
            if (contentType.includes('text/event-stream')) {
                res.flushHeaders();
                await pipeline(Readable.from(screenedSse(answer.body, rules, log)), res).catch(() => {});
                unanswered();
                return;
            }
        } else if (info && listIds && listIds.size > 0) {
            // Without a server key: the per-tool policy by tool name, as before.
            const decide = (names: string[]) => policyAllowedNames(auth, info.extra.caller, names, options.toolPolicy);
            if (contentType.includes('application/json')) {
                const filtered = await filterJsonBody(await answer.text(), listIds, decide);
                res.setHeader('content-length', Buffer.byteLength(filtered));
                res.end(filtered);
                return;
            }
            if (contentType.includes('text/event-stream')) {
                res.flushHeaders();
                await pipeline(Readable.from(sseEvents(answer.body, (event) => filterSseEvent(event, listIds, decide))), res).catch(() => {});
                return;
            }
        }
        if (contentType.includes('text/event-stream')) res.flushHeaders();
        await pipeline(Readable.fromWeb(answer.body as unknown as NodeReadableStream<Uint8Array>), res).catch(() => {});
        // An answer that the proxy does not read (neither JSON nor an event stream) names no outcome.
        unanswered();
    }

    async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
        const method = req.method ?? 'GET';
        const url = new URL(req.url ?? '/', 'http://proxy.invalid');

        const discovery = await auth.discoveryResponse(method, url.pathname);
        if (discovery) {
            writeSimple(res, discovery);
            return;
        }
        if (options.bridge && url.pathname !== options.path) {
            writeJson(res, 404, { error: 'not_found' });
            return;
        }
        if (!options.bridge && isPublicRequest(req, options.publicPaths)) {
            await forward(req, res, url, await readBody(req, maxBody), undefined, undefined);
            return;
        }

        let info: LumoAuthInfo;
        try {
            info = await auth.authenticate({ method, url: req.url ?? '/', headers: req.headers });
        } catch (error) {
            if (error instanceof LumoAuthChallenge) {
                writeChallenge(res, error);
                return;
            }
            throw error;
        }
        const caller = info.extra.caller;

        // The stdio bridge binds its own sessions to their callers. A request
        // for a session that it does not hold is answered before any tool
        // call is decided: a decision can count a use or spend an approval.
        const sessionId = headerOf(req, 'mcp-session-id');
        const known = options.bridge ? sessionId === undefined || options.bridge.owns(sessionId, caller) : !sessionId || sessions.claim(sessionId, principal(caller));
        if (!known) {
            writeJson(res, 404, { jsonrpc: '2.0', id: null, error: { code: options.bridge ? -32000 : -32001, message: 'Session not found' } });
            return;
        }

        const body = method === 'POST' ? await readBody(req, maxBody) : undefined;
        let inspection: Inspection | undefined;
        const decided: DecidedCall[] = [];
        // With a server key the proxy reads every body: the stop check, tool
        // pinning and the registration's policy switch all depend on it.
        if (body && (options.toolPolicy || options.jit || watching())) {
            inspection = inspect(body, {
                contentEncoding: headerOf(req, 'content-encoding'),
                contentType: headerOf(req, 'content-type'),
            });
            if (inspection.unreadable) {
                log(`lumoauth: refused a request of ${printable(caller.sub)}: ${inspection.unreadable.message}`);
                writeJson(res, inspection.unreadable.status, unreadableBody(inspection.unreadable));
                return;
            }
            // A client that sends no traceparent header may name its trace in
            // the message (`params._meta.traceparent`): the calls to LumoAuth
            // then join that trace, with a span id of the proxy.
            if (!parseTraceparent(headerOf(req, 'traceparent'))) {
                const inMessage = parseTraceparent(inspection.traceparent);
                if (inMessage) {
                    caller.traceparent = requestTraceparent(inMessage.traceparent);
                    caller.traceId = inMessage.traceId;
                }
            }
            for (const call of inspection.toolCalls) {
                // One decision for every entry point: tool pinning, the stop
                // check, LumoAuth's policy, the local rules (--jit), and then
                // the redemption of the approval that the call needed. The
                // digest of the call is computed over the arguments as the
                // client sent them, which is what the upstream receives.
                const amountArguments = own(options.jitAmount, call.name);
                const decision = await authorizeToolCall({
                    auth,
                    tool: call.name,
                    info,
                    arguments: call.arguments,
                    requestId: call.id ?? undefined,
                    amountOption: `The flag --jit-amount ${call.name}=<amountArg>,<currencyArg>`,
                    rules: {
                        policy: options.toolPolicy,
                        jit: own(options.jit, call.name),
                        amount: amountArguments ? amountFromArguments(amountArguments) : undefined,
                    },
                    loadTools: async () => {
                        // Only a tool that no list has shown starts a read of the list.
                        if (auth.inventory.knows(call.name)) return;
                        if (options.bridge) await options.bridge.loadTools(sessionId);
                        else await refreshTools(sessionOf(req, caller), false);
                    },
                });
                options.onDecision?.({
                    tool: printable(call.name),
                    allowed: decision.allowed,
                    approval: decision.missingDetails !== undefined,
                    reason: decision.reason,
                });
                if (!decision.allowed) {
                    if (!options.onDecision) log(`lumoauth: refused ${printable(call.name)} for ${printable(caller.sub)} (${decision.reason ?? 'refused'})`);
                    // A batch is refused whole: the calls that LumoAuth allowed before this one do not run.
                    for (const earlier of decided) reportToolOutcome(auth, earlier.name, earlier.decision, { outcome: 'not_run', errorCode: 'batch_refused' });
                    await writeRefusal(res, decision, call, inspection);
                    return;
                }
                decided.push({ id: call.id, name: call.name, decision });
            }
        }
        const outcomes = decided.length > 0 ? new CallOutcomes(auth, decided) : undefined;
        if (options.bridge) {
            let parsed: unknown;
            if (body && body.length > 0) {
                try {
                    parsed = JSON.parse(body.toString('utf8'));
                } catch {
                    writeJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
                    return;
                }
            }
            await options.bridge.handle(req, res, info, parsed, outcomes);
            return;
        }
        await forward(req, res, url, body, info, inspection, outcomes);
    }

    const server = createServer((req, res) => {
        handle(req, res).catch((error: unknown) => {
            if (error instanceof LumoAuthChallenge) {
                if (!res.headersSent) writeChallenge(res, error);
                else res.destroy();
                return;
            }
            if (error instanceof BodyTooLargeError) {
                writeJson(res, 413, { error: 'request_too_large' });
                return;
            }
            log(`lumoauth: ${(error as Error).stack ?? error}`);
            if (!res.headersSent) writeJson(res, 500, { error: 'server_error' });
            else res.destroy();
        });
    });
    // The timers of the package (the report of the tool inventory, the
    // counts of refusals, the outcome reports) stop with the server, and
    // what still waits is sent.
    server.on('close', () => void auth.close());
    return server;
}
