import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
    INACTIVE_TOKEN_MESSAGE,
    LumoAuthChallenge,
    authorizeToolCall,
    parseTraceparent,
    printable,
    reportToolOutcome,
    requestTraceparent,
    writeChallenge,
    type ToolCallDecision,
    type AuthorizationDetail,
    type LumoAuthInfo,
    type LumoMcpAuth,
} from '@lumoauth/mcp';
import { inspect, limitMeta, refusedJitToolResult, refusedToolResult, unreadableBody, type Unreadable } from './jsonrpc';
import { amountFromArguments, type AmountArguments } from './outcomes';
import { announcesBody, isPublicRequest, rawPathOf } from './public-path';

/**
 * Envoy HTTP `ext_authz` server (`envoy.filters.http.ext_authz`).
 *
 * Deployed as a Kubernetes sidecar or shared cluster service, Envoy forwards
 * incoming MCP requests (and optionally buffered JSON-RPC request bodies via
 * `with_request_body`) to this server:
 *
 * - Returns `401` / `403` with RFC 9728 `WWW-Authenticate` challenges when
 *   the Bearer or DPoP token is missing or invalid.
 * - Evaluates per-tool Zanzibar policies (`toolPolicy`) and RFC 9396 JIT
 *   `authorization_details` (`jit`) on the JSON-RPC body. With either of them
 *   on, a POST without a body, a part of a body, or a body that cannot be read
 *   for certain is refused: no rule could be applied to it.
 * - With a server key (`LUMOAUTH_MCP_SERVER_KEY`), confirms each token with
 *   LumoAuth (the stop check), follows the registration's switch for the
 *   per-tool policy, and refuses a `tools/call` for a tool name that has no
 *   approved definition at LumoAuth while tool pinning is in the mode
 *   `enforce`. This service sees requests only, never the tool lists: the
 *   check of a tool's definition itself needs `lumoauth secure`.
 * - Redeems a person's approval at LumoAuth before it answers `200 OK`. The
 *   digest of the call is computed over the body that Envoy sent, so the
 *   service needs the whole body: a call whose arguments it does not have
 *   in full is refused, never passed with an approval that was not redeemed.
 * - Never sees the answers of the MCP server. Of the outcome of a call it
 *   can only tell LumoAuth `not_run`, for a call that LumoAuth allowed and
 *   that a later rule refused. `lumoauth secure` reports every outcome.
 * - Returns `200 OK` with verified `X-LumoAuth-*` identity headers (and
 *   optional `X-LumoAuth-Vault-<Slug>-Token` headers) for Envoy to inject
 *   into the upstream MCP server request.
 *
 * Envoy replaces the headers that an answer sets and passes every other
 * client header on. So each `200 OK` also lists, in
 * `x-envoy-auth-headers-to-remove`, every `X-LumoAuth-*` header that it does
 * not set: the identity headers that do not apply to this caller, the JIT
 * token, and any other `X-LumoAuth-*` header that the client sent. A client
 * can never pass for the check service.
 */

/** The identity headers of a `200 OK`. Only the check service may set them. */
export const IDENTITY_HEADERS = [
    'x-lumoauth-subject',
    'x-lumoauth-subject-type',
    'x-lumoauth-agent-id',
    'x-lumoauth-actor',
    'x-lumoauth-client-id',
    'x-lumoauth-scopes',
    'x-lumoauth-trace-id',
    'x-lumoauth-is-jit',
] as const;

const IDENTITY_PREFIX = 'x-lumoauth-';
/** Read here, never passed on to the upstream (no token passthrough). */
const JIT_TOKEN_HEADER = 'x-lumoauth-jit-token';
/** Envoy removes the request headers named here before it forwards the request. */
export const ENVOY_HEADERS_TO_REMOVE = 'x-envoy-auth-headers-to-remove';

export interface ExtAuthzOptions {
    auth: LumoMcpAuth;
    /**
     * `true`: always ask LumoAuth's per-tool policy on `tools/call` bodies.
     * Otherwise, with a server key the policy follows the switch on the
     * registration, and without one it is off.
     */
    toolPolicy?: boolean;
    /** Emit `X-LumoAuth-*` headers on `200 OK` responses (default `true`). */
    identityHeaders?: boolean;
    /** Paths that a GET or HEAD without a body may read without a token (default `/healthz`, `/readyz`). */
    publicPaths?: string[];
    /** Per-tool JIT / RAR `authorization_details` requirements. */
    jit?: Record<string, string | AuthorizationDetail | AuthorizationDetail[]>;
    /** Per tool: the names of the arguments that hold the amount and the currency of a call (`--jit-amount`). */
    jitAmount?: Record<string, AmountArguments>;
    /** Token Vault connections (`{ slug: connectionId }`) injected as `X-LumoAuth-Vault-<Slug>-Token`. */
    vaultConnections?: Record<string, string>;
    /** Maximum buffered body size in bytes (default 1 MiB). */
    maxBodyBytes?: number;
    log?: (line: string) => void;
}

/** The whole body, or `undefined` when it is longer than `limit`. */
async function readBody(req: IncomingMessage, limit: number): Promise<Buffer | undefined> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
        size += (chunk as Buffer).length;
        // Keep reading, so that the answer can be sent on this connection.
        if (size <= limit) chunks.push(chunk as Buffer);
    }
    return size > limit ? undefined : Buffer.concat(chunks);
}

/** Methods whose requests carry no message. Every other one is inspected. */
const WITHOUT_BODY = new Set(['GET', 'HEAD', 'OPTIONS', 'DELETE']);

const TOO_LARGE: Unreadable = { status: 413, code: -32600, message: 'The request body is too large to check' };

/** The entry of `name` in a table of settings by tool name. A tool name such as `constructor` finds nothing. */
function own<T>(table: Record<string, T> | undefined, name: string): T | undefined {
    return table !== undefined && Object.prototype.hasOwnProperty.call(table, name) ? table[name] : undefined;
}

function header(req: IncomingMessage, name: string): string | undefined {
    const value = req.headers[name];
    return Array.isArray(value) ? value.join(',') : value;
}

function writeJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
    const text = JSON.stringify(body);
    res.statusCode = status;
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Length', Buffer.byteLength(text));
    res.end(text);
}

function vaultHeaderName(slug: string): string | undefined {
    const cleanSlug = slug.trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
    return cleanSlug ? `x-lumoauth-vault-${cleanSlug}-token` : undefined;
}

export function createExtAuthzServer(options: ExtAuthzOptions): Server {
    const { auth } = options;
    const log = options.log ?? ((line: string) => console.error(line));
    const identityHeaders = options.identityHeaders ?? true;
    const publicPaths = options.publicPaths ?? ['/healthz', '/readyz'];
    const maxBody = options.maxBodyBytes ?? 1024 * 1024;
    const vaultHeaders = Object.keys(options.vaultConnections ?? {})
        .map(vaultHeaderName)
        .filter((name): name is string => Boolean(name));

    /**
     * Answer `200 OK`: set `headers`, and have Envoy remove every other
     * `X-LumoAuth-*` header, so that only the values of this answer reach
     * the upstream.
     */
    function allow(req: IncomingMessage, res: ServerResponse, headers: Record<string, string>, body?: string): void {
        const remove = new Set<string>([...IDENTITY_HEADERS, JIT_TOKEN_HEADER, ...vaultHeaders]);
        for (const name of Object.keys(req.headers)) {
            const lower = name.toLowerCase();
            if (lower.replace(/_/g, '-').startsWith(IDENTITY_PREFIX)) remove.add(lower);
        }
        res.statusCode = 200;
        for (const [name, value] of Object.entries(headers)) {
            res.setHeader(name, value);
            remove.delete(name.toLowerCase());
        }
        res.setHeader(ENVOY_HEADERS_TO_REMOVE, [...remove].join(','));
        res.end(body);
    }

    async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
        // Envoy's HTTP check request carries the client's own method and path
        // (`:method`, `:path` with the query). Headers such as
        // `x-envoy-original-path` or `x-forwarded-uri` are not set by Envoy
        // before ext_authz runs, so they could only come from the client:
        // they never decide the path (a `/healthz` there would skip the token
        // check) or the DPoP `htm`/`htu`.
        const method = req.method ?? 'GET';
        const rawPath = req.url ?? '/';
        // Envoy forwards the path as the client wrote it, so the decision to
        // skip the token check goes by that path too, never by a normalised one.
        const path = rawPathOf(req);

        // Health checks for the ext_authz container itself or public upstream paths
        if (isPublicRequest(req, publicPaths)) {
            allow(req, res, {});
            return;
        }

        // OAuth discovery documents: returning 200 OK with the metadata JSON body
        // both allows the request through Envoy ext_authz AND serves the document
        // directly when Envoy routes /.well-known/* to this cluster.
        const discovery = await auth.discoveryResponse(method, path);
        if (discovery && !(discovery.status === 200 && announcesBody(req))) {
            if (discovery.status === 200) {
                allow(req, res, discovery.headers, discovery.body);
                return;
            }
            res.statusCode = discovery.status;
            for (const [k, v] of Object.entries(discovery.headers)) res.setHeader(k, v);
            res.end(discovery.body);
            return;
        }
        // Envoy sends `/.well-known/*` here as an ordinary route, and then the
        // client itself receives this answer. A `200 OK` for the upstream
        // carries identity headers and Token Vault tokens, so there is none
        // for these paths.
        if (path.startsWith('/.well-known/')) {
            writeJson(res, 404, { error: 'not_found' });
            return;
        }

        let info: LumoAuthInfo;
        try {
            info = await auth.authenticate({ method, url: rawPath, headers: req.headers });
        } catch (error) {
            if (error instanceof LumoAuthChallenge) {
                writeChallenge(res, error);
                return;
            }
            throw error;
        }
        const caller = info.extra.caller;

        const body = await readBody(req, maxBody);
        // A POST whose body Envoy did not send here (no `with_request_body`)
        // arrives empty, and is refused like any other body we cannot read.
        const carriesMessage = !WITHOUT_BODY.has(method) || body === undefined || body.length > 0;
        const runtime = auth.runtime;
        // A rule that needs the tool name: the request is refused when the name cannot be read.
        const toolRule =
            Boolean(options.toolPolicy) ||
            Boolean(options.jit) ||
            auth.serverKeyRequired ||
            (runtime !== undefined && (!runtime.config || runtime.config.toolPolicy.enabled || auth.inventory.enforcing));
        if (carriesMessage && (toolRule || runtime)) {
            const partial = header(req, 'x-envoy-auth-partial-body') === 'true';
            const inspection =
                body === undefined || partial
                    ? { toolCalls: [], traceparent: undefined, unreadable: TOO_LARGE }
                    : inspect(body, {
                          contentEncoding: header(req, 'content-encoding'),
                          contentType: header(req, 'content-type'),
                      });
            if (inspection.unreadable && toolRule) {
                log(`lumoauth ext-authz: refused a request of ${printable(caller.sub)}: ${inspection.unreadable.message}`);
                writeJson(res, inspection.unreadable.status, unreadableBody(inspection.unreadable));
                return;
            }
            if (inspection.unreadable) {
                // No rule needs the tool name, but the request may still run
                // a tool that changes state: the stop check is the strict one.
                try {
                    await auth.confirmActive(info, 'strict');
                } catch (error) {
                    if (error instanceof LumoAuthChallenge) {
                        writeChallenge(res, error);
                        return;
                    }
                    throw error;
                }
            }
            // A client that sends no traceparent header may name its trace in
            // the message (`params._meta.traceparent`).
            if (!parseTraceparent(header(req, 'traceparent'))) {
                const inMessage = parseTraceparent(inspection.traceparent);
                if (inMessage) {
                    caller.traceparent = requestTraceparent(inMessage.traceparent);
                    caller.traceId = inMessage.traceId;
                }
            }
            const allowed: Array<{ name: string; decision: ToolCallDecision }> = [];
            for (const call of inspection.toolCalls) {
                // The same decision as `lumoauth secure`, with one difference:
                // this service never sees a tool list, so tool pinning goes by
                // the tool name that LumoAuth has an approved definition for.
                // An approval is redeemed for the call as Envoy sent it. The
                // digest needs the whole arguments: without them, a tool with
                // an approval rule is refused.
                const amountArguments = own(options.jitAmount, call.name);
                const decision = await authorizeToolCall({
                    auth,
                    tool: call.name,
                    info,
                    arguments: call.arguments,
                    argumentsComplete: body !== undefined && !partial,
                    requestId: call.id ?? undefined,
                    amountOption: `The flag --jit-amount ${call.name}=<amountArg>,<currencyArg>`,
                    rules: {
                        policy: Boolean(options.toolPolicy),
                        jit: own(options.jit, call.name),
                        amount: amountArguments ? amountFromArguments(amountArguments) : undefined,
                    },
                    pin: 'name',
                });
                if (decision.allowed) {
                    allowed.push({ name: call.name, decision });
                    continue;
                }
                log(`lumoauth ext-authz: refused tool '${printable(call.name)}' for ${printable(caller.sub)} (${decision.reason ?? 'refused'})`);
                // The request is refused whole: the calls that LumoAuth allowed before this one do not run.
                for (const earlier of allowed) reportToolOutcome(auth, earlier.name, earlier.decision, { outcome: 'not_run', errorCode: 'batch_refused' });
                if (decision.reason === 'token_inactive') {
                    writeChallenge(res, auth.challenge(await auth.ready(), 401, { error: 'invalid_token', description: INACTIVE_TOKEN_MESSAGE }));
                    return;
                }
                if (decision.missingDetails) {
                    const jitRefusal = refusedJitToolResult(call.id, call.name, decision.missingDetails, decision.jitTokenError, decision.message);
                    writeJson(res, 403, jitRefusal.body, {
                        'Insufficient-Authorization-Details': jitRefusal.headerValue,
                        'WWW-Authenticate': `Bearer error="insufficient_authorization_details", error_description="JIT step-up required for tool '${call.name}'"`,
                    });
                    return;
                }
                const unreachable = decision.reason === 'lumoauth_unreachable' || decision.reason === 'not_configured';
                writeJson(res, unreachable ? 503 : 403, refusedToolResult(call.id, decision.message ?? `Tool '${call.name}' is refused.`, limitMeta(decision)), {
                    'X-LumoAuth-Denied-Tool': call.name,
                    ...(decision.retryAfter !== undefined ? { 'Retry-After': String(decision.retryAfter) } : {}),
                });
                return;
            }
        }

        const upstreamHeaders: Record<string, string> = {};
        if (identityHeaders) {
            upstreamHeaders['x-lumoauth-subject'] = caller.sub;
            upstreamHeaders['x-lumoauth-subject-type'] = caller.isAgent ? 'agent' : 'user';
            if (caller.agentId) upstreamHeaders['x-lumoauth-agent-id'] = caller.agentId;
            if (caller.actor) upstreamHeaders['x-lumoauth-actor'] = caller.actor;
            if (caller.clientId) upstreamHeaders['x-lumoauth-client-id'] = caller.clientId;
            upstreamHeaders['x-lumoauth-scopes'] = caller.scopes.join(' ');
            if (caller.traceId) upstreamHeaders['x-lumoauth-trace-id'] = caller.traceId;
            if (caller.isJit) upstreamHeaders['x-lumoauth-is-jit'] = 'true';
        }
        // Envoy replaces a header that this answer sets. A traceparent of the
        // client is passed on as it is; without one, the upstream receives the
        // trace context that the calls to LumoAuth carried.
        if (caller.traceparent && header(req, 'traceparent') === undefined) {
            upstreamHeaders.traceparent = caller.traceparent;
        }
        if (options.vaultConnections) {
            for (const [slug, connectionId] of Object.entries(options.vaultConnections)) {
                const name = vaultHeaderName(slug);
                if (!name || !connectionId) continue;
                const vaultToken = await auth.vaultToken(connectionId, caller);
                upstreamHeaders[name] = vaultToken.accessToken;
            }
        }
        allow(req, res, upstreamHeaders);
    }

    return createServer((req, res) => {
        handle(req, res).catch((error: unknown) => {
            log(`lumoauth ext-authz: ${(error as Error).stack ?? error}`);
            if (!res.headersSent) writeJson(res, 500, { error: 'server_error' });
            else res.destroy();
        });
    });
}
