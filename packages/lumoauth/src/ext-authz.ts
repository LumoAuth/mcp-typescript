import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
    LumoAuthChallenge,
    missingAuthorizationDetails,
    normalizeAuthorizationDetails,
    parseTraceparent,
    writeChallenge,
    type AuthorizationDetail,
    type LumoAuthInfo,
    type LumoMcpAuth,
} from '@lumoauth/mcp';
import { inspect, refusedJitToolResult, refusedToolResult, unreadableBody, type Unreadable } from './jsonrpc';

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
    /** Ask LumoAuth's per-tool policy on `tools/call` bodies. */
    toolPolicy?: boolean;
    /** Emit `X-LumoAuth-*` headers on `200 OK` responses (default `true`). */
    identityHeaders?: boolean;
    /** Paths allowed without authentication (e.g. `/healthz`, `/readyz`). */
    publicPaths?: string[];
    /** Per-tool JIT / RAR `authorization_details` requirements. */
    jit?: Record<string, string | AuthorizationDetail | AuthorizationDetail[]>;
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
            if (lower.startsWith(IDENTITY_PREFIX)) remove.add(lower);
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
        const url = new URL(rawPath, 'http://ext-authz.invalid');

        // Health checks for the ext_authz container itself or public upstream paths
        if (publicPaths.includes(url.pathname)) {
            allow(req, res, {});
            return;
        }

        // OAuth discovery documents: returning 200 OK with the metadata JSON body
        // both allows the request through Envoy ext_authz AND serves the document
        // directly when Envoy routes /.well-known/* to this cluster.
        const discovery = await auth.discoveryResponse(method, url.pathname);
        if (discovery) {
            if (discovery.status === 200) {
                allow(req, res, discovery.headers, discovery.body);
                return;
            }
            res.statusCode = discovery.status;
            for (const [k, v] of Object.entries(discovery.headers)) res.setHeader(k, v);
            res.end(discovery.body);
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
        if (carriesMessage && (options.toolPolicy || options.jit)) {
            const partial = header(req, 'x-envoy-auth-partial-body') === 'true';
            const inspection =
                body === undefined || partial
                    ? { toolCalls: [], traceparent: undefined, unreadable: TOO_LARGE }
                    : inspect(body, {
                          contentEncoding: header(req, 'content-encoding'),
                          contentType: header(req, 'content-type'),
                      });
            if (inspection.unreadable) {
                log(`lumoauth ext-authz: refused a request of ${caller.sub}: ${inspection.unreadable.message}`);
                writeJson(res, inspection.unreadable.status, unreadableBody(inspection.unreadable));
                return;
            }
            if (!caller.traceparent && inspection.traceparent) {
                const parsedTp = parseTraceparent(inspection.traceparent);
                if (parsedTp) {
                    caller.traceparent = parsedTp.traceparent;
                    caller.traceId ??= parsedTp.traceId;
                }
            }
            if (options.toolPolicy) {
                for (const call of inspection.toolCalls) {
                    if (!(await auth.toolPolicy().isAllowed(caller, call.name))) {
                        log(`lumoauth ext-authz: refused tool '${call.name}' for ${caller.sub}`);
                        writeJson(
                            res,
                            403,
                            refusedToolResult(call.id, `LumoAuth policy does not allow this caller to run '${call.name}'.`),
                            { 'X-LumoAuth-Denied-Tool': call.name },
                        );
                        return;
                    }
                }
            }
            if (options.jit) {
                for (const call of inspection.toolCalls) {
                    const jitSpec = options.jit[call.name];
                    if (!jitSpec) continue;
                    const required = normalizeAuthorizationDetails(jitSpec);
                    const missing = missingAuthorizationDetails(required, caller.authorizationDetails);
                    if (missing.length > 0) {
                        const jitRefusal = refusedJitToolResult(call.id, call.name, missing, caller.jitTokenError);
                        writeJson(res, 403, jitRefusal.body, {
                            'Insufficient-Authorization-Details': jitRefusal.headerValue,
                            'WWW-Authenticate': `Bearer error="insufficient_authorization_details", error_description="JIT step-up required for tool '${call.name}'"`,
                        });
                        return;
                    }
                }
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
        if (caller.traceparent) {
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
