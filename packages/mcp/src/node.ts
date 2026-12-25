import type { LumoAuthInfo, LumoMcpAuth, ProtectOptions } from './auth';
import { LumoAuthChallenge, type SimpleResponse } from './challenge';

/**
 * Express and plain `node:http` adapters.
 *
 * They need no Express dependency: both are `(req, res, next)` functions that
 * write the answer through the Node `ServerResponse` API, which Express
 * responses extend.
 */

export interface NodeRequestLike {
    method?: string;
    url?: string;
    /** Express sets it to the URL before mounting rewrote `url`. */
    originalUrl?: string;
    headers: Record<string, string | string[] | undefined>;
    auth?: unknown;
    /**
     * The parsed body (`express.json()`), read for `toolScopes`, for the stop
     * check and for the decision on a tool call. `protect()` sets it when it
     * reads the body itself.
     */
    body?: unknown;
    /** The bytes of the body. `protect()` sets it when it reads the body itself: the MCP SDK transports read a request from it. */
    rawBody?: unknown;
}

/** The largest request body that `protect()` reads itself. */
export const MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024;

/** The members of a Node request (`http.IncomingMessage`) that reading its body needs. */
interface ReadableRequest extends NodeRequestLike {
    on(event: string, listener: (...args: any[]) => void): unknown;
    removeListener(event: string, listener: (...args: any[]) => void): unknown;
    resume?(): unknown;
    readableDidRead?: boolean;
    readableEnded?: boolean;
    destroyed?: boolean;
    /** body-parser's mark of a request whose body it has parsed. */
    _body?: boolean;
}

function header(req: NodeRequestLike, name: string): string {
    const value = req.headers[name];
    return (Array.isArray(value) ? value[0] : value) ?? '';
}

/** `true` for a Node request stream that nothing has read yet. */
function unreadStream(req: NodeRequestLike): req is ReadableRequest {
    const stream = req as ReadableRequest;
    return (
        typeof stream.on === 'function' &&
        typeof stream.removeListener === 'function' &&
        stream.readableDidRead === false &&
        stream.readableEnded === false &&
        stream.destroyed !== true
    );
}

/** `true` when the headers of the request announce a body. */
function announcesBody(req: NodeRequestLike): boolean {
    const length = header(req, 'content-length').trim();
    return header(req, 'transfer-encoding') !== '' || (length !== '' && length !== '0');
}

/** What became of the attempt to read a request body here. */
type BodyRead =
    /** The parsed JSON value; `req.body` and `req.rawBody` are set. */
    | { parsed: unknown }
    /** The request has no body. */
    | { empty: true }
    /** The body cannot be read here for certain: the answer for the client. */
    | { refusal: LumoAuthChallenge }
    /** This request object has no stream that could be read (it was read before, or it is not a Node request). */
    | undefined;

/**
 * Read the JSON body of a POST whose body no parser has read, and leave it
 * on the request for the handler: `req.body` is the parsed value, as
 * `express.json()` sets it, and `req.rawBody` holds the bytes, which the MCP
 * SDK transports use when `transport.handleRequest(req, res)` gets no body.
 *
 * `protect()` does this only where it has to decide the tool calls of the
 * request itself (see `LumoMcpAuth.decidesToolCallsOnRequest`). Only JSON in
 * UTF-8 without a content coding is read, 4 MiB at most; everything else is
 * refused, because the package could not be certain of what the MCP server
 * would read from it.
 */
async function readJsonBody(req: NodeRequestLike): Promise<BodyRead> {
    if (!unreadStream(req)) return undefined;
    const refuse = (status: number, error: string, description: string): BodyRead => {
        // The rest of the body is not wanted.
        req.resume?.();
        return { refusal: new LumoAuthChallenge(status, undefined, { error, error_description: description }) };
    };
    const [type, ...parameters] = header(req, 'content-type').split(';').map((part) => part.trim().toLowerCase());
    const charset = parameters.find((part) => part.startsWith('charset='))?.slice('charset='.length).replace(/^"|"$/g, '');
    const coding = header(req, 'content-encoding').trim().toLowerCase();
    const json = type === 'application/json' && (charset === undefined || charset === 'utf-8' || charset === 'utf8') && (coding === '' || coding === 'identity');
    const notJson = () =>
        refuse(415, 'unsupported_media_type', 'This MCP endpoint takes a JSON body: Content-Type application/json in UTF-8, without a content coding.');
    const tooLarge = () => refuse(413, 'request_too_large', `The request body is larger than ${MAX_REQUEST_BODY_BYTES} bytes.`);
    // The headers say enough to refuse without reading. They are not
    // trusted to say that there is no body: HTTP/2 sends one without a length.
    if (announcesBody(req) && !json) return notJson();
    const announced = Number(header(req, 'content-length'));
    if (Number.isFinite(announced) && announced > MAX_REQUEST_BODY_BYTES) return tooLarge();

    const bytes = await new Promise<Buffer | 'too_large' | 'failed'>((resolve) => {
        const chunks: Buffer[] = [];
        let size = 0;
        const done = (result: Buffer | 'too_large' | 'failed') => {
            req.removeListener('data', onData);
            req.removeListener('end', onEnd);
            req.removeListener('error', onFailure);
            req.removeListener('aborted', onFailure);
            req.removeListener('close', onClose);
            resolve(result);
        };
        const onData = (chunk: Buffer | string) => {
            const part = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
            size += part.length;
            if (size > MAX_REQUEST_BODY_BYTES) done('too_large');
            else chunks.push(part);
        };
        const onEnd = () => done(Buffer.concat(chunks));
        const onFailure = () => done('failed');
        // A request that closes before its end was not received whole.
        const onClose = () => done('failed');
        req.on('data', onData);
        req.on('end', onEnd);
        req.on('error', onFailure);
        req.on('aborted', onFailure);
        req.on('close', onClose);
    });
    if (bytes === 'too_large') return tooLarge();
    if (bytes === 'failed') return refuse(400, 'invalid_request', 'The request body was not received whole.');
    if (bytes.length === 0) return { empty: true };
    if (!json) return notJson();
    let parsed: unknown;
    try {
        // `fatal`: bytes that are not UTF-8 are refused, not replaced.
        parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
    } catch {
        return refuse(400, 'invalid_request', 'The request body is not JSON.');
    }
    if (typeof parsed !== 'object' || parsed === null) {
        return refuse(400, 'invalid_request', 'The request body is not a JSON-RPC message or a batch of JSON-RPC messages.');
    }
    // What the handler reads from now on is what was checked here: the same
    // value for transport.handleRequest(req, res, req.body) and for a body
    // parser that runs later, the same bytes for a transport without a body.
    req.body = parsed;
    req.rawBody = bytes;
    req._body = true;
    return { parsed };
}

export interface NodeResponseLike {
    statusCode: number;
    headersSent?: boolean;
    setHeader(name: string, value: string): unknown;
    end(body?: string): unknown;
}

export type NextFunction = (error?: unknown) => void;
export type NodeMiddleware = (req: NodeRequestLike, res: NodeResponseLike, next?: NextFunction) => Promise<void>;

function write(res: NodeResponseLike, response: SimpleResponse): void {
    res.statusCode = response.status;
    for (const [name, value] of Object.entries(response.headers)) res.setHeader(name, value);
    res.end(response.body);
}

export function writeChallenge(res: NodeResponseLike, challenge: LumoAuthChallenge): void {
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
    if (challenge.wwwAuthenticate) {
        headers['WWW-Authenticate'] = challenge.wwwAuthenticate;
        // Browser clients (MCP Inspector) must be able to read the challenge.
        headers['Access-Control-Expose-Headers'] = 'WWW-Authenticate';
    }
    Object.assign(headers, challenge.answer?.headers);
    write(res, { status: challenge.status, headers, body: JSON.stringify(challenge.answer ? challenge.answer.document : challenge.body) });
}

function serverError(res: NodeResponseLike, error: unknown): void {
    console.error('[lumoauth] authentication is not configured correctly:', error);
    write(res, {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ error: 'server_error', error_description: 'Authentication is not configured' }),
    });
}

function pathOf(req: NodeRequestLike): string {
    return (req.originalUrl ?? req.url ?? '/').split('?')[0];
}

/**
 * Serves `/.well-known/oauth-protected-resource[...]` (and LumoAuth's
 * authorization server metadata for older clients). Mount it at the root:
 * `app.use(auth.router())`.
 */
export function discoveryMiddleware(auth: LumoMcpAuth): NodeMiddleware {
    return async (req, res, next) => {
        try {
            const response = await auth.discoveryResponse(req.method ?? 'GET', pathOf(req));
            if (response) {
                write(res, response);
                return;
            }
        } catch (error) {
            serverError(res, error);
            return;
        }
        next?.();
    };
}

/**
 * Requires a valid LumoAuth token and sets `req.auth`, which the MCP SDK's
 * Streamable HTTP transport passes to tool handlers.
 */
export function protectMiddleware(auth: LumoMcpAuth, options: ProtectOptions = {}): NodeMiddleware {
    return async (req, res, next) => {
        let info: LumoAuthInfo;
        try {
            const method = req.method ?? 'GET';
            info = await auth.authenticate(
                { method, url: req.originalUrl ?? req.url ?? '/', headers: req.headers },
                { requiredScopes: options.requiredScopes, stopCheck: 'none' },
            );
            let body = parsedBody(req.body);
            if (method.toUpperCase() === 'POST' && auth.decidesToolCallsOnRequest) {
                // No secureTools() guards the tools, so each tool call of
                // this request is decided here, from its first request on.
                // That needs the body. A body parser that did not read the
                // stream left nothing that describes it.
                if (body === undefined || body === null || unreadStream(req)) {
                    const read = await readJsonBody(req);
                    if (read && 'refusal' in read) {
                        writeChallenge(res, read.refusal);
                        return;
                    }
                    // A request without a body calls no tool. A stream that
                    // cannot be read here leaves the body as it came (not
                    // read), and checkRequest() then refuses the request.
                    if (read && 'parsed' in read) body = read.parsed;
                    else if (read && (body === undefined || body === null)) body = {};
                }
            }
            // With a server key: LumoAuth confirms that the token is still
            // active. The check is strict unless the parsed body shows that
            // the request runs no state-changing tool.
            await auth.checkRequest(info, method, body, pathOf(req));
            if (options.toolScopes) {
                const challenge = await auth.toolScopeChallenge(info, body, options.toolScopes);
                if (challenge) {
                    writeChallenge(res, challenge);
                    return;
                }
            }
        } catch (error) {
            if (error instanceof LumoAuthChallenge) writeChallenge(res, error);
            else serverError(res, error);
            return;
        }
        req.auth = info;
        next?.();
    };
}

/** The JSON-RPC body that a body parser left on `req.body` (object, string or Buffer). */
function parsedBody(body: unknown): unknown {
    if (typeof body === 'string' || body instanceof Uint8Array) {
        try {
            return JSON.parse(Buffer.from(body).toString('utf8'));
        } catch {
            return undefined;
        }
    }
    return body;
}
