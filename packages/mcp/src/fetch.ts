import type { LumoAuthInfo, LumoMcpAuth, ProtectOptions } from './auth';
import { LumoAuthChallenge } from './challenge';
import { MAX_REQUEST_BODY_BYTES } from './node';

/**
 * Web-standard adapters for `fetch(request)` handlers: the MCP SDK v2's
 * `createMcpHandler`, Hono, Bun and Deno servers.
 *
 * ```ts
 * async function fetchHandler(request: Request): Promise<Response> {
 *     const discovery = await auth.discovery(request);
 *     if (discovery) return discovery;
 *     const authInfo = await auth.gate(request);
 *     if (authInfo instanceof Response) return authInfo;
 *     return handler.fetch(request, { authInfo });
 * }
 * ```
 */

export function challengeResponse(challenge: LumoAuthChallenge): Response {
    const headers = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    if (challenge.wwwAuthenticate) {
        headers.set('WWW-Authenticate', challenge.wwwAuthenticate);
        headers.set('Access-Control-Expose-Headers', 'WWW-Authenticate');
    }
    for (const [name, value] of Object.entries(challenge.answer?.headers ?? {})) headers.set(name, value);
    return new Response(JSON.stringify(challenge.answer ? challenge.answer.document : challenge.body), { status: challenge.status, headers });
}

/** The discovery document for this request, or `undefined` for other paths. */
export async function discoveryFetchResponse(auth: LumoMcpAuth, request: Request): Promise<Response | undefined> {
    const response = await auth.discoveryResponse(request.method, new URL(request.url).pathname);
    if (!response) return undefined;
    return new Response(request.method === 'HEAD' ? null : (response.body ?? null), {
        status: response.status,
        headers: response.headers,
    });
}

/** The text of a body, 4 MiB at most, as `protect()` reads it. */
async function readText(request: Request): Promise<string> {
    const stream = request.clone().body;
    if (!stream) return '';
    const decoder = new TextDecoder();
    const reader = stream.getReader();
    let size = 0;
    let text = '';
    for (;;) {
        const { done, value } = await reader.read();
        if (done) return text + decoder.decode();
        size += value.byteLength;
        if (size > MAX_REQUEST_BODY_BYTES) {
            // Not awaited: a branch of a cloned stream ends only with the other one.
            void reader.cancel().catch(() => undefined);
            throw new LumoAuthChallenge(413, undefined, {
                error: 'request_too_large',
                error_description: `The request body is larger than ${MAX_REQUEST_BODY_BYTES} bytes.`,
            });
        }
        text += decoder.decode(value, { stream: true });
    }
}

/** The verified auth info, or the `Response` to send back instead. */
export async function fetchGate(
    auth: LumoMcpAuth,
    request: Request,
    options: ProtectOptions = {},
): Promise<LumoAuthInfo | Response> {
    try {
        const info = await auth.authenticate(
            { method: request.method, url: request.url, headers: request.headers },
            { requiredScopes: options.requiredScopes, stopCheck: 'none' },
        );
        let body: unknown;
        if (request.method === 'POST' && (options.toolScopes || auth.readsRequestBody)) {
            // Without secureTools() each tool call of the request is decided
            // here, so a body that cannot be read is refused.
            const decides = auth.decidesToolCallsOnRequest;
            if (!request.body) {
                // A request without a body calls no tool.
                body = {};
            } else if (!request.bodyUsed) {
                // A body that was read before leaves `body` undefined (not read).
                const text = await readText(request).catch((error: unknown) => {
                    if (error instanceof LumoAuthChallenge) throw error;
                    return undefined;
                });
                if (text === '') {
                    body = {};
                } else if (text !== undefined) {
                    try {
                        body = JSON.parse(text);
                    } catch {
                        body = undefined;
                        if (decides) {
                            return challengeResponse(
                                new LumoAuthChallenge(400, undefined, { error: 'invalid_request', error_description: 'The request body is not JSON.' }),
                            );
                        }
                    }
                }
            }
        }
        // With a server key: LumoAuth confirms that the token is still active.
        // The check is strict unless the body shows that the request runs no
        // state-changing tool.
        await auth.checkRequest(info, request.method, body, new URL(request.url).pathname);
        if (options.toolScopes && body !== undefined) {
            const challenge = await auth.toolScopeChallenge(info, body, options.toolScopes);
            if (challenge) return challengeResponse(challenge);
        }
        return info;
    } catch (error) {
        if (error instanceof LumoAuthChallenge) return challengeResponse(error);
        console.error('[lumoauth] authentication is not configured correctly:', error);
        return Response.json(
            { error: 'server_error', error_description: 'Authentication is not configured' },
            { status: 500 },
        );
    }
}
