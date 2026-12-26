import type { IncomingMessage } from 'node:http';

/**
 * The path of the request target as the client wrote it: no `..` resolved,
 * no backslash turned into a slash, no percent-encoding changed.
 *
 * A request that skips the token check must be found by this path and never
 * by `new URL(...).pathname`. The URL parser turns `/mcp/../healthz` into
 * `/healthz`, while a server that gets the path unchanged runs its `/mcp`
 * handler.
 */
export function rawPathOf(req: IncomingMessage): string {
    const target = req.url ?? '/';
    const query = target.indexOf('?');
    return query === -1 ? target : target.slice(0, query);
}

/** Whether the request announces a body. */
export function announcesBody(req: IncomingMessage): boolean {
    const length = req.headers['content-length'];
    return req.headers['transfer-encoding'] !== undefined || (length !== undefined && Number(length) !== 0);
}

/**
 * Whether a request may pass without a token: a GET or HEAD without a body,
 * for exactly one of the public paths. An MCP server can answer on every
 * path, so a POST to a public path could call a tool.
 */
export function isPublicRequest(req: IncomingMessage, publicPaths: readonly string[]): boolean {
    return (req.method === 'GET' || req.method === 'HEAD') && !announcesBody(req) && publicPaths.includes(rawPathOf(req));
}
