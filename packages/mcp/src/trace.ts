import { randomBytes } from 'node:crypto';

/**
 * W3C trace context (`traceparent`).
 *
 * Every request that the package makes to LumoAuth because of an incoming
 * MCP request carries one, so that LumoAuth's audit entries of one request
 * share a trace id. A valid `traceparent` of the client gives the trace id;
 * the package adds a span id of its own. Without one the package starts a
 * trace. The calls that the package makes in the background carry none.
 */

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ZERO_TRACE_ID = '00000000000000000000000000000000';
const ZERO_SPAN_ID = '0000000000000000';

/** Validate a W3C `traceparent` header and extract the 32-hex `traceId`. */
export function parseTraceparent(value?: string | null): { traceparent: string; traceId: string } | undefined {
    if (!value || typeof value !== 'string') return undefined;
    const normalized = value.trim().toLowerCase();
    const match = TRACEPARENT_RE.exec(normalized);
    if (!match) return undefined;
    const [, traceId, spanId] = match;
    if (traceId === ZERO_TRACE_ID || spanId === ZERO_SPAN_ID) return undefined;
    return { traceparent: normalized, traceId };
}

function randomId(bytes: number, zero: string): string {
    for (;;) {
        const id = randomBytes(bytes).toString('hex');
        if (id !== zero) return id;
    }
}

/** A new trace: version `00`, a random trace id, a random span id, the flags `01`. */
export function newTraceparent(): string {
    return `00-${randomId(16, ZERO_TRACE_ID)}-${randomId(8, ZERO_SPAN_ID)}-01`;
}

/**
 * The trace context of one incoming request, as the package sends it to
 * LumoAuth. A valid `incoming` value keeps its trace id and its flags and
 * gets a new span id. Any other value starts a new trace.
 */
export function requestTraceparent(incoming?: string | null): string {
    const parsed = parseTraceparent(incoming);
    if (!parsed) return newTraceparent();
    const [, traceId, , flags] = TRACEPARENT_RE.exec(parsed.traceparent) as RegExpExecArray;
    return `00-${traceId}-${randomId(8, ZERO_SPAN_ID)}-${flags}`;
}
