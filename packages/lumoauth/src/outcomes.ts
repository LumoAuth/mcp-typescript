/**
 * What became of the tool calls that the proxy passed to the MCP server.
 *
 * LumoAuth keeps a record of each call that it allowed. The proxy reads the
 * server's JSON-RPC answer and tells LumoAuth the outcome: `succeeded`,
 * `failed` or `not_run`, the time until the answer, and a short class of
 * the failure. It never sends arguments, results or error messages.
 *
 * `reportToolOutcome` sends nothing for a call without a record id, without
 * a server key, or with the reports switched off, so this class needs no
 * check of its own.
 */

import { reportToolOutcome, type AmountSource, type LumoMcpAuth, type ToolCallDecision } from '@lumoauth/mcp';
import { fold, type JsonRpcId } from './jsonrpc';

/** A `tools/call` that the proxy decided and passes on. */
export interface DecidedCall {
    id: JsonRpcId;
    name: string;
    decision: ToolCallDecision;
}

/** System error codes that mean: no connection was made, so the server received nothing. */
const NEVER_SENT = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'EHOSTDOWN', 'ENETDOWN', 'EADDRNOTAVAIL']);

/**
 * The outcome for a request that got no answer from the MCP server.
 * `not_run` only when no connection was made. In every other case the
 * server may have run the tool, so the call counts as `failed`.
 */
export function unansweredOutcome(error: unknown): { outcome: 'failed' | 'not_run'; errorCode: string } {
    const code = (error as { cause?: { code?: unknown }; code?: unknown } | undefined)?.cause?.code ?? (error as { code?: unknown } | undefined)?.code;
    if (typeof code === 'string' && NEVER_SENT.has(code)) return { outcome: 'not_run', errorCode: 'upstream_unreachable' };
    const name = (error as { name?: unknown } | undefined)?.name;
    if (name === 'TimeoutError' || (typeof code === 'string' && /TIMEOUT|ETIMEDOUT/.test(code))) return { outcome: 'failed', errorCode: 'timeout' };
    return { outcome: 'failed', errorCode: 'upstream_unreachable' };
}

export class CallOutcomes {
    private readonly waiting = new Map<string, DecidedCall>();
    private startedAt = performance.now();

    constructor(
        private readonly auth: LumoMcpAuth,
        calls: readonly DecidedCall[],
    ) {
        for (const call of calls) {
            // Without a record at LumoAuth there is nothing to report to.
            if (call.decision.actionId) this.waiting.set(JSON.stringify(call.id), call);
        }
    }

    /** The number of calls whose outcome is not known yet. */
    get size(): number {
        return this.waiting.size;
    }

    /** The request goes to the MCP server now: the run time counts from here. */
    start(): void {
        this.startedAt = performance.now();
    }

    /** One JSON-RPC message of the server's answer. The first answer to a call gives its outcome. */
    message(message: unknown): void {
        if (this.waiting.size === 0 || typeof message !== 'object' || message === null || Array.isArray(message)) return;
        const answer = message as { id?: unknown; method?: unknown; result?: unknown; error?: unknown };
        if (answer.method !== undefined || answer.id === undefined) return;
        const hasError = answer.error !== undefined && answer.error !== null;
        if (!hasError && answer.result === undefined) return;
        const key = JSON.stringify(answer.id);
        const call = this.waiting.get(key);
        if (!call) return;
        this.waiting.delete(key);
        const durationMs = performance.now() - this.startedAt;
        const result = answer.result as { isError?: unknown } | null | undefined;
        if (hasError) {
            reportToolOutcome(this.auth, call.name, call.decision, { outcome: 'failed', durationMs, errorCode: 'jsonrpc_error' });
        } else if (typeof result === 'object' && result !== null && result.isError === true) {
            reportToolOutcome(this.auth, call.name, call.decision, { outcome: 'failed', durationMs, errorCode: 'tool_error' });
        } else {
            reportToolOutcome(this.auth, call.name, call.decision, { outcome: 'succeeded', durationMs });
        }
    }

    /** No answer will come for the calls that still wait. */
    end(outcome: 'failed' | 'not_run', errorCode: string): void {
        const durationMs = performance.now() - this.startedAt;
        for (const call of this.waiting.values()) {
            reportToolOutcome(this.auth, call.name, call.decision, outcome === 'failed' ? { outcome, durationMs, errorCode } : { outcome, errorCode });
        }
        this.waiting.clear();
    }

    /** The client went away before the answer: the outcome stays unknown, and nothing is reported. */
    forget(): void {
        this.waiting.clear();
    }
}

/** `--jit-amount <tool>=<amountArg>,<currencyArg>`: the names of the two arguments of a tool. */
export interface AmountArguments {
    amount: string;
    currency: string;
}

const own = (value: object, name: string): unknown =>
    Object.prototype.hasOwnProperty.call(value, name) ? (value as Record<string, unknown>)[name] : undefined;

/**
 * The amount rule of a tool, from the names of its two arguments. A call
 * that has neither argument sends no amount. A call that has one of them,
 * or a value that is no exact decimal amount, is refused by the decision.
 * So is a call that spells one of the names in another case (`Amount` beside
 * `amount`): a server that ignores case could run it with that other value.
 */
export function amountFromArguments(names: AmountArguments): AmountSource {
    return (args: unknown) => {
        if (typeof args !== 'object' || args === null || Array.isArray(args)) return undefined;
        const folded = [fold(names.amount), fold(names.currency)];
        const isVariant = (key: string) => key !== names.amount && key !== names.currency && folded.includes(fold(key));
        if (Object.keys(args).some(isVariant)) return { amount: undefined, currency: undefined } as unknown as ReturnType<AmountSource>;
        const amount = own(args, names.amount);
        const currency = own(args, names.currency);
        if (amount === undefined && currency === undefined) return undefined;
        return { amount, currency } as ReturnType<AmountSource>;
    };
}
