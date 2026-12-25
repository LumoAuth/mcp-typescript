import { createHash } from 'node:crypto';

/**
 * The digest of one exact tool call (`call_sha256`).
 *
 * An approval of a person can be bound to one call: the tool name and the
 * arguments. When the package redeems the approval (see `redeemGrant` in
 * ./decision), it sends this digest, and LumoAuth compares it with the
 * digest of the approved call.
 *
 *     call_sha256 = lower-case hex( SHA-256( UTF-8( JCS( {"arguments": A, "name": N} ) ) ) )
 *
 * - `N` is the tool name exactly as the client sent it.
 * - `A` is the arguments object of the call, and `{}` when the call has none.
 * - JCS is RFC 8785: no white space; member names sorted by UTF-16 code
 *   units; strings as `JSON.stringify` writes them; numbers as ECMAScript
 *   writes a double.
 *
 * `tests/vectors/call-digest.json` holds the test vectors that LumoAuth and
 * every LumoAuth package share. The canonical JSON of ./tool-hash is not
 * this form: it sorts member names by code point.
 */

const MAX_DEPTH = 64;

/** A call that has no digest: the package then cannot redeem an approval for it. */
export class CallDigestError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'CallDigestError';
    }
}

/** `true` when the string has no unpaired surrogate. */
function isWellFormed(text: string): boolean {
    for (let i = 0; i < text.length; i++) {
        const unit = text.charCodeAt(i);
        if (unit < 0xd800 || unit > 0xdfff) continue;
        if (unit > 0xdbff) return false;
        const next = text.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
        i++;
    }
    return true;
}

function jcsString(text: string): string {
    if (!isWellFormed(text)) throw new CallDigestError('the call holds text that is not Unicode');
    return JSON.stringify(text);
}

/** Order of two strings by UTF-16 code units (RFC 8785 section 3.2.3). */
function compareCodeUnits(a: string, b: string): number {
    return a < b ? -1 : a > b ? 1 : 0;
}

/** The RFC 8785 form of a JSON value. Throws {@link CallDigestError} for a value that has none. */
export function jcs(value: unknown, depth = 0): string {
    if (depth > MAX_DEPTH) throw new CallDigestError(`the call is nested deeper than ${MAX_DEPTH} levels`);
    if (value === null) return 'null';
    if (value === true) return 'true';
    if (value === false) return 'false';
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) throw new CallDigestError('the call holds a number that is not finite');
        return Object.is(value, -0) ? '0' : String(value);
    }
    if (typeof value === 'string') return jcsString(value);
    if (Array.isArray(value)) {
        // A hole or `undefined` in an array is `null` in JSON.
        return `[${Array.from(value, (item) => jcs(item === undefined ? null : item, depth + 1)).join(',')}]`;
    }
    if (typeof value === 'object') {
        const prototype = Object.getPrototypeOf(value);
        if (prototype !== Object.prototype && prototype !== null) throw new CallDigestError('the call holds a value that is not JSON');
        const record = value as Record<string, unknown>;
        // A member that is `undefined` is not sent in JSON.
        const keys = Object.keys(record)
            .filter((key) => record[key] !== undefined)
            .sort(compareCodeUnits);
        return `{${keys.map((key) => `${jcsString(key)}:${jcs(record[key], depth + 1)}`).join(',')}}`;
    }
    throw new CallDigestError('the call holds a value that is not JSON');
}

/** The text that {@link callDigest} hashes. */
export function canonicalCall(name: string, args: unknown): string {
    if (typeof name !== 'string') throw new CallDigestError('the name of a tool is a string');
    const callArguments = args === undefined || args === null ? {} : args;
    if (typeof callArguments !== 'object' || Array.isArray(callArguments)) {
        throw new CallDigestError('the arguments of a call are a JSON object');
    }
    return jcs({ arguments: callArguments, name });
}

/**
 * The digest of one call: 64 hexadecimal characters in lower case. Pass the
 * tool name and the arguments as the client sent them. Throws
 * {@link CallDigestError} for arguments that are not a JSON object.
 */
export function callDigest(name: string, args: unknown): string {
    return createHash('sha256').update(canonicalCall(name, args), 'utf8').digest('hex');
}

/** The amount and the currency of a call, as LumoAuth compares them with the approved ones. */
export interface CallAmount {
    /** A decimal string such as `"50.00"`: digits, at most 12 before the point and 4 after it. */
    amount: string;
    /** An ISO 4217 code in upper case, such as `"USD"`. */
    currency: string;
}

const AMOUNT = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
const CURRENCY = /^[A-Z]{3}$/;

/**
 * The amount of a call in the form that LumoAuth takes, or `undefined` when
 * the value has no exact form of that kind. A string is taken as it is. A
 * number is written without an exponent; a number that JavaScript cannot
 * write that way (`1e21`, `0.1 + 0.2`) has no exact form.
 */
export function decimalAmount(value: unknown): string | undefined {
    const text = typeof value === 'number' && Number.isFinite(value) ? String(value) : value;
    return typeof text === 'string' && AMOUNT.test(text) ? text : undefined;
}

/** `value` as a {@link CallAmount}, or `undefined` when one of its two members has not the right form. */
export function callAmount(value: { amount?: unknown; currency?: unknown }): CallAmount | undefined {
    const amount = decimalAmount(value.amount);
    const currency = typeof value.currency === 'string' && CURRENCY.test(value.currency) ? value.currency : undefined;
    return amount !== undefined && currency !== undefined ? { amount, currency } : undefined;
}
