import { createHash } from 'node:crypto';

/**
 * The hash that pins an MCP tool definition (`lumoauth-tool-hash-1`).
 *
 * LumoAuth and every LumoAuth package compute the same hash for the same
 * tool, so an administrator approves one definition and each package can
 * tell whether the tool that it serves is still that definition.
 *
 * - Hashed object: the members `name`, `title`, `description`,
 *   `inputSchema`, `outputSchema` and `annotations` of the tool as a
 *   `tools/list` result carries it. A member that is absent or `null` is left
 *   out. No other member is part of the pin.
 * - Canonical JSON: no white space; member names sorted by Unicode code point
 *   at every depth; arrays in order; strings with the shortest JSON escapes
 *   and nothing else escaped; numbers as ECMAScript writes them.
 * - Hash: `sha256:` and the lower-case hexadecimal SHA-256 of the UTF-8 bytes.
 *
 * `tests/vectors/tool-definition-hash.json` holds the shared test vectors.
 */
export const TOOL_HASH_FORM = 'lumoauth-tool-hash-1';

/** The members of a tool that the hash covers. */
export const PINNED_TOOL_MEMBERS = ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations'] as const;

const MAX_DEPTH = 64;

/** A tool definition that has no canonical form, and so no hash. */
export class ToolDefinitionError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ToolDefinitionError';
    }
}

/** `true` when the string has no unpaired surrogate. */
function isWellFormed(text: string): boolean {
    for (let i = 0; i < text.length; i++) {
        const unit = text.charCodeAt(i);
        if (unit < 0xd800 || unit > 0xdfff) continue;
        if (unit > 0xdbff) return false; // a low surrogate with no high one before it
        const next = text.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
        i++;
    }
    return true;
}

/**
 * Order of two strings by Unicode code point, which is also the order of
 * their UTF-8 bytes. The default JavaScript sort compares UTF-16 code units
 * and puts U+10000 before U+E000.
 */
export function compareCodePoints(a: string, b: string): number {
    let i = 0;
    let j = 0;
    while (i < a.length && j < b.length) {
        const x = a.codePointAt(i) as number;
        const y = b.codePointAt(j) as number;
        if (x !== y) return x - y;
        i += x > 0xffff ? 2 : 1;
        j += y > 0xffff ? 2 : 1;
    }
    return a.length - i - (b.length - j);
}

/** Canonical JSON of a JSON value. Throws {@link ToolDefinitionError} for a value that has none. */
export function canonicalJson(value: unknown, depth = 0): string {
    if (depth > MAX_DEPTH) throw new ToolDefinitionError(`the definition is nested deeper than ${MAX_DEPTH} levels`);
    if (value === null) return 'null';
    if (value === true) return 'true';
    if (value === false) return 'false';
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) throw new ToolDefinitionError('the definition holds a number that is not finite');
        return Object.is(value, -0) ? '0' : String(value);
    }
    if (typeof value === 'string') {
        if (!isWellFormed(value)) throw new ToolDefinitionError('the definition holds text that is not Unicode');
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item, depth + 1)).join(',')}]`;
    if (typeof value === 'object') {
        const record = value as Record<string, unknown>;
        const keys = Object.keys(record)
            .filter((key) => record[key] !== undefined)
            .sort(compareCodePoints);
        return `{${keys.map((key) => `${canonicalJson(key)}:${canonicalJson(record[key], depth + 1)}`).join(',')}}`;
    }
    throw new ToolDefinitionError('the definition holds a value that is not JSON');
}

/** The pinned members of a tool: what the hash covers and what a report sends. */
export function pinnedToolDefinition(tool: unknown): Record<string, unknown> {
    if (typeof tool !== 'object' || tool === null || Array.isArray(tool)) {
        throw new ToolDefinitionError('a tool definition is a JSON object');
    }
    const source = tool as Record<string, unknown>;
    const view: Record<string, unknown> = {};
    for (const member of PINNED_TOOL_MEMBERS) {
        if (source[member] !== undefined && source[member] !== null) view[member] = source[member];
    }
    if (typeof view.name !== 'string' || view.name === '') throw new ToolDefinitionError('a tool definition needs a name');
    return view;
}

/** The canonical JSON text that {@link toolDefinitionHash} hashes. */
export function canonicalToolDefinition(tool: unknown): string {
    return canonicalJson(pinnedToolDefinition(tool));
}

/**
 * The hash of a tool definition, `sha256:<64 hexadecimal characters>`. Pass
 * the tool as a `tools/list` result carries it (`inputSchema`, not a schema
 * object of a framework). Throws {@link ToolDefinitionError} for a definition
 * that has no canonical form.
 */
export function toolDefinitionHash(tool: unknown): string {
    return `sha256:${createHash('sha256').update(canonicalToolDefinition(tool), 'utf8').digest('hex')}`;
}
