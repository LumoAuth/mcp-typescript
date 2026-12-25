import type { Logger, RuntimeConfig, ToolTier } from './runtime';
import { pinnedToolDefinition, toolDefinitionHash } from './tool-hash';

/**
 * The tools that this MCP server serves, as the package last saw them in a
 * `tools/list` result, and what LumoAuth says about each of them.
 *
 * Every definition is hashed (see ./tool-hash). With a server key, the list
 * is reported to LumoAuth, and LumoAuth answers with the hash that an
 * administrator approved for each tool. In the mode `enforce`, a tool whose
 * definition is not the approved one is withheld: it is left out of
 * `tools/list` answers and its calls are refused. In the mode `record`, the
 * list is reported and nothing is withheld.
 *
 * Without a server key, the inventory only holds the definitions, so that
 * the package can tell which tools declare `readOnlyHint`.
 */

/** `approved`, or why the tool is not: `new`, `changed`, `unhashable` (no hash, or listed twice), `unknown` (never listed). */
export type PinState = 'approved' | 'new' | 'changed' | 'unhashable' | 'unknown';

export interface ToolReport {
    tools: Array<{ definition: Record<string, unknown>; hash: string }>;
    complete: boolean;
    client: { name: string; version: string };
}

export interface ToolReportAnswer {
    mode?: unknown;
    baseline_created?: unknown;
    tools?: unknown;
    rejected?: unknown;
    review_url?: unknown;
}

interface KnownTool {
    name: string;
    /** `null`: the definition has no hash. */
    hash: string | null;
    definition?: Record<string, unknown>;
    readOnlyHint: boolean;
    problem?: string;
}

interface Reporter {
    send: (report: ToolReport) => Promise<ToolReportAnswer>;
    clientInfo: { name: string; version: string };
}

/** Milliseconds between two reports, at least. */
const REPORT_MIN_INTERVAL_MS = 5000;
const REPORT_MAX_BACKOFF_MS = 300_000;
const REPORT_MAX_TOOLS = 500;
const MAX_LOGGED = 2000;

/**
 * A grant and a per-tool check name a tool in at most this many BYTES of
 * UTF-8, without the characters below and without a control character
 * (LumoAuth's rule; the cases are in
 * `sdk-contract/vectors/tool-names.json`). LumoAuth still records a tool
 * with another name, and never approves or grants it.
 */
export const MAX_GRANTABLE_TOOL_NAME_BYTES = 80;
const RESERVED_NAME_CHARACTERS = ['/', ':', '#', '*'];
/** Unicode category Cc: U+0000 to U+001F, U+007F, U+0080 to U+009F. */
const CONTROL_CHARACTER = /\p{Cc}/u;
const utf8 = new TextEncoder();

/**
 * LumoAuth's reason codes for a tool name that it can never grant or check
 * (`not_grantable_reason`), in the order in which LumoAuth checks them.
 */
export type ToolNameRefusalCode = 'name_too_long' | 'name_has_reserved_character' | 'name_has_control_character';

/**
 * LumoAuth's reason code for a tool name that it can never grant or check,
 * or `undefined` when it can: `name_too_long` (more than 80 bytes of UTF-8),
 * then `name_has_reserved_character` (one of `/ : # *`), then
 * `name_has_control_character` (a character of the Unicode category Cc).
 */
export function toolNameGrantRefusalCode(name: string): ToolNameRefusalCode | undefined {
    if (utf8.encode(name).length > MAX_GRANTABLE_TOOL_NAME_BYTES) return 'name_too_long';
    if (RESERVED_NAME_CHARACTERS.some((character) => name.includes(character))) return 'name_has_reserved_character';
    return CONTROL_CHARACTER.test(name) ? 'name_has_control_character' : undefined;
}

/**
 * A tool name for a log line: each control character (Unicode category Cc)
 * is replaced by a visible mark such as `[U+000A]`, so that a name cannot
 * start a new line in the log.
 */
export function printableToolName(name: string): string {
    return name.replace(/\p{Cc}/gu, (character) => `[U+${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}]`);
}

/**
 * Why LumoAuth can never grant or check a tool of this name, as words for a
 * log line, or `undefined` when it can. Bytes are counted, not characters:
 * 40 times `ä` fits, 41 times does not. The reasons are those of
 * {@link toolNameGrantRefusalCode}, in the same order.
 */
export function toolNameGrantRefusal(name: string): string | undefined {
    const code = toolNameGrantRefusalCode(name);
    if (code === undefined) return undefined;
    if (code === 'name_too_long') {
        return `its name is longer than ${MAX_GRANTABLE_TOOL_NAME_BYTES} bytes (${utf8.encode(name).length} bytes of UTF-8)`;
    }
    if (code === 'name_has_reserved_character') {
        return `its name holds the character '${RESERVED_NAME_CHARACTERS.find((character) => name.includes(character))}'`;
    }
    return `its name holds the control character ${printableToolName(CONTROL_CHARACTER.exec(name)?.[0] ?? '')}`;
}

function nameOf(tool: unknown): string {
    const name = typeof tool === 'object' && tool !== null ? (tool as { name?: unknown }).name : undefined;
    return typeof name === 'string' ? name : '';
}

function describe(tool: unknown, name: string): KnownTool {
    const annotations = (tool as { annotations?: { readOnlyHint?: unknown } | null }).annotations;
    const readOnlyHint = typeof annotations === 'object' && annotations !== null && annotations.readOnlyHint === true;
    try {
        return { name, hash: toolDefinitionHash(tool), definition: pinnedToolDefinition(tool), readOnlyHint };
    } catch (error) {
        return { name, hash: null, readOnlyHint: false, problem: (error as Error).message };
    }
}

export class ToolInventory {
    /** `enforce` or `record`, as LumoAuth last said; `undefined` before that. */
    mode: 'enforce' | 'record' | undefined;
    /** LumoAuth has an inventory for this server. Before that, nothing is withheld. */
    baseline = false;
    /** Where an administrator reviews the tools. */
    reviewUrl: string | undefined;
    /** When a list was last seen (ms), or 0. */
    observedAt = 0;

    private tools = new Map<string, KnownTool>();
    private listSeen = false;
    private complete = false;
    private approvedHashes = new Map<string, string | null>();
    private tiers = new Map<string, ToolTier>();
    /** The package's hash of a definition → LumoAuth's hash of the same definition. */
    private readonly lumoHashes = new Map<string, string>();
    private readonly logged = new Set<string>();
    private reporter: Reporter | undefined;
    private reportedSignature: string | undefined;
    private reporting: Promise<void> | undefined;
    private nextReportAt = 0;
    private failures = 0;
    private timer: ReturnType<typeof setTimeout> | undefined;
    private closed = false;

    constructor(
        private readonly now: () => number,
        private readonly log: Logger,
    ) {}

    /** Give the inventory the way to report (the runtime does this when a server key is set). */
    attach(reporter: Reporter): void {
        this.reporter = reporter;
    }

    /** `true` once a `tools/list` result was seen. */
    get hasList(): boolean {
        return this.listSeen;
    }

    /** `true` when unapproved tools are withheld: the mode is `enforce` and LumoAuth has an inventory. */
    get enforcing(): boolean {
        return this.reporter !== undefined && this.mode === 'enforce' && this.baseline;
    }

    knows(name: string): boolean {
        return this.tools.has(name);
    }

    /**
     * `true` when the package positively knows that the tool changes no state:
     * its current definition has `annotations.readOnlyHint: true`, and
     * LumoAuth's kind for it is `read`, or LumoAuth sent no kind for it.
     * Every other kind is not read-only, a kind that this release does not
     * know included (it is read as `execute`).
     */
    isReadOnly(name: string): boolean {
        const tier = this.tiers.get(name);
        return this.tools.get(name)?.readOnlyHint === true && (tier === undefined || tier === 'read');
    }

    /** Whether the definition of `name`, as last listed, is the approved one. */
    pinState(name: string): PinState {
        const tool = this.tools.get(name);
        if (!tool) return 'unknown';
        if (tool.hash === null) return 'unhashable';
        const approved = this.approvedHashes.get(name);
        if (approved === undefined || approved === null) return 'new';
        return (this.lumoHashes.get(tool.hash) ?? tool.hash) === approved ? 'approved' : 'changed';
    }

    /** `true` when LumoAuth has an approved definition under this name (whatever the tool looks like now). */
    hasApprovedName(name: string): boolean {
        return typeof this.approvedHashes.get(name) === 'string';
    }

    /** The package's own hash of the tool as last listed. */
    hashOf(name: string): string | null | undefined {
        return this.tools.get(name)?.hash;
    }

    /** How many of the listed tools are approved, and how many are not. */
    counts(): { listed: number; approved: number; unapproved: number } {
        let approved = 0;
        for (const name of this.tools.keys()) if (this.pinState(name) === 'approved') approved += 1;
        return { listed: this.tools.size, approved, unapproved: this.tools.size - approved };
    }

    /**
     * Take a `tools/list` result: remember the definitions, report the list
     * when it differs from the last report, and return the tools that may be
     * shown. In the mode `enforce` those are the approved ones; else all.
     *
     * @param complete `false` for one page of a list (`cursor` or `nextCursor`).
     */
    screen<T>(list: readonly T[], options: { complete: boolean }): T[] {
        const seen = new Map<string, KnownTool>();
        const twice = new Set<string>();
        for (const tool of list) {
            const name = nameOf(tool);
            if (!name) continue;
            if (seen.has(name)) twice.add(name);
            seen.set(name, describe(tool, name));
        }
        for (const name of twice) {
            seen.set(name, { name, hash: null, readOnlyHint: false, problem: 'the list names it twice' });
        }
        // One warning per tool whose name LumoAuth can never grant or check,
        // when the tool list is first read. The tool is still reported, so
        // that the portal shows it with the same reason.
        for (const name of seen.keys()) {
            const refusal = toolNameGrantRefusal(name);
            if (refusal === undefined) continue;
            this.logOnce(
                `name\u0000${name}`,
                'warn',
                `The tool '${printableToolName(name)}' cannot be granted: ${refusal}. LumoAuth records the tool and never approves or grants it, ` +
                    'so it is withheld under tool pinning and refused under per-tool grants. ' +
                    `Rename the tool: at most ${MAX_GRANTABLE_TOOL_NAME_BYTES} bytes of UTF-8, without '/', ':', '#' and '*', and without control characters.`,
            );
        }
        if (options.complete) {
            this.tools = seen;
            this.complete = true;
        } else {
            for (const [name, tool] of seen) this.tools.set(name, tool);
            this.complete = false;
        }
        this.listSeen = true;
        this.observedAt = this.now();
        this.maybeReport();
        this.noteUnapproved();
        if (!this.enforcing) return [...list];
        return list.filter((tool) => {
            const name = nameOf(tool);
            return name !== '' && this.pinState(name) === 'approved';
        });
    }

    /** Remember a `tools/list` result without filtering it. */
    observe(list: readonly unknown[], options: { complete: boolean }): void {
        this.screen(list, options);
    }

    // ── What LumoAuth says ────────────────────────────────────────────

    applyConfig(config: RuntimeConfig): void {
        this.mode = config.toolPinning.mode;
        this.reviewUrl = config.reviewUrl ?? this.reviewUrl;
        const hadBaseline = this.baseline;
        this.baseline = config.toolPinning.baselineAt !== null;
        // LumoAuth has no inventory (any more): the next report becomes the baseline.
        if (hadBaseline && !this.baseline) this.reportedSignature = undefined;
        this.approvedHashes = new Map();
        this.tiers = new Map();
        for (const tool of config.tools.values()) {
            this.approvedHashes.set(tool.name, tool.approvedHash);
            if (tool.tier) this.tiers.set(tool.name, tool.tier);
        }
        this.noteUnapproved();
        this.maybeReport();
    }

    private applyAnswer(answer: ToolReportAnswer, sent: Map<string, string>): void {
        if (answer.mode === 'enforce' || answer.mode === 'record') this.mode = answer.mode;
        if (typeof answer.review_url === 'string') this.reviewUrl = answer.review_url;
        this.baseline = true;
        for (const item of Array.isArray(answer.tools) ? answer.tools : []) {
            if (typeof item !== 'object' || item === null) continue;
            const { name, hash, approved_hash: approvedHash } = item as { name?: unknown; hash?: unknown; approved_hash?: unknown };
            if (typeof name !== 'string') continue;
            const local = sent.get(name);
            if (local !== undefined && typeof hash === 'string') {
                this.lumoHashes.set(local, hash);
                if (hash !== local) {
                    this.logOnce(
                        `hash\u0000${name}`,
                        'error',
                        `LumoAuth and this package compute different hashes for the tool '${printableToolName(name)}'. Please report this as a bug. ` +
                            'The tool keeps working with the hash of LumoAuth.',
                    );
                }
            }
            this.approvedHashes.set(name, typeof approvedHash === 'string' && approvedHash !== '' ? approvedHash : null);
        }
        for (const item of Array.isArray(answer.rejected) ? answer.rejected : []) {
            if (typeof item !== 'object' || item === null) continue;
            const { name, reason } = item as { name?: unknown; reason?: unknown };
            this.logOnce(
                `rejected\u0000${String(name)}\u0000${String(reason)}`,
                'warn',
                `LumoAuth did not take the tool '${printableToolName(String(name))}' into the inventory (${String(reason)}), so it cannot be approved.`,
            );
        }
        this.noteUnapproved();
    }

    /** One line for each tool that is not approved in its current form. */
    private noteUnapproved(): void {
        if (!this.reporter || !this.baseline || this.mode === undefined) return;
        const review = this.reviewUrl ? ` Review it at ${this.reviewUrl}` : ' An administrator reviews it on the MCP server\'s page in LumoAuth.';
        for (const tool of this.tools.values()) {
            const state = this.pinState(tool.name);
            if (state === 'approved') continue;
            const why =
                state === 'unhashable'
                    ? `its definition has no hash (${tool.problem ?? 'unknown reason'})`
                    : state === 'new'
                      ? 'its definition is new'
                      : 'its definition changed since it was approved';
            const key = `pin\u0000${this.mode}\u0000${tool.name}\u0000${tool.hash ?? ''}\u0000${state}`;
            if (this.mode === 'enforce') {
                this.logOnce(key, 'warn', `The tool '${printableToolName(tool.name)}' is withheld: ${why}.${state === 'unhashable' ? '' : review}`);
            } else {
                this.logOnce(key, 'info', `The tool '${printableToolName(tool.name)}' is not approved: ${why}. Tool pinning only records, so the tool stays available.${state === 'unhashable' ? '' : review}`);
            }
        }
    }

    private logOnce(key: string, level: 'info' | 'warn' | 'error', message: string): void {
        if (this.logged.has(key)) return;
        if (this.logged.size >= MAX_LOGGED) this.logged.clear();
        this.logged.add(key);
        this.log(level, message);
    }

    // ── Reporting ─────────────────────────────────────────────────────

    private hashable(): KnownTool[] {
        return [...this.tools.values()].filter((tool) => tool.hash !== null && tool.definition !== undefined);
    }

    private signature(): string {
        const pairs = this.hashable()
            .map((tool) => `${tool.name}\u0000${tool.hash}`)
            .sort();
        return `${this.complete ? 'complete' : 'partial'}\u0001${pairs.join('\u0001')}`;
    }

    /** Report the list when it differs from the last successful report, never more than once in 5 seconds. */
    private maybeReport(): void {
        if (!this.reporter || !this.listSeen || this.reporting || this.closed) return;
        // An empty first list is not made the baseline: every later tool would count as new.
        if (this.tools.size === 0 && !this.baseline) return;
        const signature = this.signature();
        if (signature === this.reportedSignature) return;
        const wait = this.nextReportAt - this.now();
        if (wait > 0) {
            if (!this.timer) {
                this.timer = setTimeout(() => {
                    this.timer = undefined;
                    this.maybeReport();
                }, wait);
                this.timer.unref?.();
            }
            return;
        }
        this.reporting = this.sendReport(signature).finally(() => {
            this.reporting = undefined;
            this.maybeReport();
        });
    }

    private async sendReport(signature: string): Promise<void> {
        const reporter = this.reporter as Reporter;
        this.nextReportAt = this.now() + REPORT_MIN_INTERVAL_MS;
        const all = this.hashable();
        const tools = all.slice(0, REPORT_MAX_TOOLS);
        if (all.length > tools.length) {
            this.logOnce('too-many', 'warn', `This server lists ${all.length} tools. LumoAuth takes ${REPORT_MAX_TOOLS} in an inventory, so the others cannot be approved.`);
        }
        const sent = new Map(tools.map((tool) => [tool.name, tool.hash as string]));
        try {
            const answer = await reporter.send({
                tools: tools.map((tool) => ({ definition: tool.definition as Record<string, unknown>, hash: tool.hash as string })),
                complete: this.complete && all.length === tools.length,
                client: reporter.clientInfo,
            });
            this.reportedSignature = signature;
            if (this.failures > 0) this.log('info', 'The tool inventory was reported to LumoAuth.');
            this.failures = 0;
            this.applyAnswer(answer, sent);
        } catch (error) {
            this.failures += 1;
            const retryAfter = (error as { retryAfter?: number }).retryAfter;
            const backoff = Math.min(REPORT_MAX_BACKOFF_MS, REPORT_MIN_INTERVAL_MS * 2 ** (this.failures - 1));
            this.nextReportAt = this.now() + Math.max(backoff, (retryAfter ?? 0) * 1000);
            if (this.failures === 1) {
                this.log('warn', `The tool inventory could not be reported: ${(error as Error).message} The package tries again; the approvals that it knows stay in force.`);
            }
        }
    }

    /** `true` while a report is on its way to LumoAuth. */
    get reportInFlight(): boolean {
        return this.reporting !== undefined;
    }

    /** Wait for a report that is on its way. */
    async settled(): Promise<void> {
        while (this.reporting) await this.reporting;
    }

    close(): void {
        this.closed = true;
        if (this.timer) clearTimeout(this.timer);
        this.timer = undefined;
    }
}
