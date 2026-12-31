import { printable } from '@lumoauth/mcp';

/**
 * The tip of a refused request, for `lumoauth dev`.
 *
 * LumoAuth explains a request that it refused on the home page of the
 * portal: the cause, the fix and the page where the fix is made. The Admin
 * API gives the same answer (`GET /admin/next-steps`). With an API key in
 * `LUMOAUTH_API_KEY`, `lumoauth dev` prints that answer in two lines, so that
 * the developer does not have to leave the terminal to learn why a client
 * could not connect or why a tool call was refused.
 *
 * The rules:
 *
 * - Only a step of kind `refused` or `broken` is a tip. A step that suggests
 *   what to set up next is not printed here.
 * - A tip is printed at most once per run: the key of its card is remembered.
 * - A tip is an extra. LumoAuth without the route (404), a key that may not
 *   read it (401, 403), an answer that is not the expected document and a
 *   LumoAuth that does not answer all print nothing. After 401, 403 or 404
 *   this run does not ask again.
 * - The key is an administrator's credential. It is sent to LumoAuth only,
 *   over https or to this machine, and never to the MCP server that
 *   `lumoauth` starts.
 * - The text of a card can hold names that people chose and values that
 *   came with the refused request, so every part is printed through
 *   `printable` and on one line.
 */

const TIP_KINDS = new Set(['refused', 'broken']);
const ASK_TIMEOUT_MS = 5_000;
const MAX_ANSWER_BYTES = 256 * 1024;
/** A refused call is recorded by LumoAuth before the proxy hears of it. A short wait covers the write. */
const AFTER_REFUSAL_MS = 400;
/** Refusals in a row (a client that retries) lead to one question. */
const MIN_INTERVAL_MS = 3_000;

export interface TipOptions {
    lumoauthUrl: string;
    org: string;
    apiKey: string | undefined;
    log: (line: string) => void;
    /** For tests. */
    fetch?: typeof fetch;
}

export interface Tips {
    /** Ask now, after the start. */
    atStart(): Promise<void>;
    /** Ask soon, after a request was refused. */
    afterRefusal(): void;
    close(): void;
}

function isThisMachine(host: string): boolean {
    const name = host.toLowerCase().replace(/^\[|\]$/g, '');
    return name === 'localhost' || name === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(name);
}

/** Whether the administrator's key may travel to this address. */
export function mayCarryApiKey(lumoauthUrl: string): boolean {
    if (!URL.canParse(lumoauthUrl)) return false;
    const url = new URL(lumoauthUrl);
    return url.protocol === 'https:' || (url.protocol === 'http:' && isThisMachine(url.hostname));
}

const text = (value: unknown, max = 300): string => (typeof value === 'string' ? printable(value.replace(/\s+/g, ' ').trim(), max) : '');

/** The two lines of a tip, or `undefined` when the answer holds none. */
export function tipLines(document: unknown): { key: string; lines: [string, string] } | undefined {
    const main = (document as { data?: { main?: unknown } } | null)?.data?.main;
    if (!main || typeof main !== 'object') return undefined;
    const card = main as Record<string, unknown>;
    if (typeof card.key !== 'string' || card.key === '' || typeof card.kind !== 'string' || !TIP_KINDS.has(card.kind)) return undefined;
    const title = text(card.title);
    const cause = text(card.cause);
    const fix = text(card.fix);
    const action = card.action && typeof card.action === 'object' ? (card.action as Record<string, unknown>).url : undefined;
    const link = typeof action === 'string' && /^https?:\/\//.test(action) && URL.canParse(action) ? text(action, 500) : '';
    if (title === '' && cause === '') return undefined;
    const first = cause === '' ? title : title === '' ? cause : `${title}: ${cause}`;
    const second = [fix, link].filter((part) => part !== '').join(' ');
    return { key: card.key, lines: [`  LumoAuth: ${first}`, `  → ${second === '' ? 'Open the portal for the details.' : second}`] };
}

export function createTips(options: TipOptions): Tips {
    const call = options.fetch ?? fetch;
    const shown = new Set<string>();
    let enabled = Boolean(options.apiKey) && mayCarryApiKey(options.lumoauthUrl);
    let asking = false;
    let lastAsked = 0;
    let timer: NodeJS.Timeout | undefined;

    async function ask(): Promise<void> {
        if (!enabled || asking) return;
        asking = true;
        lastAsked = Date.now();
        try {
            const response = await call(`${options.lumoauthUrl}/orgs/${encodeURIComponent(options.org)}/api/v1/admin/next-steps`, {
                headers: { Accept: 'application/json', 'X-API-Key': options.apiKey as string },
                redirect: 'error',
                signal: AbortSignal.timeout(ASK_TIMEOUT_MS),
            });
            if (response.status === 401 || response.status === 403 || response.status === 404) {
                // An earlier LumoAuth, or a key without the scope: this run does not ask again.
                enabled = false;
                return;
            }
            if (!response.ok) return;
            const body = await response.text();
            if (body.length > MAX_ANSWER_BYTES) return;
            const tip = tipLines(JSON.parse(body));
            if (!tip || shown.has(tip.key)) return;
            shown.add(tip.key);
            for (const line of tip.lines) options.log(line);
        } catch {
            // A tip is an extra: no answer, no line.
        } finally {
            asking = false;
        }
    }

    return {
        atStart: ask,
        afterRefusal() {
            if (!enabled || timer) return;
            const wait = Math.max(AFTER_REFUSAL_MS, lastAsked + MIN_INTERVAL_MS - Date.now());
            timer = setTimeout(() => {
                timer = undefined;
                void ask();
            }, wait);
            // A waiting question never keeps the process alive.
            timer.unref();
        },
        close() {
            if (timer) clearTimeout(timer);
            timer = undefined;
            enabled = false;
        },
    };
}
