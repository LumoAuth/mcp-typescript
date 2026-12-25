// A fake of what LumoAuth serves to an MCP server that has a server key:
// runtime/config, runtime/tools, runtime/token-status, runtime/events and
// tools/authorize. Every call must carry a valid assertion, which the fake
// verifies with the public half of the test key. Like LumoAuth, it takes an
// assertion once on runtime/tools, runtime/events and the single form of
// tools/authorize, and it refuses an assertion that is valid for more than
// 60 seconds. It also serves jit/redeem, which takes a JIT token as bearer.
import './network-guard.mjs';
import { createHash, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { toolDefinitionHash } from '../dist/index.mjs';
import { ISSUER, SERVER_ID, fakeLumoAuth } from './helpers.mjs';

const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');

/** A fixed test key. It opens nothing: no LumoAuth knows it. */
export const SEED = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
export const SERVER_KEY = `lmsk_${SEED.toString('base64url')}`;

export function publicKeyOf(seed = SEED) {
    return createPublicKey(createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: 'der', type: 'pkcs8' }));
}

export function kidOf(seed = SEED) {
    const raw = Buffer.from(publicKeyOf(seed).export({ format: 'jwk' }).x, 'base64url');
    return createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

/** Read a compact JWS; `valid` says whether the test key signed it. */
export function readAssertion(assertion, seed = SEED) {
    const [head, body, signature] = assertion.split('.');
    return {
        header: JSON.parse(Buffer.from(head, 'base64url').toString('utf8')),
        claims: JSON.parse(Buffer.from(body, 'base64url').toString('utf8')),
        valid: verify(null, Buffer.from(`${head}.${body}`), publicKeyOf(seed), Buffer.from(signature, 'base64url')),
    };
}

/** A clock that only moves when the test says so. */
export function fakeClock(start = Date.now()) {
    let now = start;
    const clock = () => now;
    clock.advance = (seconds) => {
        now += seconds * 1000;
    };
    return clock;
}

export const RUNTIME_BASE = `${ISSUER}/mcp/servers/${SERVER_ID}`;
export const REVIEW_URL = 'https://app.lumoauth.dev/t/acme/portal/ai-agents/mcp-servers/1/tools';

/**
 * `fakeRuntime(options)` -> `{ fetch, state, calls, handle, approve, ... }`.
 *
 * `state` can be changed while a test runs: `status`, `policyEnabled`,
 * `pinningMode`, `baselineAt`, `tools` (name -> approved_hash, tier, effect,
 * approval), `inactive` (token -> reason), `grants` (`<subject id>:<tool>`),
 * `down` (LumoAuth cannot be reached), `keyRefused`, `requireKey`,
 * `clockRefused` (401 that names the clock), `maxAge` (of an allowed single
 * answer; `undefined` leaves the member out, as an earlier server does),
 * `counted` (tools that a limit rule counts: `max_age` 0), `limits` (tool ->
 * `{ message, retry_after, limit_id, needs_approval }`: refused by a limit),
 * `actionIds` (send `Lumo-Action-Id`), `eventsFail` (answer 429 to
 * runtime/events this many times), `redeem` (JIT token -> `{ uses,
 * call_sha256, amount, currency, active }`), `redeemAnswer` (a fixed answer of
 * jit/redeem), `redeemDown`.
 */
export function fakeRuntime({
    seed = SEED,
    status = 'active',
    policyEnabled = false,
    pinningMode = 'enforce',
    baselineAt = null,
    tools = {},
    grants = [],
    requireDpop = false,
    checks = { strict_ttl: 5, relaxed_ttl: 60, refresh_interval: 60 },
    issuer = ISSUER,
    serverId = SERVER_ID,
    ...base
} = {}) {
    const inner = fakeLumoAuth(base);
    const state = {
        status,
        policyEnabled,
        pinningMode,
        baselineAt,
        requireDpop,
        checks,
        tools: new Map(Object.entries(tools)),
        inactive: new Map(),
        grants: new Set(grants),
        down: false,
        keyRefused: false,
        /** Answer 429 to runtime/tools this many times. */
        throttleReports: 0,
        /** name -> the hash of the definition last reported. */
        reported: new Map(),
        clockRefused: false,
        maxAge: 60,
        counted: new Set(),
        limits: new Map(),
        actionIds: true,
        eventsFail: 0,
        redeem: new Map(),
        redeemAnswer: undefined,
        redeemDown: false,
    };
    const calls = {
        ...inner.calls,
        config: 0,
        tools: [],
        tokenStatus: [],
        events: [],
        authorizeOne: [],
        authorizeBatch: [],
        assertions: [],
        /** Every runtime request: `{ method, path, traceparent, jti }`. */
        runtime: [],
        /** The `Lumo-Action-Id` values that were sent. */
        actionIds: [],
        /** Every jit/redeem request: `{ token, body, traceparent }`. */
        redeem: [],
        /** The tool_outcome events that were accepted. */
        get outcomes() {
            return calls.events.flatMap((body) => (body.events ?? []).filter((event) => event.type === 'tool_outcome'));
        },
        /** The request_refused events that were accepted. */
        get refusals() {
            return calls.events.flatMap((body) => (body.events ?? []).filter((event) => event.type === 'request_refused'));
        },
    };
    const runtimeBase = `${issuer}/mcp/servers/${serverId}`;
    const usedJti = new Set();
    let actions = 0;

    /** jit/redeem, as server/src/Controller/Api/JitPermissionController.php answers. */
    function redeem(get, bodyText) {
        const token = /^Bearer (.+)$/.exec(get('authorization') ?? '')?.[1] ?? '';
        let body;
        try {
            body = JSON.parse(bodyText);
        } catch {
            return { status: 400, body: { redeemed: false, error: 'invalid_request' } };
        }
        calls.redeem.push({ token, body, traceparent: get('traceparent') ?? undefined });
        if (state.redeemAnswer) return state.redeemAnswer;
        const grant = state.redeem.get(token);
        if (!grant) return { status: 401, body: { redeemed: false, error: 'invalid_token' } };
        for (const member of Object.keys(body)) {
            if (!['call_sha256', 'amount', 'currency'].includes(member)) return { status: 400, body: { redeemed: false, error: 'invalid_request', field: member } };
        }
        if (grant.active === false) return { status: 410, body: { redeemed: false, error: 'grant_not_active' } };
        if (grant.limit) {
            return {
                status: 429,
                body: { redeemed: false, error: 'limit_exceeded', error_description: grant.limit.message, limit: { limit_id: grant.limit.limit_id }, retry_after: grant.limit.retry_after ?? null },
                headers: grant.limit.retry_after == null ? {} : { 'Retry-After': String(grant.limit.retry_after) },
            };
        }
        if (grant.call_sha256 !== undefined) {
            if (typeof body.call_sha256 !== 'string') return { status: 400, body: { redeemed: false, error: 'call_required' } };
            if (body.call_sha256 !== grant.call_sha256) return { status: 409, body: { redeemed: false, error: 'call_mismatch' } };
        }
        if (grant.amount !== undefined) {
            if (body.amount === undefined) return { status: 400, body: { redeemed: false, error: 'amount_required' } };
            if (typeof body.amount !== 'string' || body.currency !== grant.currency || Number(body.amount) > Number(grant.amount)) {
                return { status: 409, body: { redeemed: false, error: 'amount_mismatch' } };
            }
        }
        if ((grant.uses ?? 1) <= 0) return { status: 409, body: { redeemed: false, error: 'grant_used' } };
        grant.uses = (grant.uses ?? 1) - 1;
        return { status: 200, body: { redeemed: true, call_sha256: body.call_sha256, uses_remaining: grant.uses } };
    }

    function config() {
        return {
            server_id: serverId,
            status: state.status,
            resource: undefined,
            require_dpop: state.requireDpop,
            scopes_supported: ['mcp:read'],
            token_lifetime: 600,
            checks: state.checks,
            tool_policy: { enabled: state.policyEnabled, rules: { read: 'everyone', write: 'grant', execute: 'grant', external: 'grant', destructive: 'ask', admin: 'grant' } },
            tool_pinning: { mode: state.pinningMode, baseline_at: state.baselineAt },
            tools: [...state.tools].map(([name, tool]) => ({
                name,
                approved_hash: tool.approved_hash ?? null,
                tier: tool.tier ?? 'write',
                effect: tool.effect ?? 'grant',
                ...(tool.approval ? { approval: tool.approval } : {}),
            })),
            review_url: REVIEW_URL,
        };
    }

    function report(body) {
        calls.tools.push(body);
        const baselineCreated = state.baselineAt === null;
        const answer = [];
        for (const { definition, hash } of body.tools) {
            // LumoAuth computes the hash itself; the client's hash is a cross-check.
            const own = toolDefinitionHash(definition);
            const known = state.tools.get(definition.name) ?? {};
            if (baselineCreated) known.approved_hash = own;
            else if (!('approved_hash' in known)) known.approved_hash = null;
            state.tools.set(definition.name, known);
            state.reported.set(definition.name, own);
            answer.push({ name: definition.name, hash: own, approved_hash: known.approved_hash, approved: known.approved_hash === own, client_hash: hash });
        }
        if (baselineCreated) state.baselineAt = '2026-12-24T00:00:00Z';
        return { mode: state.pinningMode, baseline_created: baselineCreated, tools: answer, rejected: [], review_url: REVIEW_URL };
    }

    /** One request to a runtime endpoint -> `{ status, body, headers }`, or `undefined` for another URL. */
    function handle(method, url, headers, bodyText) {
        const get = (name) => (typeof headers.get === 'function' ? headers.get(name) : headers[name]);
        if (method === 'POST' && url === `${issuer}/jit/redeem`) {
            if (state.down || state.redeemDown) return { status: 503, body: { redeemed: false, error: 'temporarily_unavailable' } };
            return redeem(get, bodyText);
        }
        if (!url.startsWith(`${runtimeBase}/`)) return undefined;
        const path = url.slice(runtimeBase.length);
        const authorization = get('authorization') ?? '';
        if (path === '/tools/authorize' && authorization === 'Bearer server-token') return undefined; // the older way
        if (state.down) return { status: 503, body: { error: 'temporarily_unavailable' } };
        const assertion = /^Bearer (.+)$/.exec(authorization)?.[1] ?? '';
        let read;
        try {
            read = readAssertion(assertion, seed);
        } catch {
            read = undefined;
        }
        const now = Math.floor(Date.now() / 1000);
        const good =
            read !== undefined &&
            read.valid &&
            read.header.alg === 'EdDSA' &&
            read.header.typ === 'lumoauth-mcp-server+jwt' &&
            read.header.kid === kidOf(seed) &&
            read.claims.iss === serverId &&
            read.claims.sub === serverId &&
            read.claims.aud === issuer &&
            // LumoAuth refuses an assertion that is valid for more than 60 seconds.
            read.claims.exp - read.claims.iat > 0 &&
            read.claims.exp - read.claims.iat <= 60 &&
            typeof read.claims.jti === 'string' &&
            /^[A-Za-z0-9._~-]{16,128}$/.test(read.claims.jti) &&
            // The tests may run with a clock of their own: allow a wide window.
            Math.abs(read.claims.iat - now) < 86_400;
        calls.runtime.push({ method, path, traceparent: get('traceparent') ?? undefined, jti: read?.claims?.jti });
        if (!good || state.keyRefused) return { status: 401, body: { error: 'invalid_server_key' } };
        if (state.clockRefused) {
            return {
                status: 401,
                body: { error: 'invalid_server_key', error_description: 'The assertion is not valid yet: check the clock of the MCP server (iat is 240 seconds ahead).' },
            };
        }
        calls.assertions.push(assertion);
        const body = bodyText ? JSON.parse(bodyText) : undefined;
        // The requests that change something take an assertion once.
        const spends = method === 'POST' && (path === '/runtime/tools' || path === '/runtime/events' || (path === '/tools/authorize' && !Array.isArray(body?.tools)));
        if (spends) {
            if (usedJti.has(read.claims.jti)) {
                return { status: 401, body: { error: 'assertion_used', error_description: 'This assertion was used for another request. Sign a new one for each request.' } };
            }
            usedJti.add(read.claims.jti);
        }
        if (method === 'GET' && path === '/runtime/config') {
            calls.config += 1;
            return { status: 200, body: config() };
        }
        if (method === 'POST' && path === '/runtime/tools') {
            if (state.throttleReports > 0) {
                state.throttleReports -= 1;
                return { status: 429, body: { error: 'rate_limited' }, headers: { 'Retry-After': '1' } };
            }
            return { status: 200, body: report(body) };
        }
        if (method === 'POST' && path === '/runtime/token-status') {
            calls.tokenStatus.push(body.token);
            const reason = state.inactive.get(body.token);
            return { status: 200, body: reason ? { active: false, reason } : { active: true, exp: now + 600 } };
        }
        if (method === 'POST' && path === '/runtime/events') {
            if (state.eventsFail > 0) {
                state.eventsFail -= 1;
                return { status: 429, body: { error: 'rate_limited' }, headers: { 'Retry-After': '1' } };
            }
            calls.events.push(body);
            return { status: 202, body: { accepted: body.events.length } };
        }
        if (method === 'POST' && path === '/tools/authorize') {
            const granted = (tool) => state.grants.has(`${body.subject.id}:${tool}`) || state.grants.has(`*:${tool}`);
            if (Array.isArray(body.tools)) {
                calls.authorizeBatch.push(body);
                const decisions = {};
                for (const tool of body.tools) decisions[tool] = { allowed: granted(tool), reason: granted(tool) ? 'granted' : 'no_matching_grant' };
                return { status: 200, body: { decisions } };
            }
            calls.authorizeOne.push(body);
            // A tool with the rule `ask`: an approval that the MCP server verified allows the call.
            const approved = body.approval === 'verified' && state.tools.get(body.tool)?.effect === 'ask';
            if (!approved && !granted(body.tool)) return { status: 403, body: { allowed: false, reason: 'no_matching_grant' } };
            const limit = state.limits.get(body.tool);
            if (limit) {
                return {
                    status: 403,
                    body: {
                        allowed: false,
                        reason: 'limit_exceeded',
                        decided_by: 'limit',
                        message: limit.message,
                        limit: { limit_id: limit.limit_id, rule: 'count', reason: 'count_exceeded', action: `mcp:${serverId}:${body.tool}`, scope: 'agent', window: 'hour' },
                        retry_after: limit.retry_after ?? null,
                        ...(limit.needs_approval ? { needs_approval: true } : {}),
                    },
                    headers: limit.retry_after == null ? {} : { 'Retry-After': String(limit.retry_after) },
                };
            }
            const answer = { allowed: true, reason: approved ? 'approved' : 'granted', tier: 'write', effect: approved ? 'ask' : 'grant' };
            if (state.counted.has(body.tool)) answer.max_age = 0;
            else if (state.maxAge !== undefined) answer.max_age = state.maxAge;
            const answerHeaders = {};
            if (state.actionIds) {
                actions += 1;
                answerHeaders['Lumo-Action-Id'] = `act_${actions.toString(16).padStart(24, '0')}`;
                calls.actionIds.push(answerHeaders['Lumo-Action-Id']);
            }
            return { status: 200, body: answer, headers: answerHeaders };
        }
        return { status: 404, body: { error: 'not_found' } };
    }

    const fetch = async (input, init = {}) => {
        const url = typeof input === 'string' ? input : input.url;
        if (state.down && url.startsWith(`${runtimeBase}/`)) throw new TypeError('fetch failed');
        if ((state.down || state.redeemDown) && url === `${issuer}/jit/redeem`) throw new TypeError('fetch failed');
        const answer = handle(init.method ?? 'GET', url, new Headers(init.headers), init.body === undefined ? '' : String(init.body));
        if (!answer) return inner.fetch(input, init);
        return new Response(JSON.stringify(answer.body), {
            status: answer.status,
            headers: { 'Content-Type': 'application/json', ...(answer.headers ?? {}) },
        });
    };

    return {
        fetch,
        state,
        calls,
        handle,
        /** Approve the definition of `name` that was reported last. */
        approve(name) {
            state.tools.get(name).approved_hash = state.reported.get(name);
        },
        /** The caller's tokens that reached runtime/token-status. */
        get tokensSeen() {
            return calls.tokenStatus;
        },
    };
}

/** Wait until `predicate()` holds (the package reports in the background). */
export async function until(predicate, what = 'the condition', timeoutMs = 3000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await predicate()) return;
        await new Promise((resolve) => setTimeout(resolve, 10));
    }
    throw new Error(`timed out waiting for ${what}`);
}
