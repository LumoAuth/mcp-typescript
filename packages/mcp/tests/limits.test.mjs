// What LumoAuth's limit rules and single-use approvals need from the
// package, end to end with the real MCP SDK and a fake LumoAuth: the
// members of a per-tool question, how long an answer is used again, a call
// that a limit refuses, the redemption of an approval before the tool runs,
// the trace context of every call to LumoAuth, and the outcome reports.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import express from 'express';
import { McpServer as McpServerV1 } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { McpServer as McpServerV2, createMcpHandler } from '@modelcontextprotocol/server';
import * as z from 'zod';
import { RuntimeEvents, authorizeToolCall, callDigest, ensureJit, getCaller, lumoAuth, reportToolOutcome } from '../dist/index.mjs';
import { ISSUER, RESOURCE, SERVER_ID, initialize, makeJitToken, makeToken } from './helpers.mjs';
import { SERVER_KEY, fakeClock, fakeRuntime } from './runtime-helpers.mjs';

const HEADERS = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-11-25',
};
const listTools = { jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} };
const callTool = (name, args = {}, id = 2) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });
const textOf = (body) => body.result?.content?.[0]?.text;
const bearer = (claims = {}) => `Bearer ${makeToken(claims)}`;
const DELEGATED = { sub: 'user-123', act: { sub: 'agent_agt_42' } };
const AGENT = { sub: 'agent_agt_42', is_agent: true };
const TRACE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

async function rpcBody(response) {
    const text = await response.text();
    if ((response.headers.get('content-type') ?? '').includes('text/event-stream')) {
        return text
            .split('\n')
            .filter((line) => line.startsWith('data:'))
            .map((line) => JSON.parse(line.slice(5).trim()))
            .find((message) => 'result' in message || 'error' in message);
    }
    return JSON.parse(text);
}

function logs() {
    const lines = [];
    const logger = (level, message) => lines.push(`${level}: ${message}`);
    logger.lines = lines;
    logger.matching = (pattern) => lines.filter((line) => pattern.test(line));
    return logger;
}

function keyedAuth(fake, extra = {}) {
    return lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, orgId: 'acme', serverKey: SERVER_KEY, fetch: fake.fetch, env: {}, logger: () => {}, ...extra });
}

const infoOf = (auth, claims = {}, headers = {}) =>
    auth.authenticate({ method: 'POST', url: RESOURCE, headers: { authorization: bearer(claims), ...headers } });

/** An Express app with one MCP server (SDK v1) for each request. */
async function startApp(auth, register, { secure = true, secureOptions = {} } = {}) {
    const app = express();
    app.use(express.json());
    app.post('/mcp', auth.protect(), async (req, res) => {
        const server = new McpServerV1({ name: 'payments', version: '1.0.0' });
        if (secure) auth.secureTools(server, secureOptions);
        register(server);
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
        res.on('close', () => {
            transport.close();
            server.close();
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
    });
    const listener = await new Promise((resolve) => {
        const l = app.listen(0, '127.0.0.1', () => resolve(l));
    });
    const url = `http://127.0.0.1:${listener.address().port}/mcp`;
    return {
        post: (body, headers = {}) => fetch(url, { method: 'POST', headers: { ...HEADERS, ...headers }, body: JSON.stringify(body) }),
        close: async () => {
            listener.close();
            await auth.close();
        },
    };
}

/** Send what waits and return the outcome reports that LumoAuth received. */
async function outcomesOf(auth, fake) {
    auth.runtime.events.flush();
    await auth.runtime.settled();
    return fake.calls.outcomes;
}

// ── The question ────────────────────────────────────────────────────

describe('tools/authorize, single form: who the question is about', () => {
    const fakeWith = () => fakeRuntime({ policyEnabled: true, tools: { refund: { effect: 'grant' } }, grants: ['*:refund'] });
    const ask = async (claims, options = {}) => {
        const fake = fakeWith();
        const auth = keyedAuth(fake, options);
        const decision = await authorizeToolCall({ auth, tool: 'refund', info: await infoOf(auth, claims), pin: 'name' });
        await auth.close();
        return { decision, asked: fake.calls.authorizeOne, ids: fake.calls.actionIds };
    };

    test('an agent that acts for a user: the question is about the agent and names the user', async () => {
        const { decision, asked } = await ask(DELEGATED);
        assert.equal(decision.allowed, true);
        assert.deepEqual(asked, [{ subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'refund', on_behalf_of: 'user-123' }]);
    });

    test("delegatedCalls 'subject': the question is about the user and names the acting agent", async () => {
        const { asked } = await ask(DELEGATED, { delegatedCalls: 'subject' });
        assert.deepEqual(asked, [{ subject: { type: 'user', id: 'user-123' }, tool: 'refund', actor: { type: 'agent', id: 'agent_agt_42' } }]);
    });

    test("delegatedCalls 'both': the user first, without an actor, and the agent last; the record is the agent's", async () => {
        const { decision, asked, ids } = await ask(DELEGATED, { delegatedCalls: 'both' });
        assert.deepEqual(asked, [
            { subject: { type: 'user', id: 'user-123' }, tool: 'refund' },
            { subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'refund', on_behalf_of: 'user-123' },
        ]);
        assert.equal(ids.length, 2);
        assert.equal(decision.actionId, ids[1]);
    });

    test("'both' and a user without the grant: the agent's question is never asked, so no use is counted", async () => {
        const fake = fakeRuntime({ policyEnabled: true, tools: { refund: { effect: 'grant' } }, grants: ['agent_agt_42:refund'] });
        const auth = keyedAuth(fake, { delegatedCalls: 'both' });
        const decision = await authorizeToolCall({ auth, tool: 'refund', info: await infoOf(auth, DELEGATED), pin: 'name' });
        assert.equal(decision.allowed, false);
        assert.deepEqual(fake.calls.authorizeOne.map((body) => body.subject.type), ['user']);
        await auth.close();
    });

    test('a person, an agent on its own, and a client that is no agent: no extra member', async () => {
        assert.deepEqual((await ask({})).asked, [{ subject: { type: 'user', id: 'user-123' }, tool: 'refund' }]);
        assert.deepEqual((await ask(AGENT)).asked, [{ subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'refund' }]);
        assert.deepEqual((await ask({ sub: 'user-123', act: { sub: 'client_abc' } })).asked, [{ subject: { type: 'user', id: 'user-123' }, tool: 'refund' }]);
        for (const mode of ['agent', 'both', 'subject']) {
            const { asked } = await ask({}, { delegatedCalls: mode });
            assert.ok(asked.every((body) => !('actor' in body) && !('on_behalf_of' in body) && !('amount' in body) && !('task_id' in body)));
        }
    });
});

// ── max_age ─────────────────────────────────────────────────────────

describe('how long an allowed answer is used again (max_age)', () => {
    const setUp = async (change = () => {}, options = {}) => {
        const fake = fakeRuntime({ policyEnabled: true, tools: { refund: { effect: 'grant' } }, grants: ['user-123:refund'] });
        change(fake.state);
        const clock = fakeClock();
        const auth = keyedAuth(fake, { now: clock, stopChecks: false, ...options });
        const info = await infoOf(auth);
        const call = () => authorizeToolCall({ auth, tool: 'refund', info, pin: 'name' });
        return { fake, clock, auth, call, questions: () => fake.calls.authorizeOne.length };
    };

    test('max_age 60 and the default of 30 seconds: the answer is used for 30 seconds, and it keeps its record id', async () => {
        const { clock, auth, call, questions, fake } = await setUp();
        const first = await call();
        clock.advance(29);
        const second = await call();
        assert.equal(questions(), 1);
        assert.equal(first.actionId, fake.calls.actionIds[0]);
        assert.equal(second.actionId, first.actionId, 'a call that used the kept answer reports with its record');
        clock.advance(2);
        const third = await call();
        assert.equal(questions(), 2);
        assert.notEqual(third.actionId, first.actionId);
        await auth.close();
    });

    test('max_age below the cache time wins', async () => {
        const { clock, auth, call, questions } = await setUp((state) => (state.maxAge = 10));
        await call();
        clock.advance(9);
        await call();
        assert.equal(questions(), 1);
        clock.advance(2);
        await call();
        assert.equal(questions(), 2);
        await auth.close();
    });

    test('max_age 0: LumoAuth is asked for every call, whatever the cache time is', async () => {
        const { auth, call, questions } = await setUp((state) => state.counted.add('refund'), { toolDecisionTtl: 300 });
        for (let i = 0; i < 4; i++) assert.equal((await call()).allowed, true);
        assert.equal(questions(), 4);
        await auth.close();
    });

    test('an earlier server sends no max_age: the cache time applies, as before', async () => {
        const { clock, auth, call, questions } = await setUp((state) => (state.maxAge = undefined));
        await call();
        clock.advance(29);
        await call();
        assert.equal(questions(), 1);
        clock.advance(2);
        await call();
        assert.equal(questions(), 2);
        await auth.close();
    });

    test('a refusal is kept as before', async () => {
        const { clock, auth, call, questions, fake } = await setUp((state) => state.grants.clear());
        assert.equal((await call()).reason, 'tool_not_granted');
        fake.state.grants.add('user-123:refund');
        assert.equal((await call()).allowed, false);
        assert.equal(questions(), 1);
        clock.advance(31);
        assert.equal((await call()).allowed, true);
        await auth.close();
    });
});

// ── limit_exceeded ──────────────────────────────────────────────────

describe('a call that a limit rule refuses', () => {
    const MESSAGE = 'Limit reached: At most 5 times mcp:mcp_billing:refund per hour for each user. Used 5; this call asks for 1 more.';
    const fakeWith = () => fakeRuntime({ policyEnabled: true, tools: { refund: { effect: 'grant' } }, grants: ['user-123:refund'] });
    const tools = (server) => server.registerTool('refund', { description: 'Refund an invoice' }, async () => ({ content: [{ type: 'text', text: 'refunded' }] }));

    test('the client reads LumoAuth\'s sentence and when to try again; the refusal is never kept', async () => {
        const fake = fakeWith();
        fake.state.limits.set('refund', { message: MESSAGE, retry_after: 120, limit_id: 'lim_0123456789abcdef' });
        const auth = keyedAuth(fake);
        const info = await infoOf(auth);
        const refused = await authorizeToolCall({ auth, tool: 'refund', info, pin: 'name' });
        assert.equal(refused.allowed, false);
        assert.equal(refused.reason, 'limit_exceeded');
        assert.equal(refused.message, `${MESSAGE} Try again in 120 seconds.`);
        assert.equal(refused.retryAfter, 120);
        assert.equal(refused.limitId, 'lim_0123456789abcdef');
        assert.equal(refused.actionId, undefined);

        // Asked again at once: a limit may have room a moment later.
        await authorizeToolCall({ auth, tool: 'refund', info, pin: 'name' });
        assert.equal(fake.calls.authorizeOne.length, 2);
        fake.state.limits.delete('refund');
        assert.equal((await authorizeToolCall({ auth, tool: 'refund', info, pin: 'name' })).allowed, true);

        // The counter for LumoAuth's audit log.
        auth.runtime.events.flush();
        await auth.runtime.settled();
        assert.deepEqual(
            fake.calls.refusals.filter((event) => event.reason === 'limit_exceeded').map((event) => event.count),
            [1, 1],
        );
        await auth.close();
    });

    test('without retry_after the text is the sentence alone', async () => {
        const fake = fakeWith();
        fake.state.limits.set('refund', { message: MESSAGE, limit_id: 'lim_1' });
        const auth = keyedAuth(fake);
        const refused = await authorizeToolCall({ auth, tool: 'refund', info: await infoOf(auth), pin: 'name' });
        assert.equal(refused.message, MESSAGE);
        assert.equal(refused.retryAfter, undefined);
        await auth.close();
    });

    test('secureTools: the tool does not run, and its error result carries the text', async () => {
        const fake = fakeWith();
        fake.state.limits.set('refund', { message: MESSAGE, retry_after: 1 });
        const auth = keyedAuth(fake);
        const app = await startApp(auth, tools);
        try {
            const body = await rpcBody(await app.post(callTool('refund'), { authorization: bearer() }));
            assert.equal(body.result.isError, true);
            assert.equal(textOf(body), `${MESSAGE} Try again in 1 second.`);
            // A tool that a limit would refuse still shows in the list.
            const list = await rpcBody(await app.post(listTools, { authorization: bearer() }));
            assert.deepEqual(list.result.tools.map((tool) => tool.name), ['refund']);
        } finally {
            await app.close();
        }
    });

    test('protect() alone: the same tool error, with a Retry-After header', async () => {
        const fake = fakeWith();
        fake.state.limits.set('refund', { message: MESSAGE, retry_after: 90 });
        const auth = keyedAuth(fake);
        const app = await startApp(auth, tools, { secure: false });
        try {
            const response = await app.post(callTool('refund'), { authorization: bearer() });
            assert.equal(response.status, 200);
            assert.equal(response.headers.get('retry-after'), '90');
            const body = await response.json();
            assert.equal(body.result.isError, true);
            assert.equal(textOf(body), `${MESSAGE} Try again in 90 seconds.`);
        } finally {
            await app.close();
        }
    });
});

// ── Redeem ──────────────────────────────────────────────────────────

describe('an approval is redeemed before the tool runs', () => {
    const approval = { type: 'payment_initiation', actions: ['wire'] };
    const jitFor = (extra = {}) => makeJitToken({ permissions: { authorization_details: [approval] }, ...extra });
    /** The app: a tool `wire` with the rule `jit`, whose schema has a default and drops what it does not name. */
    const setUp = async ({ secureOptions = {}, secure = true, state = () => {}, authOptions = {}, handler } = {}) => {
        const fake = fakeRuntime({ policyEnabled: false, pinningMode: 'record' });
        state(fake.state);
        const log = logs();
        const auth = keyedAuth(fake, { logger: log, ...authOptions });
        const ran = [];
        const run =
            handler ??
            (async (args) => {
                ran.push({ args, redeemedBefore: fake.calls.redeem.length });
                return { content: [{ type: 'text', text: `wired ${args.amount} ${args.currency}` }] };
            });
        const app = await startApp(
            auth,
            (server) => {
                server.registerTool(
                    'wire',
                    { description: 'Send money', inputSchema: { amount: z.string(), currency: z.string().default('USD') } },
                    secure ? run : auth.guard('wire', run, { jit: approval, ...secureOptions.guard }),
                );
                server.registerTool('balance', { description: 'Read the balance', annotations: { readOnlyHint: true } }, async () => ({ content: [{ type: 'text', text: '100' }] }));
            },
            { secure, secureOptions: { jit: { wire: approval }, ...secureOptions.secure } },
        );
        const wire = (jit, args = { amount: '50.00', note: 'as sent' }) =>
            app.post(callTool('wire', args), { authorization: bearer(AGENT), ...(jit ? { 'x-lumoauth-jit-token': jit } : {}) }).then(rpcBody);
        return { fake, auth, app, ran, wire, log };
    };
    const SENT = { amount: '50.00', note: 'as sent' };

    test('the JIT token is the bearer, the digest is of the call as the client sent it, and the tool runs after the answer', async () => {
        const jit = jitFor();
        const { fake, app, ran, wire } = await setUp({ state: (state) => state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) }) });
        try {
            assert.equal(textOf(await wire(jit)), 'wired 50.00 USD');
            assert.equal(fake.calls.redeem.length, 1);
            assert.equal(fake.calls.redeem[0].token, jit);
            // The handler received another form (a default, a member dropped): the digest is not of that form.
            assert.deepEqual(ran[0].args, { amount: '50.00', currency: 'USD' });
            assert.deepEqual(fake.calls.redeem[0].body, { call_sha256: callDigest('wire', SENT) });
            assert.equal(ran[0].redeemedBefore, 1, 'LumoAuth answered before the handler ran');
        } finally {
            await app.close();
        }
    });

    test('a used approval: the tool does not run, and the client learns which approval to ask for again', async () => {
        const jit = jitFor();
        const { fake, auth, app, ran, wire } = await setUp({ state: (state) => state.redeem.set(jit, { uses: 1 }) });
        try {
            assert.equal(textOf(await wire(jit)), 'wired 50.00 USD');
            const again = await wire(jit);
            assert.equal(again.result.isError, true);
            assert.equal(textOf(again), `This approval was used already. Ask for a new approval. authorization_details_hint=${JSON.stringify(approval)}`);
            assert.equal(ran.length, 1);
            auth.runtime.events.flush();
            await auth.runtime.settled();
            assert.deepEqual(fake.calls.refusals.map((event) => `${event.reason} ${event.tool}`), ['approval_not_redeemed wire']);
        } finally {
            await app.close();
        }
    });

    test('an approval for other arguments, and one that is no longer active', async () => {
        const jit = jitFor();
        const gone = jitFor();
        const { app, ran, wire } = await setUp({
            state: (state) => {
                state.redeem.set(jit, { uses: 5, call_sha256: callDigest('wire', { amount: '50.00' }) });
                state.redeem.set(gone, { active: false });
            },
        });
        try {
            const other = await wire(jit, { amount: '5000.00' });
            assert.equal(other.result.isError, true);
            assert.match(textOf(other), /^The approval is for another call: the arguments differ from the approved ones\. Ask for a new approval for this call\. authorization_details_hint=/);
            assert.match(textOf(await wire(gone)), /^This approval is no longer active\. Ask for a new approval\. authorization_details_hint=/);
            assert.equal(ran.length, 0);
            assert.equal(textOf(await wire(jit, { amount: '50.00' })), 'wired 50.00 USD');
        } finally {
            await app.close();
        }
    });

    test('an approval with an amount: the amount rule sends the amount and the currency, and LumoAuth refuses a call above it', async () => {
        const jit = jitFor();
        const { fake, app, ran, wire } = await setUp({
            secureOptions: { secure: { amount: { wire: (args) => ({ amount: args.amount, currency: args.currency ?? 'USD' }) } } },
            state: (state) => state.redeem.set(jit, { uses: 2, amount: '50.00', currency: 'USD' }),
        });
        try {
            assert.equal(textOf(await wire(jit, { amount: '50.00' })), 'wired 50.00 USD');
            assert.deepEqual(fake.calls.redeem[0].body, { call_sha256: callDigest('wire', { amount: '50.00' }), amount: '50.00', currency: 'USD' });
            const above = await wire(jit, { amount: '80.00' });
            assert.equal(above.result.isError, true);
            assert.match(textOf(above), /^The approval does not cover the amount of this call/);
            assert.equal(ran.length, 1);
        } finally {
            await app.close();
        }
    });

    test('an approval with an amount and no amount rule: the refusal names the option', async () => {
        const jit = jitFor();
        const { app, ran, wire } = await setUp({ state: (state) => state.redeem.set(jit, { uses: 1, amount: '50.00', currency: 'USD' }) });
        try {
            const refused = await wire(jit);
            assert.equal(refused.result.isError, true);
            assert.match(textOf(refused), /did not send the amount of the call of 'wire'.*the amount option of auth\.secureTools\(\) or auth\.guard\(\)/);
            assert.equal(ran.length, 0);
        } finally {
            await app.close();
        }
    });

    test('an amount that has no exact decimal form: refused without a request to LumoAuth', async () => {
        const jit = jitFor();
        for (const amount of [(args) => ({ amount: 1e21, currency: 'USD' }), (args) => ({ amount: 0.1 + 0.2, currency: 'USD' }), () => ({ amount: '50.00', currency: 'dollars' }), () => 'fifty', () => {
            throw new Error('bug in the rule');
        }]) {
            const { fake, app, ran, wire } = await setUp({ secureOptions: { secure: { amount: { wire: amount } } }, state: (state) => state.redeem.set(jit, { uses: 9 }) });
            try {
                const refused = await wire(jit);
                assert.equal(refused.result.isError, true);
                assert.match(textOf(refused), /^The amount of this call of 'wire' cannot be read/);
                assert.equal(fake.calls.redeem.length, 0);
                assert.equal(ran.length, 0);
            } finally {
                await app.close();
            }
        }
        // A number with an exact form is written without an exponent; no amount means that none is sent.
        const { fake, app, wire } = await setUp({
            secureOptions: { secure: { amount: { wire: (args) => (args.note ? undefined : { amount: 50.5, currency: 'EUR' }) } } },
            state: (state) => state.redeem.set(jit, { uses: 9 }),
        });
        try {
            await wire(jit, { amount: '50.50' });
            assert.deepEqual(fake.calls.redeem[0].body, { call_sha256: callDigest('wire', { amount: '50.50' }), amount: '50.5', currency: 'EUR' });
            await wire(jit);
            assert.deepEqual(fake.calls.redeem[1].body, { call_sha256: callDigest('wire', SENT) });
        } finally {
            await app.close();
        }
    });

    test('a limit refuses the redemption: the text is LumoAuth\'s, with the time to try again', async () => {
        const jit = jitFor();
        const { fake, auth, app, ran, wire } = await setUp({
            state: (state) => state.redeem.set(jit, { limit: { message: 'Limit reached: At most 500.00 USD per day.', retry_after: 30, limit_id: 'lim_9' } }),
        });
        try {
            const refused = await wire(jit);
            assert.equal(refused.result.isError, true);
            assert.equal(textOf(refused), 'Limit reached: At most 500.00 USD per day. Try again in 30 seconds.');
            assert.equal(ran.length, 0);
            auth.runtime.events.flush();
            await auth.runtime.settled();
            assert.deepEqual(fake.calls.refusals.map((event) => event.reason), ['limit_exceeded']);
        } finally {
            await app.close();
        }
    });

    test('every answer that is not "200, redeemed: true" refuses the call, after one attempt', async () => {
        const jit = jitFor();
        const answers = [
            { status: 500, body: { error: 'server_error' } },
            { status: 503, body: { redeemed: false, error: 'temporarily_unavailable' } },
            { status: 401, body: { redeemed: false, error: 'invalid_token' } },
            { status: 403, body: { redeemed: false, error: 'insufficient_scope' } },
            { status: 404, body: { redeemed: false, error: 'tenant_not_found' } },
            { status: 429, body: { redeemed: false, error: 'rate_limit_exceeded' } },
            { status: 200, body: { redeemed: false } },
            { status: 200, body: { redeemed: 'true' } },
            { status: 200, body: 'ok' },
            { status: 202, body: { redeemed: true } },
            { status: 409, body: { redeemed: false, error: 'something_new' } },
        ];
        for (const answer of answers) {
            const { fake, app, ran, wire } = await setUp({ state: (state) => (state.redeemAnswer = answer) });
            try {
                const refused = await wire(jit);
                assert.equal(refused.result.isError, true, JSON.stringify(answer));
                assert.equal(textOf(refused), 'LumoAuth did not confirm the approval, so the tool was not run.');
                assert.equal(fake.calls.redeem.length, 1, 'one attempt');
                assert.equal(ran.length, 0);
            } finally {
                await app.close();
            }
        }
        // LumoAuth cannot be reached: no outage grace for an approval.
        const { app, ran, wire } = await setUp({ state: (state) => ((state.redeemDown = true), state.redeem.set(jit, { uses: 9 })) });
        try {
            assert.equal(textOf(await wire(jit)), 'LumoAuth did not confirm the approval, so the tool was not run.');
            assert.equal(ran.length, 0);
        } finally {
            await app.close();
        }
    });

    test('a tool without an approval rule is never redeemed', async () => {
        const jit = jitFor();
        const { fake, app } = await setUp({ state: (state) => state.redeem.set(jit, { uses: 1 }) });
        try {
            const body = await rpcBody(await app.post(callTool('balance'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(body), '100');
            assert.equal(fake.calls.redeem.length, 0);
        } finally {
            await app.close();
        }
    });

    test('authorization_details of the access token itself are no approval: the caller gets the answer of a caller without one', async () => {
        const access = makeToken({ ...AGENT, authorization_details: [approval] });
        const handlerWithEnsure = async (args, extra) => {
            await ensureJit(extra, 'wire', approval);
            return { content: [{ type: 'text', text: 'wired' }] };
        };
        // The rule of secureTools(), the rule of guard(), and ensureJit() in a handler.
        for (const options of [{}, { secure: false }, { secureOptions: { secure: { jit: {} } }, handler: handlerWithEnsure }]) {
            const { fake, app, ran } = await setUp({ ...options, state: (state) => (state.redeemAnswer = { status: 200, body: { redeemed: true } }) });
            try {
                const refused = await rpcBody(await app.post(callTool('wire', SENT), { authorization: `Bearer ${access}` }));
                assert.equal(refused.result.isError, true);
                assert.equal(textOf(refused), `Tool 'wire' requires JIT authorization_details (payment_initiation); authorization_details_hint=${JSON.stringify(approval)}`);
                assert.equal(fake.calls.redeem.length, 0, 'no request to jit/redeem');
                assert.equal(ran.length, 0);
            } finally {
                await app.close();
            }
        }
    });

    test('the same access token with a JIT token in the header: redeemed with the JIT token, and the access token never reaches jit/redeem', async () => {
        const access = makeToken({ ...AGENT, authorization_details: [approval] });
        const jit = jitFor();
        const seen = [];
        let inner;
        const { fake, app, ran } = await setUp({
            state: (state) => state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) }),
            authOptions: {
                fetch: (input, init = {}) => {
                    seen.push({ url: String(input), text: `${JSON.stringify([...new Headers(init.headers)])} ${init.body ?? ''}` });
                    return inner(input, init);
                },
            },
        });
        inner = fake.fetch;
        try {
            const body = await rpcBody(await app.post(callTool('wire', SENT), { authorization: `Bearer ${access}`, 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(body), 'wired 50.00 USD');
            assert.equal(ran.length, 1);
            assert.deepEqual(fake.calls.redeem.map(({ token, body: sent }) => ({ token, body: sent })), [{ token: jit, body: { call_sha256: callDigest('wire', SENT) } }]);
            const withAccess = [...new Set(seen.filter((call) => call.text.includes(access)).map((call) => new URL(call.url).pathname.split('/').slice(-2).join('/')))];
            assert.deepEqual(withAccess, ['runtime/token-status'], 'the access token goes to the stop check and nowhere else');
            assert.deepEqual([...new Set(seen.filter((call) => call.text.includes(jit)).map((call) => call.url))], [`${ISSUER}/jit/redeem`]);
        } finally {
            await app.close();
        }
    });

    test('a tool with the rule "ask": entries of the access token do not count, and LumoAuth is not told of a verified approval', async () => {
        const hint = { type: 'mcp_tool', actions: ['wire'], locations: [RESOURCE] };
        const access = makeToken({ ...AGENT, authorization_details: [hint] });
        for (const secure of [true, false]) {
            const fake = fakeRuntime({ policyEnabled: true, tools: { wire: { effect: 'ask', tier: 'destructive', approval: hint } } });
            fake.state.redeemAnswer = { status: 200, body: { redeemed: true } };
            const auth = keyedAuth(fake);
            const ran = [];
            const seenDetails = [];
            const app = await startApp(
                auth,
                (server) =>
                    server.registerTool('wire', { description: 'Send money' }, async (extra) => {
                        ran.push('wire');
                        seenDetails.push(getCaller(extra).authorizationDetails);
                        return { content: [{ type: 'text', text: 'wired' }] };
                    }),
                { secure },
            );
            try {
                const refused = await rpcBody(await app.post(callTool('wire'), { authorization: `Bearer ${access}` }));
                assert.equal(refused.result.isError, true);
                assert.equal(textOf(refused), `Tool 'wire' requires JIT authorization_details (mcp_tool); authorization_details_hint=${JSON.stringify(hint)}`);
                const decision = await authorizeToolCall({ auth, tool: 'wire', info: await auth.authenticate({ method: 'POST', url: RESOURCE, headers: { authorization: `Bearer ${access}` } }), pin: 'name' });
                assert.equal(decision.reason, 'approval_required');
                assert.deepEqual(decision.missingDetails, [hint]);
                assert.deepEqual(fake.calls.authorizeOne, [], 'no question with approval: verified, and no other question');
                assert.equal(fake.calls.redeem.length, 0);
                assert.deepEqual(ran, []);

                // With the JIT token of the person's approval, the call runs, and the tool still reads what both tokens carry.
                const jit = makeJitToken({ permissions: { authorization_details: [hint] } });
                const allowed = await rpcBody(await app.post(callTool('wire'), { authorization: `Bearer ${access}`, 'x-lumoauth-jit-token': jit }));
                assert.equal(textOf(allowed), 'wired');
                assert.deepEqual(fake.calls.authorizeOne, [{ subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'wire', approval: 'verified' }]);
                assert.equal(fake.calls.redeem[0].token, jit);
                assert.deepEqual(seenDetails, [[hint, hint]]);
            } finally {
                await app.close();
            }
        }
    });

    test('caller.isJit says that a verified JIT token came with the request; caller.authorizationDetails shows what both tokens carry', async () => {
        const fake = fakeRuntime();
        const auth = keyedAuth(fake);
        const access = makeToken({ ...AGENT, jit: true, authorization_details: [approval], permissions: { jit_request_id: 'jit_req_1' } });
        const authenticate = (headers = {}) => auth.authenticate({ method: 'POST', url: RESOURCE, headers: { authorization: `Bearer ${access}`, ...headers } });
        const alone = (await authenticate()).extra.caller;
        assert.equal(alone.isJit, false, 'claims of the access token do not make an approval');
        assert.deepEqual(alone.authorizationDetails, [approval]);
        const withJit = (await authenticate({ 'x-lumoauth-jit-token': jitFor() })).extra.caller;
        assert.equal(withJit.isJit, true);
        assert.deepEqual(withJit.authorizationDetails, [approval, approval]);
        // A JIT token that is not accepted changes nothing.
        const refused = (await authenticate({ 'x-lumoauth-jit-token': 'not-a-jwt' })).extra.caller;
        assert.equal(refused.isJit, false);
        assert.ok(refused.jitTokenError);
        await auth.close();
    });

    test('a JIT token that covers another approval than the rule asks for is no approval either', async () => {
        const other = makeJitToken({ permissions: { authorization_details: [{ type: 'payment_initiation', actions: ['refund'] }] } });
        const access = makeToken({ ...AGENT, authorization_details: [approval] });
        const { fake, app, ran } = await setUp({ state: (state) => (state.redeemAnswer = { status: 200, body: { redeemed: true } }) });
        try {
            const refused = await rpcBody(await app.post(callTool('wire', SENT), { authorization: `Bearer ${access}`, 'x-lumoauth-jit-token': other }));
            assert.equal(refused.result.isError, true);
            assert.match(textOf(refused), /requires JIT authorization_details \(payment_initiation\)/);
            assert.equal(fake.calls.redeem.length, 0);
            assert.equal(ran.length, 0);
        } finally {
            await app.close();
        }
    });

    test('the JIT token reaches jit/redeem and no other address', async () => {
        const jit = jitFor();
        const fake = fakeRuntime({ policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] });
        fake.state.redeem.set(jit, { uses: 1 });
        const seen = [];
        const auth = keyedAuth(fake, {
            fetch: (input, init = {}) => {
                seen.push({ url: String(input), text: `${JSON.stringify([...new Headers(init.headers)])} ${init.body ?? ''}` });
                return fake.fetch(input, init);
            },
        });
        const app = await startApp(
            auth,
            (server) => server.registerTool('wire', { description: 'Send money' }, async () => ({ content: [{ type: 'text', text: 'wired' }] })),
            { secureOptions: { jit: { wire: approval } } },
        );
        try {
            const body = await rpcBody(await app.post(callTool('wire'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(body), 'wired');
            const holders = seen.filter((call) => call.text.includes(jit)).map((call) => call.url);
            assert.deepEqual(holders, [`${ISSUER}/jit/redeem`]);
        } finally {
            await app.close();
        }
    });

    test('protect() and guard() without secureTools decide the same call: one question and one redemption', async () => {
        const jit = jitFor();
        const fake = fakeRuntime({ policyEnabled: true, tools: { wire: { effect: 'ask', tier: 'destructive', approval } } });
        fake.state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) });
        fake.state.counted.add('wire');
        const auth = keyedAuth(fake);
        const ran = [];
        const app = await startApp(
            auth,
            (server) =>
                server.registerTool(
                    'wire',
                    { description: 'Send money', inputSchema: { amount: z.string(), currency: z.string().default('USD') } },
                    auth.guard(
                        'wire',
                        async (args) => {
                            ran.push(args);
                            return { content: [{ type: 'text', text: 'wired' }] };
                        },
                        { jit: approval },
                    ),
                ),
            { secure: false },
        );
        try {
            const body = await rpcBody(await app.post(callTool('wire', SENT), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(body), 'wired');
            assert.equal(fake.calls.authorizeOne.length, 1, 'LumoAuth counted one use');
            assert.deepEqual(fake.calls.authorizeOne[0], { subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'wire', approval: 'verified' });
            assert.equal(fake.calls.redeem.length, 1, 'the approval was spent once');
            assert.equal(ran.length, 1);
            // The outcome goes to the record of that one decision.
            const outcomes = await outcomesOf(auth, fake);
            assert.deepEqual(outcomes.map((event) => [event.action_id, event.outcome]), [[fake.calls.actionIds[0], 'succeeded']]);
        } finally {
            await app.close();
        }
    });

    test('ensureJit() in a handler: awaited, it redeems the approval before the work of the tool', async () => {
        const jit = jitFor();
        const order = [];
        const { fake, app, wire } = await setUp({
            secureOptions: { secure: { jit: {} } },
            state: (state) => state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) }),
            handler: async (args, extra) => {
                await ensureJit(extra, 'wire', approval);
                order.push(`work after ${fake.calls.redeem.length} redemption`);
                return { content: [{ type: 'text', text: 'wired' }] };
            },
        });
        try {
            assert.equal(textOf(await wire(jit)), 'wired');
            assert.deepEqual(order, ['work after 1 redemption']);
            const again = await wire(jit);
            assert.equal(again.result.isError, true);
            assert.match(textOf(again), /^This approval was used already/);
            assert.equal(order.length, 1, 'the work was not done a second time');
            // Without the approval, the refusal is the one of 2.0: thrown at once.
            assert.match(textOf(await wire(undefined)), /requires JIT authorization_details \(payment_initiation\)/);
        } finally {
            await app.close();
        }
    });

    test('ensureJit() that a handler does not await: the result is withheld when LumoAuth does not confirm, and the log says to await it', async () => {
        const jit = jitFor();
        const { app, wire, log } = await setUp({
            secureOptions: { secure: { jit: {} } },
            state: (state) => state.redeem.set(jit, { uses: 0 }),
            handler: async (args, extra) => {
                ensureJit(extra, 'wire', approval);
                return { content: [{ type: 'text', text: 'wired' }] };
            },
        });
        try {
            const refused = await wire(jit);
            assert.equal(refused.result.isError, true);
            assert.match(textOf(refused), /^This approval was used already/);
            assert.equal(log.matching(/^error: The handler of the tool 'wire' did not await ensureJit\(\)/).length, 1);
        } finally {
            await app.close();
        }
    });

    test('ensureJit() in a handler without a guard: refused at once, whether awaited or not, and the log names the fix', async () => {
        for (const awaited of [true, false]) {
            const jit = jitFor();
            const fake = fakeRuntime({ policyEnabled: false, pinningMode: 'record' });
            fake.state.redeem.set(jit, { uses: 5 });
            const log = logs();
            const auth = keyedAuth(fake, { logger: log });
            const work = [];
            const app = await startApp(
                auth,
                (server) =>
                    server.registerTool('wire', { description: 'Send money' }, async (extra) => {
                        if (awaited) await ensureJit(extra, 'wire', approval);
                        else ensureJit(extra, 'wire', approval);
                        work.push('done');
                        return { content: [{ type: 'text', text: 'wired' }] };
                    }),
                { secure: false },
            );
            try {
                const refused = await rpcBody(await app.post(callTool('wire'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
                assert.equal(refused.result.isError, true);
                assert.match(textOf(refused), /LumoAuth did not confirm the approval, so the tool was not run\./);
                assert.deepEqual(work, [], 'the work of the tool was not done');
                assert.equal(fake.calls.redeem.length, 0, 'no use of the approval was spent');
                assert.equal(log.matching(/^error: ensureJit\(\) for the tool 'wire' ran in a handler without a guard.*auth\.secureTools\(server\).*auth\.guard\('wire', handler\)/).length, 1);
            } finally {
                await app.close();
            }
        }
    });

    test('ensureJit() with another name than the tool: the digest is of the call that the client made', async () => {
        const jit = jitFor();
        const { fake, app, wire } = await setUp({
            secureOptions: { secure: { jit: {} } },
            state: (state) => state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) }),
            handler: async (args, extra) => {
                await ensureJit(extra, 'large transfer', approval);
                return { content: [{ type: 'text', text: 'wired' }] };
            },
        });
        try {
            assert.equal(textOf(await wire(jit)), 'wired');
            assert.equal(fake.calls.redeem[0].body.call_sha256, callDigest('wire', SENT));
        } finally {
            await app.close();
        }
    });

    test('a guard() inside secureTools() with the same approval: redeemed once', async () => {
        const jit = jitFor();
        const fake = fakeRuntime({ policyEnabled: false, pinningMode: 'record' });
        fake.state.redeem.set(jit, { uses: 1 });
        const auth = keyedAuth(fake);
        const app = await startApp(
            auth,
            (server) => server.registerTool('wire', { description: 'Send money' }, auth.guard('wire', async () => ({ content: [{ type: 'text', text: 'wired' }] }), { jit: approval })),
            { secureOptions: { jit: { wire: approval } } },
        );
        try {
            const body = await rpcBody(await app.post(callTool('wire'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(body), 'wired');
            assert.equal(fake.calls.redeem.length, 1);
        } finally {
            await app.close();
        }
    });

    test('SDK v2 (createMcpHandler): the same redemption, with the arguments as sent', async () => {
        const jit = jitFor();
        const fake = fakeRuntime({ policyEnabled: false, pinningMode: 'record' });
        fake.state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) });
        const auth = keyedAuth(fake);
        const handler = createMcpHandler(() => {
            const server = new McpServerV2({ name: 'payments-v2', version: '1.0.0' });
            auth.secureTools(server, { jit: { wire: approval } });
            server.registerTool('wire', { description: 'Send money', inputSchema: z.object({ amount: z.string(), currency: z.string().default('USD') }) }, async (args) => ({
                content: [{ type: 'text', text: `wired ${args.amount} ${args.currency}` }],
            }));
            return server;
        });
        const post = async (body, headers = {}) => {
            const request = new Request(RESOURCE, { method: 'POST', headers: { ...HEADERS, ...headers }, body: JSON.stringify(body) });
            const info = await auth.gate(request);
            if (info instanceof Response) return info;
            return handler.fetch(request, { authInfo: info });
        };
        try {
            const headers = { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit };
            await post(initialize, headers);
            assert.equal(textOf(await rpcBody(await post(callTool('wire', SENT), headers))), 'wired 50.00 USD');
            assert.deepEqual(fake.calls.redeem.map((call) => call.body), [{ call_sha256: callDigest('wire', SENT) }]);
            const again = await rpcBody(await post(callTool('wire', SENT), headers));
            assert.equal(again.result.isError, true);
            assert.match(textOf(again), /^This approval was used already/);
        } finally {
            await auth.close();
        }
    });
});

// ── Trace context ───────────────────────────────────────────────────

describe('trace context on the calls to LumoAuth', () => {
    const approval = { type: 'payment_initiation', actions: ['wire'] };
    const setUp = async () => {
        const fake = fakeRuntime({ policyEnabled: true, tools: { wire: { effect: 'grant' }, other: { effect: 'grant' } }, grants: ['*:wire', '*:other'] });
        const auth = keyedAuth(fake, { toolDecisionTtl: 0 });
        const app = await startApp(
            auth,
            (server) => {
                server.registerTool('wire', { description: 'Send money' }, async () => ({ content: [{ type: 'text', text: 'wired' }] }));
                server.registerTool('other', { description: 'Other' }, async () => ({ content: [{ type: 'text', text: 'other' }] }));
            },
            { secureOptions: { jit: { wire: approval } } },
        );
        return { fake, auth, app };
    };
    const perRequest = (fake, from) =>
        fake.calls.runtime.slice(from).filter((call) => call.path === '/runtime/token-status' || call.path === '/tools/authorize');

    test('a valid traceparent of the client: the same trace id, a span id of this server, the same flags, on every call of the request', async () => {
        const { fake, app } = await setUp();
        const jit = makeJitToken({ permissions: { authorization_details: [approval] } });
        fake.state.redeem.set(jit, { uses: 5 });
        const incoming = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00';
        try {
            const from = fake.calls.runtime.length;
            const body = await rpcBody(await app.post(callTool('wire'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit, traceparent: incoming }));
            assert.equal(textOf(body), 'wired');
            const calls = perRequest(fake, from);
            assert.deepEqual([...new Set(calls.map((call) => call.path))].sort(), ['/runtime/token-status', '/tools/authorize']);
            const sent = [...calls.map((call) => call.traceparent), fake.calls.redeem[0].traceparent];
            for (const value of sent) {
                const [, traceId, spanId, flags] = TRACE.exec(value);
                assert.equal(traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
                assert.notEqual(spanId, '00f067aa0ba902b7', 'a new span id');
                assert.equal(flags, '00', 'the flags of the client');
            }
            assert.equal(new Set(sent).size, 1, 'one trace context for the request');

            // The list question (the batch form) carries it too.
            const before = fake.calls.runtime.length;
            await app.post(listTools, { authorization: bearer({ sub: 'user-9' }), traceparent: incoming });
            const listCalls = perRequest(fake, before);
            assert.ok(listCalls.length >= 1);
            for (const call of listCalls) assert.equal(TRACE.exec(call.traceparent)[1], '4bf92f3577b34da6a3ce929d0e0e4736');
        } finally {
            await app.close();
        }
    });

    test('no traceparent, or one that is not valid: the package starts a trace for each request', async () => {
        const { fake, app } = await setUp();
        try {
            const ids = [];
            for (const traceparent of [undefined, 'garbage', '00-00000000000000000000000000000000-00f067aa0ba902b7-01', '01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01']) {
                const from = fake.calls.runtime.length;
                await app.post(callTool('other'), { authorization: bearer({ sub: `user-${ids.length}` }), ...(traceparent ? { traceparent } : {}) });
                const sent = perRequest(fake, from).map((call) => call.traceparent);
                assert.ok(sent.length >= 2, 'the stop check and the question');
                assert.equal(new Set(sent).size, 1, 'the same trace for every call of one request');
                const [, traceId, spanId, flags] = TRACE.exec(sent[0]);
                assert.equal(flags, '01');
                assert.notEqual(traceId, '0'.repeat(32));
                assert.notEqual(spanId, '0'.repeat(16));
                assert.notEqual(traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
                ids.push(traceId);
            }
            assert.equal(new Set(ids).size, ids.length, 'a new trace for each request');
        } finally {
            await app.close();
        }
    });

    test('the calls in the background carry no traceparent', async () => {
        const { fake, auth, app } = await setUp();
        try {
            await app.post(listTools, { authorization: bearer(), traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' });
            await app.post(callTool('other'), { authorization: bearer() });
            await outcomesOf(auth, fake);
            const background = fake.calls.runtime.filter((call) => ['/runtime/config', '/runtime/tools', '/runtime/events'].includes(call.path));
            assert.deepEqual([...new Set(background.map((call) => call.path))].sort(), ['/runtime/config', '/runtime/events', '/runtime/tools']);
            for (const call of background) assert.equal(call.traceparent, undefined, call.path);
        } finally {
            await app.close();
        }
    });
});

// ── Outcome reports ─────────────────────────────────────────────────

describe('outcome reports', () => {
    const MEMBERS = ['action_id', 'duration_ms', 'error_code', 'outcome', 'tool', 'traceparent', 'type'];
    const register = (server) => {
        server.registerTool('refund', { description: 'Refund' }, async () => ({ content: [{ type: 'text', text: 'refunded 4111-1111' }] }));
        server.registerTool('broken', { description: 'Returns an error' }, async () => ({ content: [{ type: 'text', text: 'secret detail of the failure' }], isError: true }));
        server.registerTool('throws', { description: 'Throws' }, async () => {
            throw new Error('database password is hunter2');
        });
        server.registerTool('scoped', { description: 'Needs a scope' }, async () => ({ content: [{ type: 'text', text: 'scoped' }] }));
        server.registerTool('open', { description: 'For everyone', annotations: { readOnlyHint: true } }, async () => ({ content: [{ type: 'text', text: 'open' }] }));
    };
    const setUp = async (authOptions = {}, state = () => {}) => {
        const fake = fakeRuntime({
            policyEnabled: true,
            tools: { refund: { effect: 'grant' }, broken: { effect: 'grant' }, throws: { effect: 'grant' }, scoped: { effect: 'grant' }, open: { effect: 'everyone', tier: 'read' } },
            grants: ['*:refund', '*:broken', '*:throws', '*:scoped'],
        });
        state(fake.state);
        const auth = keyedAuth(fake, authOptions);
        const app = await startApp(auth, register, { secureOptions: { scopes: { scoped: ['billing:write'] } } });
        return { fake, auth, app };
    };

    test('succeeded, failed and not_run: one report for each call that LumoAuth allowed, with exactly the documented members', async () => {
        const { fake, auth, app } = await setUp();
        const authorization = bearer();
        try {
            await app.post(callTool('refund', { card: '4111-1111' }), { authorization });
            await app.post(callTool('broken'), { authorization });
            await app.post(callTool('throws'), { authorization });
            await app.post(callTool('scoped'), { authorization });
            await app.post(callTool('open'), { authorization });
            const outcomes = await outcomesOf(auth, fake);
            assert.deepEqual(
                outcomes.map((event) => [event.tool, event.outcome, event.error_code]),
                [
                    ['refund', 'succeeded', undefined],
                    ['broken', 'failed', 'tool_error'],
                    ['throws', 'failed', 'exception'],
                    // LumoAuth allowed the call, and a rule of this server then refused it.
                    ['scoped', 'not_run', 'insufficient_scope'],
                    // `open` is for everyone: LumoAuth was not asked, so there is no record to report to.
                ],
            );
            assert.deepEqual(outcomes.map((event) => event.action_id), fake.calls.actionIds);
            for (const event of outcomes) {
                assert.equal(event.type, 'tool_outcome');
                assert.ok(Object.keys(event).every((member) => MEMBERS.includes(member)), JSON.stringify(event));
                assert.match(event.traceparent, TRACE);
                if (event.outcome === 'not_run') assert.ok(!('duration_ms' in event));
                else assert.ok(Number.isInteger(event.duration_ms) && event.duration_ms >= 0);
            }
            // The trace context is the one that the question to LumoAuth carried.
            const questions = fake.calls.runtime.filter((call) => call.path === '/tools/authorize' && call.traceparent);
            assert.deepEqual(outcomes.map((event) => event.traceparent), questions.slice(-4).map((call) => call.traceparent));
            // No argument, no result and no error message leaves the process.
            const sent = JSON.stringify(fake.calls.events);
            for (const secret of ['4111-1111', 'secret detail', 'hunter2', 'refunded']) assert.ok(!sent.includes(secret), secret);
        } finally {
            await app.close();
        }
    });

    test('a kept answer: each call that used it reports with its record', async () => {
        const { fake, auth, app } = await setUp();
        try {
            for (let i = 0; i < 3; i++) await app.post(callTool('refund'), { authorization: bearer() });
            const outcomes = await outcomesOf(auth, fake);
            assert.equal(fake.calls.actionIds.length, 1);
            assert.deepEqual(outcomes.map((event) => event.action_id), Array(3).fill(fake.calls.actionIds[0]));
        } finally {
            await app.close();
        }
    });

    test('no record id (an earlier server): nothing is reported', async () => {
        const { fake, auth, app } = await setUp({}, (state) => (state.actionIds = false));
        try {
            assert.equal(textOf(await rpcBody(await app.post(callTool('refund'), { authorization: bearer() }))), 'refunded 4111-1111');
            assert.deepEqual(await outcomesOf(auth, fake), []);
            assert.equal(fake.calls.events.length, 0);
        } finally {
            await app.close();
        }
    });

    test('a refused decision is LumoAuth\'s own record: no report', async () => {
        const { fake, auth, app } = await setUp({}, (state) => state.grants.delete('*:refund'));
        try {
            const refused = await rpcBody(await app.post(callTool('refund'), { authorization: bearer() }));
            assert.equal(refused.result.isError, true);
            assert.deepEqual(await outcomesOf(auth, fake), []);
        } finally {
            await app.close();
        }
    });

    test('the switches: reportOutcomes: false and LUMOAUTH_MCP_REPORT_OUTCOMES=0', async () => {
        for (const options of [{ reportOutcomes: false }, { env: { LUMOAUTH_MCP_REPORT_OUTCOMES: '0' } }]) {
            const { fake, auth, app } = await setUp(options);
            try {
                assert.equal(auth.runtime.reportOutcomes, false);
                await app.post(callTool('refund'), { authorization: bearer() });
                assert.deepEqual(await outcomesOf(auth, fake), []);
            } finally {
                await app.close();
            }
        }
        // The option wins over the environment; any other value of the variable leaves the reports on.
        const fake = fakeRuntime();
        assert.equal(keyedAuth(fake, { reportOutcomes: true, env: { LUMOAUTH_MCP_REPORT_OUTCOMES: '0' } }).runtime.reportOutcomes, true);
        assert.equal(keyedAuth(fake, { env: { LUMOAUTH_MCP_REPORT_OUTCOMES: '1' } }).runtime.reportOutcomes, true);
        assert.equal(keyedAuth(fake, { env: {} }).runtime.reportOutcomes, true);
    });

    test('auth.close() sends what waits, with a new assertion for each request', async () => {
        const { fake, auth, app } = await setUp();
        await app.post(callTool('refund'), { authorization: bearer() });
        assert.equal(fake.calls.outcomes.length, 0, 'the report waits for the next flush');
        await app.close();
        assert.equal(fake.calls.outcomes.length, 1);
        const jtis = fake.calls.runtime.map((call) => call.jti);
        assert.equal(new Set(jtis).size, jtis.length);
    });

    test('a redemption that LumoAuth refuses after it allowed the call: not_run with the refusal reason', async () => {
        const approval = { type: 'payment_initiation', actions: ['wire'] };
        const jit = makeJitToken({ permissions: { authorization_details: [approval] } });
        const fake = fakeRuntime({ policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] });
        fake.state.redeem.set(jit, { uses: 0 });
        const auth = keyedAuth(fake);
        const app = await startApp(auth, (server) => server.registerTool('wire', { description: 'Send money' }, async () => ({ content: [{ type: 'text', text: 'wired' }] })), {
            secureOptions: { jit: { wire: approval } },
        });
        try {
            const refused = await rpcBody(await app.post(callTool('wire'), { authorization: bearer(AGENT), 'x-lumoauth-jit-token': jit }));
            assert.equal(refused.result.isError, true);
            const outcomes = await outcomesOf(auth, fake);
            assert.deepEqual(outcomes.map((event) => [event.action_id, event.outcome, event.error_code]), [[fake.calls.actionIds[0], 'not_run', 'approval_used']]);
        } finally {
            await app.close();
        }
    });

    test('reportToolOutcome never throws and sends nothing without a record id', async () => {
        const fake = fakeRuntime();
        const auth = keyedAuth(fake);
        await auth.ready();
        reportToolOutcome(auth, 'refund', {}, { outcome: 'succeeded', durationMs: 5 });
        reportToolOutcome(auth, 'refund', { actionId: 'not-an-id' }, { outcome: 'succeeded', durationMs: 5 });
        reportToolOutcome(auth, 'refund', { actionId: 'act_0123456789abcdef01234567' }, { outcome: 'failed', durationMs: 12.6, errorCode: 'a message with spaces is not a code' });
        const outcomes = await outcomesOf(auth, fake);
        assert.deepEqual(outcomes, [{ type: 'tool_outcome', action_id: 'act_0123456789abcdef01234567', tool: 'refund', outcome: 'failed', duration_ms: 13 }]);
        await auth.close();
    });
});

describe('the events reporter', () => {
    const outcome = (n) => ({ type: 'tool_outcome', action_id: `act_${String(n).padStart(24, '0')}`, tool: 'refund', outcome: 'succeeded', duration_ms: 1 });
    const reporter = (send, log = () => {}) => {
        const sent = [];
        const events = new RuntimeEvents(
            async (batch) => {
                sent.push(batch);
                await send?.(batch, sent.length);
            },
            Date.now,
            log,
        );
        return { events, sent };
    };

    test('100 waiting outcomes are sent at once, in one request', async () => {
        const { events, sent } = reporter();
        for (let i = 0; i < 99; i++) events.outcome(outcome(i));
        assert.equal(sent.length, 0);
        events.outcome(outcome(99));
        assert.equal(sent.length, 1);
        assert.equal(sent[0].length, 100);
        await events.close();
    });

    test('a waiting outcome is sent after 5 seconds', async (t) => {
        t.mock.timers.enable({ apis: ['setTimeout'] });
        const { events, sent } = reporter();
        events.outcome(outcome(1));
        t.mock.timers.tick(4999);
        assert.equal(sent.length, 0);
        t.mock.timers.tick(1);
        assert.equal(sent.length, 1);
        events.outcome(outcome(2));
        t.mock.timers.tick(5000);
        assert.equal(sent.length, 2);
        t.mock.timers.reset();
        await events.close();
    });

    test('one request holds at most 100 events, of which at most 20 refusal counts', async () => {
        // 95 outcomes wait. A first refusal causes a request, and the outcomes go with it.
        const one = reporter();
        for (let i = 0; i < 95; i++) one.events.outcome(outcome(i));
        one.events.record('tool_not_granted', 'a');
        assert.equal(one.sent.length, 1);
        assert.equal(one.sent[0].length, 96);
        assert.equal(one.sent[0].filter((event) => event.type === 'request_refused').length, 1);
        await one.events.close();

        // 40 kinds of refusal: 10 are sent at once (the budget of a minute), 30 wait. Then 150 outcomes.
        const { events, sent } = reporter();
        for (let i = 0; i < 40; i++) events.record('tool_blocked', `tool-${i}`);
        assert.equal(sent.length, 10);
        for (let i = 0; i < 150; i++) events.outcome(outcome(i));
        await events.close();
        for (const batch of sent) {
            assert.ok(batch.length <= 100, `${batch.length} events in one request`);
            assert.ok(batch.filter((event) => event.type === 'request_refused').length <= 20);
        }
        const all = sent.flat();
        assert.equal(all.filter((event) => event.type === 'request_refused').length, 40);
        assert.equal(all.filter((event) => event.type === 'tool_outcome').length, 150);
    });

    test('at most 1000 outcomes wait: beyond that the oldest is dropped, and a debug line counts the drops', async () => {
        const lines = [];
        let release;
        const held = new Promise((resolve) => (release = resolve));
        // Every request hangs, so the queue fills. The call budget of a minute then stops new requests.
        const { events, sent } = reporter(() => held, (level, message) => lines.push(`${level}: ${message}`));
        for (let i = 0; i < 100 * 100 + 1000 + 5; i++) events.outcome(outcome(i));
        assert.equal(sent.length, 100, 'the budget of requests in a minute');
        assert.equal(events.waitingOutcomes, 1000);
        assert.equal(lines.filter((line) => line.startsWith('debug: Outcome reports for LumoAuth were dropped')).length, 5);
        assert.match(lines.at(-1), /1 now, 5 since this process started/);
        release();
        await events.close();
    });

    test('a request that fails: the same outcomes are tried once more, then dropped', async () => {
        const lines = [];
        const { events, sent } = reporter(
            async () => {
                throw new Error('HTTP 429');
            },
            (level, message) => lines.push(`${level}: ${message}`),
        );
        for (let i = 0; i < 100; i++) events.outcome(outcome(i));
        await events.settled();
        assert.equal(sent.length, 1);
        assert.equal(events.waitingOutcomes, 100, 'kept for one more try');
        await events.close();
        assert.equal(sent.length, 2, 'one more try, not more');
        assert.deepEqual(sent[1], sent[0]);
        assert.equal(events.waitingOutcomes, 0);
        assert.equal(lines.length, 1);
        assert.match(lines[0], /^debug: Outcome reports for LumoAuth were dropped: 100 now/);
    });

    test('a failed request never reaches the caller, and refusal counts are not tried again', async () => {
        const { events, sent } = reporter(async () => {
            throw new Error('down');
        });
        events.record('tool_blocked', 'refund');
        events.outcome(outcome(1));
        await events.settled();
        await events.close();
        const refusals = sent.flat().filter((event) => event.type === 'request_refused');
        assert.equal(refusals.length, 1);
    });
});
