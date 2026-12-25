// `lumoauth secure`, the stdio bridge and `lumoauth ext-authz` with the
// rules that LumoAuth counts: an approval is redeemed before the call
// reaches the MCP server, a limit refuses a call, every call to LumoAuth
// carries a trace context, and LumoAuth learns what became of each call.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import { callDigest, lumoAuth } from '@lumoauth/mcp';
import { StdioBridge, amountFromArguments, createExtAuthzServer, createSecureProxy, parseJitAmountSpecs, unansweredOutcome } from '../dist/index.mjs';
import { ISSUER, SERVER_ID, initialize, makeJitToken, makeToken } from '../../mcp/tests/helpers.mjs';
import { SERVER_KEY, fakeRuntime } from '../../mcp/tests/runtime-helpers.mjs';
import { rpcBody, startFakeUpstream, tool } from './fake-upstream.mjs';

const FIXTURE = fileURLToPath(new URL('./fixtures/stdio-pinned.mjs', import.meta.url));
const HEADERS = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const callTool = (name, args = {}, id = 4, meta) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) } });
const textOf = (body) => body.result?.content?.[0]?.text;
const TRACE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const APPROVAL = { type: 'payment_initiation', actions: ['wire'] };
const AGENT = { sub: 'agent_agt_42', is_agent: true };
const SENT = { amount: '50.00', currency: 'USD', note: 'as sent' };
const NO_APPROVAL = `Tool 'wire' requires JIT authorization_details (payment_initiation); authorization_details_hint=${JSON.stringify(APPROVAL)}`;

async function listen(server) {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${server.address().port}`;
}

/** A proxy with a server key in front of a fake upstream with the tools `wire` and `balance`. */
async function setup({ runtime = {}, proxy: proxyOptions = {}, auth: authOptions = {}, answers = 'sse', claims = AGENT } = {}) {
    const upstream = await startFakeUpstream({
        tools: [tool('wire', 'Send money'), tool('balance', 'Read the balance', { annotations: { readOnlyHint: true } })],
        answers,
    });
    const fake = fakeRuntime({ pinningMode: 'record', ...runtime });
    const proxyLog = [];
    const auth = lumoAuth({
        issuer: ISSUER,
        orgId: 'acme',
        serverId: SERVER_ID,
        serverKey: SERVER_KEY,
        fetch: fake.fetch,
        env: {},
        logger: () => {},
        ...authOptions,
    });
    const proxy = createSecureProxy({
        auth,
        upstream: upstream.url,
        path: '/mcp',
        toolPolicy: false,
        identityHeaders: true,
        publicPaths: [],
        log: (line) => proxyLog.push(line),
        ...proxyOptions,
    });
    const base = await listen(proxy);
    const context = {
        upstream,
        fake,
        auth,
        proxyLog,
        base,
        post(body, headers = {}) {
            return fetch(`${base}/mcp`, {
                method: 'POST',
                headers: { ...HEADERS, authorization: `Bearer ${makeToken(claims)}`, ...headers },
                body: typeof body === 'string' ? body : JSON.stringify(body),
            });
        },
        /** The requests with a `tools/call` that reached the upstream. */
        ran() {
            return upstream.seen.filter((entry) => [entry.body].flat().some((message) => message?.method === 'tools/call'));
        },
        async outcomes() {
            auth.runtime.events.flush();
            await auth.runtime.settled();
            return fake.calls.outcomes;
        },
        async close() {
            proxy.close();
            proxy.closeAllConnections?.();
            upstream.close();
            await auth.close();
        },
    };
    return context;
}

const jitToken = () => makeJitToken({ permissions: { authorization_details: [APPROVAL] } });

// ── Redeem ──────────────────────────────────────────────────────────

describe('secure: an approval is redeemed before the call reaches the MCP server', () => {
    test('--jit and a JIT token: redeemed for the call as the client sent it, then passed on without the token', async () => {
        const jit = jitToken();
        const t = await setup({ proxy: { jit: { wire: APPROVAL } } });
        t.fake.state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT) });
        try {
            // The text of the request is not in canonical form: the digest is of the values, not of the bytes.
            const raw = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wire","arguments":{"note":"as sent",  "currency":"USD","amount":"50.00"}}}`;
            const answer = await rpcBody(await t.post(raw, { 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(answer), 'ran wire');
            assert.deepEqual(
                t.fake.calls.redeem.map(({ token, body }) => ({ token, body })),
                [{ token: jit, body: { call_sha256: callDigest('wire', SENT) } }],
            );
            // The upstream received the same bytes, and neither token.
            const seen = t.ran();
            assert.equal(seen.length, 1);
            assert.equal(seen[0].text, raw);
            assert.equal(seen[0].headers['x-lumoauth-jit-token'], undefined);
            assert.equal(seen[0].headers.authorization, undefined);
            assert.ok(!JSON.stringify(seen[0].headers).includes(jit));

            // The approval was for one use.
            const again = await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit });
            assert.ok(again.headers.get('insufficient-authorization-details'));
            const refused = await again.json();
            assert.equal(refused.result.isError, true);
            assert.equal(textOf(refused), `This approval was used already. Ask for a new approval. authorization_details_hint=${JSON.stringify(APPROVAL)}`);
            assert.equal(refused.result._meta.error, 'insufficient_authorization_details');
            assert.deepEqual(refused.result._meta.authorization_details_hint, APPROVAL);
            assert.equal(t.ran().length, 1, 'the second call did not reach the upstream');
            assert.ok(t.proxyLog.some((line) => /refused wire for agent_agt_42 \(approval_used\)/.test(line)));
        } finally {
            await t.close();
        }
    });

    test('authorization_details of the access token itself are no approval; with a JIT token in the header, that token is redeemed', async () => {
        const claims = { ...AGENT, authorization_details: [APPROVAL] };
        const access = makeToken(claims);
        const jit = jitToken();
        const seen = [];
        let inner;
        const t = await setup({
            claims,
            proxy: { jit: { wire: APPROVAL } },
            auth: {
                fetch: (input, init = {}) => {
                    seen.push({ url: String(input), text: `${JSON.stringify([...new Headers(init.headers)])} ${init.body ?? ''}` });
                    return inner(input, init);
                },
            },
        });
        inner = t.fake.fetch;
        // A fake that would redeem anything: the proxy must not ask.
        t.fake.state.redeemAnswer = { status: 200, body: { redeemed: true } };
        try {
            const authorization = `Bearer ${access}`;
            const response = await t.post(callTool('wire', SENT), { authorization });
            assert.ok(response.headers.get('insufficient-authorization-details'));
            const refused = await response.json();
            assert.equal(refused.result.isError, true);
            assert.equal(textOf(refused), NO_APPROVAL);
            assert.equal(refused.result._meta.error, 'insufficient_authorization_details');
            assert.equal(t.fake.calls.redeem.length, 0, 'no request to jit/redeem');
            assert.equal(t.ran().length, 0);

            assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT), { authorization, 'x-lumoauth-jit-token': jit }))), 'ran wire');
            assert.deepEqual(t.fake.calls.redeem.map((call) => call.token), [jit]);
            // The access token went to the stop check and nowhere else.
            const withAccess = [...new Set(seen.filter((call) => call.text.includes(access)).map((call) => new URL(call.url).pathname.split('/').slice(-2).join('/')))];
            assert.deepEqual(withAccess, ['runtime/token-status']);
            assert.ok(!JSON.stringify(t.upstream.seen.map((entry) => [entry.headers, entry.text])).includes(access), 'and never to the upstream');
        } finally {
            await t.close();
        }
    });

    test('other arguments than the approved ones, and LumoAuth that does not answer: the call does not reach the upstream', async () => {
        const jit = jitToken();
        const t = await setup({ proxy: { jit: { wire: APPROVAL } } });
        t.fake.state.redeem.set(jit, { uses: 5, call_sha256: callDigest('wire', SENT) });
        try {
            const other = await (await t.post(callTool('wire', { ...SENT, amount: '5000.00' }), { 'x-lumoauth-jit-token': jit })).json();
            assert.match(textOf(other), /^The approval is for another call/);
            t.fake.state.redeemDown = true;
            const down = await (await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).json();
            assert.equal(textOf(down), 'LumoAuth did not confirm the approval, so the tool was not run.');
            assert.equal(t.ran().length, 0);
            t.fake.state.redeemDown = false;
            assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit }))), 'ran wire');
        } finally {
            await t.close();
        }
    });

    test('a tool whose rule at LumoAuth is "ask": the same redemption, with no flag on the proxy', async () => {
        const approval = { type: 'mcp_tool', actions: ['wire'], locations: ['https://mcp.example.com/mcp'] };
        const jit = makeJitToken({ permissions: { authorization_details: [approval] } });
        // The access token carries the same entry: it does not count.
        const t = await setup({
            claims: { ...AGENT, authorization_details: [approval] },
            runtime: { policyEnabled: true, tools: { wire: { effect: 'ask', tier: 'destructive', approval } } },
        });
        t.fake.state.redeem.set(jit, { uses: 1 });
        try {
            const none = await (await t.post(callTool('wire', SENT))).json();
            assert.equal(none.result._meta.error, 'insufficient_authorization_details');
            assert.deepEqual(none.result._meta.authorization_details_hint, approval);
            assert.deepEqual(t.fake.calls.authorizeOne, [], 'LumoAuth is not told of a verified approval');
            assert.equal(t.fake.calls.redeem.length, 0);
            assert.ok(t.proxyLog.some((line) => /refused wire for agent_agt_42 \(approval_required\)/.test(line)));

            assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit }))), 'ran wire');
            assert.deepEqual(t.fake.calls.redeem.map((call) => call.token), [jit]);
            assert.deepEqual(t.fake.calls.authorizeOne, [{ subject: { type: 'agent', id: 'agent_agt_42' }, tool: 'wire', approval: 'verified' }]);
            const again = await (await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).json();
            assert.match(textOf(again), /^This approval was used already/);
            assert.equal(t.ran().length, 1);
        } finally {
            await t.close();
        }
    });

    test('a tool without an approval rule is never redeemed', async () => {
        const jit = jitToken();
        const t = await setup({ proxy: { jit: { wire: APPROVAL } } });
        try {
            assert.equal(textOf(await rpcBody(await t.post(callTool('balance'), { 'x-lumoauth-jit-token': jit }))), 'ran balance');
            assert.equal(t.fake.calls.redeem.length, 0);
        } finally {
            await t.close();
        }
    });

    test('--jit-amount: the amount and the currency of the call go to LumoAuth, which refuses a call above the approved amount', async () => {
        const jit = jitToken();
        const t = await setup({ proxy: { jit: { wire: APPROVAL }, jitAmount: { wire: { amount: 'amount', currency: 'currency' } } } });
        t.fake.state.redeem.set(jit, { uses: 9, amount: '50.00', currency: 'USD' });
        const send = async (args) => rpcBody(await t.post(callTool('wire', args), { 'x-lumoauth-jit-token': jit }));
        try {
            assert.equal(textOf(await send(SENT)), 'ran wire');
            assert.deepEqual(t.fake.calls.redeem[0].body, { call_sha256: callDigest('wire', SENT), amount: '50.00', currency: 'USD' });
            // A number is written without an exponent.
            assert.equal(textOf(await send({ amount: 12.5, currency: 'USD' })), 'ran wire');
            assert.equal(t.fake.calls.redeem[1].body.amount, '12.5');
            // Above the approved amount: LumoAuth refuses.
            assert.match(textOf(await send({ amount: '80.00', currency: 'USD' })), /^The approval does not cover the amount of this call/);
            // One of the two arguments is missing, or the amount has no exact form: refused without a request.
            const asked = t.fake.calls.redeem.length;
            for (const args of [{ amount: '50.00' }, { currency: 'USD' }, { amount: 1e21, currency: 'USD' }, { amount: '50,00', currency: 'USD' }, { amount: { value: 5 }, currency: 'USD' }]) {
                const refused = await send(args);
                assert.equal(refused.result.isError, true, JSON.stringify(args));
                assert.match(textOf(refused), /^The amount of this call of 'wire' cannot be read.*The flag --jit-amount wire=<amountArg>,<currencyArg> must give/);
            }
            assert.equal(t.fake.calls.redeem.length, asked);
            assert.equal(t.ran().length, 2);
        } finally {
            await t.close();
        }
    });

    test('an approval with an amount and no --jit-amount: the refusal names the flag', async () => {
        const jit = jitToken();
        const t = await setup({ proxy: { jit: { wire: APPROVAL } } });
        t.fake.state.redeem.set(jit, { uses: 9, amount: '50.00', currency: 'USD' });
        try {
            const refused = await (await t.post(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).json();
            assert.equal(refused.result.isError, true);
            assert.match(textOf(refused), /--jit-amount wire=<amountArg>,<currencyArg>/);
            assert.equal(t.ran().length, 0);
        } finally {
            await t.close();
        }
    });

    test('parseJitAmountSpecs and amountFromArguments', () => {
        assert.equal(parseJitAmountSpecs(undefined), undefined);
        assert.deepEqual(
            { ...parseJitAmountSpecs(['refund=amount,currency', 'wire = total , cur']) },
            { refund: { amount: 'amount', currency: 'currency' }, wire: { amount: 'total', currency: 'cur' } },
        );
        for (const bad of ['refund', 'refund=', '=amount,currency', 'refund=amount', 'refund=amount,', 'refund=a,b,c']) {
            assert.throws(() => parseJitAmountSpecs([bad]), /--jit-amount must be <tool>=<amountArg>,<currencyArg>/, bad);
        }
        assert.throws(() => parseJitAmountSpecs(['refund=a,b', 'refund=c,d']), /names the tool 'refund' twice/);
        // A tool name that every object has as a member is a name like any other.
        assert.deepEqual(parseJitAmountSpecs(['constructor=a,b']).constructor, { amount: 'a', currency: 'b' });

        const amount = amountFromArguments({ amount: 'total', currency: 'cur' });
        assert.deepEqual(amount({ total: '5.00', cur: 'EUR' }), { amount: '5.00', currency: 'EUR' });
        assert.equal(amount({ other: 1 }), undefined);
        assert.equal(amount(undefined), undefined);
        assert.deepEqual(amount({ total: '5.00' }), { amount: '5.00', currency: undefined });
        // Only the call's own arguments count.
        assert.equal(amountFromArguments({ amount: 'toString', currency: 'constructor' })({}), undefined);
    });
});

// ── Limits ──────────────────────────────────────────────────────────

describe('secure: a call that a limit rule of LumoAuth refuses', () => {
    const MESSAGE = 'Limit reached: At most 5 times mcp:mcp_billing:wire per hour for each agent. Used 5; this call asks for 1 more.';
    const runtime = { policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] };

    test("the client reads LumoAuth's sentence, the time to try again and the limit; the call does not reach the upstream", async () => {
        const t = await setup({ runtime });
        t.fake.state.limits.set('wire', { message: MESSAGE, retry_after: 120, limit_id: 'lim_0123456789abcdef' });
        try {
            const response = await t.post(callTool('wire', SENT));
            assert.equal(response.status, 200);
            assert.equal(response.headers.get('retry-after'), '120');
            const refused = await response.json();
            assert.equal(refused.result.isError, true);
            assert.equal(textOf(refused), `${MESSAGE} Try again in 120 seconds.`);
            assert.deepEqual(refused.result._meta, { error: 'limit_exceeded', retry_after: 120, limit_id: 'lim_0123456789abcdef' });
            assert.equal(t.ran().length, 0);
            // Never kept: the next call asks again, and runs when the limit has room.
            t.fake.state.limits.delete('wire');
            assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT)))), 'ran wire');
            assert.equal(t.fake.calls.authorizeOne.length, 2);
        } finally {
            await t.close();
        }
    });

    test('a tool that a limit counts is asked for every call (max_age 0)', async () => {
        const t = await setup({ runtime });
        t.fake.state.counted.add('wire');
        try {
            for (let i = 0; i < 3; i++) assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT, i + 1)))), 'ran wire');
            assert.equal(t.fake.calls.authorizeOne.length, 3);
        } finally {
            await t.close();
        }
    });
});

// ── Trace context ───────────────────────────────────────────────────

describe('secure: trace context', () => {
    const runtime = { policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] };
    const toLumoAuth = (t, from = 0) =>
        t.fake.calls.runtime
            .slice(from)
            .filter((call) => call.path === '/runtime/token-status' || call.path === '/tools/authorize')
            .map((call) => call.traceparent);

    test('a traceparent header of the client: LumoAuth receives a child span, and the upstream receives the header as it is', async () => {
        const jit = jitToken();
        const t = await setup({ runtime, proxy: { jit: { wire: APPROVAL } } });
        t.fake.state.redeem.set(jit, { uses: 1 });
        const incoming = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00';
        try {
            await (await t.post(callTool('wire', SENT), { traceparent: incoming, 'x-lumoauth-jit-token': jit })).text();
            const sent = [...toLumoAuth(t), t.fake.calls.redeem[0].traceparent];
            assert.ok(sent.length >= 3, 'the stop check, the question and the redemption');
            assert.equal(new Set(sent).size, 1);
            const [, traceId, spanId, flags] = TRACE.exec(sent[0]);
            assert.equal(traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
            assert.notEqual(spanId, '00f067aa0ba902b7');
            assert.equal(flags, '00');
            const seen = t.ran()[0].headers;
            assert.equal(seen.traceparent, incoming);
            assert.equal(seen['x-lumoauth-trace-id'], '4bf92f3577b34da6a3ce929d0e0e4736');
        } finally {
            await t.close();
        }
    });

    test('no header: the proxy starts a trace, and the upstream receives the one that LumoAuth received', async () => {
        const t = await setup({ runtime, auth: { toolDecisionTtl: 0 } });
        try {
            await (await t.post(callTool('wire', SENT))).text();
            const first = toLumoAuth(t);
            assert.equal(new Set(first).size, 1);
            const [, traceId, , flags] = TRACE.exec(first[0]);
            assert.equal(flags, '01');
            assert.equal(t.ran()[0].headers.traceparent, first[0]);
            assert.equal(t.ran()[0].headers['x-lumoauth-trace-id'], traceId);

            // A header that is no traceparent starts a trace too.
            const from = t.fake.calls.runtime.length;
            await (await t.post(callTool('wire', SENT, 5), { traceparent: 'garbage' })).text();
            const second = t.fake.calls.runtime.slice(from).find((call) => call.path === '/tools/authorize').traceparent;
            assert.match(second, TRACE);
            assert.notEqual(TRACE.exec(second)[1], traceId, 'a new trace for each request');
        } finally {
            await t.close();
        }
    });

    test('a trace named in the message (params._meta.traceparent) is used when there is no header', async () => {
        const t = await setup({ runtime, auth: { toolDecisionTtl: 0 } });
        const inMessage = '00-aaaabbbbccccddddeeeeffff00001111-1234567890abcdef-01';
        try {
            await (await t.post(callTool('wire', SENT, 4, { traceparent: inMessage }))).text();
            const sent = t.fake.calls.runtime.find((call) => call.path === '/tools/authorize').traceparent;
            const [, traceId, spanId] = TRACE.exec(sent);
            assert.equal(traceId, 'aaaabbbbccccddddeeeeffff00001111');
            assert.notEqual(spanId, '1234567890abcdef');
            assert.equal(t.ran()[0].headers.traceparent, sent);
            assert.equal(t.ran()[0].headers['x-lumoauth-trace-id'], traceId);

            // The header wins over the message.
            const header = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
            const from = t.fake.calls.runtime.length;
            await (await t.post(callTool('wire', SENT, 5, { traceparent: inMessage }), { traceparent: header })).text();
            const again = t.fake.calls.runtime.slice(from).find((call) => call.path === '/tools/authorize').traceparent;
            assert.equal(TRACE.exec(again)[1], '4bf92f3577b34da6a3ce929d0e0e4736');
        } finally {
            await t.close();
        }
    });
});

// ── Outcome reports ─────────────────────────────────────────────────

describe('secure: outcome reports', () => {
    const runtime = { policyEnabled: true, tools: { wire: { effect: 'grant' }, balance: { effect: 'grant' } }, grants: ['*:wire', '*:balance'] };
    const MEMBERS = ['action_id', 'duration_ms', 'error_code', 'outcome', 'tool', 'traceparent', 'type'];

    for (const answers of ['sse', 'json']) {
        test(`from the answer of the upstream (${answers}): succeeded, a tool error, a JSON-RPC error`, async () => {
            const t = await setup({ runtime, answers, auth: { toolDecisionTtl: 0 } });
            try {
                t.upstream.state.delayMs = 30;
                await (await t.post(callTool('wire', { card: '4111-1111' }, 1))).text();
                t.upstream.state.delayMs = 0;
                t.upstream.state.callAnswer = () => ({ content: [{ type: 'text', text: 'secret detail of the failure' }], isError: true });
                await (await t.post(callTool('wire', SENT, 2))).text();
                t.upstream.state.callAnswer = () => ({ error: { code: -32000, message: 'database password is hunter2' } });
                await (await t.post(callTool('wire', SENT, 3))).text();
                const outcomes = await t.outcomes();
                assert.deepEqual(
                    outcomes.map((event) => [event.tool, event.outcome, event.error_code]),
                    [
                        ['wire', 'succeeded', undefined],
                        ['wire', 'failed', 'tool_error'],
                        ['wire', 'failed', 'jsonrpc_error'],
                    ],
                );
                assert.deepEqual(outcomes.map((event) => event.action_id), t.fake.calls.actionIds);
                assert.ok(outcomes[0].duration_ms >= 25, `the time until the answer: ${outcomes[0].duration_ms} ms`);
                for (const event of outcomes) {
                    assert.equal(event.type, 'tool_outcome');
                    assert.ok(Object.keys(event).every((member) => MEMBERS.includes(member)));
                    assert.ok(Number.isInteger(event.duration_ms));
                    assert.match(event.traceparent, TRACE);
                }
                // The trace context is the one of the question.
                const questions = t.fake.calls.runtime.filter((call) => call.path === '/tools/authorize').map((call) => call.traceparent);
                assert.deepEqual(outcomes.map((event) => event.traceparent), questions);
                const sent = JSON.stringify(t.fake.calls.events);
                for (const secret of ['4111-1111', 'secret detail', 'hunter2', 'ran wire']) assert.ok(!sent.includes(secret), secret);
            } finally {
                await t.close();
            }
        });
    }

    test('several calls in one batch: one report for each', async () => {
        const t = await setup({ runtime, answers: 'json' });
        try {
            t.upstream.state.callAnswer = (params) => (params.name === 'balance' ? { content: [{ type: 'text', text: 'no' }], isError: true } : undefined);
            await (await t.post([callTool('wire', SENT, 1), callTool('balance', {}, 2)])).text();
            const outcomes = await t.outcomes();
            assert.deepEqual(
                outcomes.map((event) => [event.tool, event.outcome]),
                [
                    ['wire', 'succeeded'],
                    ['balance', 'failed'],
                ],
            );
        } finally {
            await t.close();
        }
    });

    test('a batch that is refused: the call that LumoAuth allowed before the refused one is reported as not run', async () => {
        const t = await setup({ runtime });
        t.fake.state.grants.delete('*:balance');
        try {
            const refused = await (await t.post([callTool('wire', SENT, 1), callTool('balance', {}, 2)])).json();
            assert.equal(refused.length, 2);
            assert.equal(t.ran().length, 0);
            const outcomes = await t.outcomes();
            assert.deepEqual(
                outcomes.map((event) => [event.tool, event.outcome, event.error_code, 'duration_ms' in event]),
                [['wire', 'not_run', 'batch_refused', false]],
            );
        } finally {
            await t.close();
        }
    });

    test('the upstream closes the connection without an answer: failed. The upstream is not running: not_run', async () => {
        const t = await setup({ runtime, auth: { toolDecisionTtl: 0 } });
        try {
            t.upstream.state.hangUp = true;
            assert.equal((await t.post(callTool('wire', SENT, 1))).status, 502);
            t.upstream.close();
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal((await t.post(callTool('wire', SENT, 2))).status, 502);
            const outcomes = await t.outcomes();
            assert.deepEqual(
                outcomes.map((event) => [event.outcome, event.error_code, 'duration_ms' in event]),
                [
                    // The server received the request, so it may have run the tool.
                    ['failed', 'upstream_unreachable', true],
                    // No connection was made.
                    ['not_run', 'upstream_unreachable', false],
                ],
            );
        } finally {
            await t.close();
        }
    });

    test('unansweredOutcome: not_run only when no connection was made', () => {
        const withCode = (code) => Object.assign(new TypeError('fetch failed'), { cause: { code } });
        assert.deepEqual(unansweredOutcome(withCode('ECONNREFUSED')), { outcome: 'not_run', errorCode: 'upstream_unreachable' });
        assert.deepEqual(unansweredOutcome(withCode('ENOTFOUND')), { outcome: 'not_run', errorCode: 'upstream_unreachable' });
        assert.deepEqual(unansweredOutcome(withCode('ECONNRESET')), { outcome: 'failed', errorCode: 'upstream_unreachable' });
        assert.deepEqual(unansweredOutcome(withCode('UND_ERR_SOCKET')), { outcome: 'failed', errorCode: 'upstream_unreachable' });
        assert.deepEqual(unansweredOutcome(withCode('UND_ERR_HEADERS_TIMEOUT')), { outcome: 'failed', errorCode: 'timeout' });
        assert.deepEqual(unansweredOutcome(new Error('unknown')), { outcome: 'failed', errorCode: 'upstream_unreachable' });
        assert.deepEqual(unansweredOutcome(undefined), { outcome: 'failed', errorCode: 'upstream_unreachable' });
    });

    test('an answer that the proxy cannot read as a message for the call: failed, no_answer', async () => {
        const t = await setup({ runtime, answers: 'json' });
        try {
            // The upstream sends its JSON under a type that is neither JSON nor an event stream.
            t.upstream.state.jsonContentType = 'text/plain';
            await (await t.post(callTool('wire', SENT, 1))).text();
            const outcomes = await t.outcomes();
            assert.deepEqual(
                outcomes.map((event) => [event.outcome, event.error_code]),
                [['failed', 'no_answer']],
            );
        } finally {
            await t.close();
        }
    });

    test('reportOutcomes: false (--no-outcome-reports) and LUMOAUTH_MCP_REPORT_OUTCOMES=0: nothing is reported', async () => {
        for (const auth of [{ reportOutcomes: false }, { env: { LUMOAUTH_MCP_REPORT_OUTCOMES: '0' } }]) {
            const t = await setup({ runtime, auth });
            try {
                assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT)))), 'ran wire');
                assert.deepEqual(await t.outcomes(), []);
                assert.equal(t.fake.calls.events.length, 0);
            } finally {
                await t.close();
            }
        }
    });

    test('per-tool grants off: LumoAuth keeps no record of a call, so nothing is reported', async () => {
        const t = await setup();
        try {
            assert.equal(textOf(await rpcBody(await t.post(callTool('wire', SENT)))), 'ran wire');
            assert.deepEqual(await t.outcomes(), []);
        } finally {
            await t.close();
        }
    });

    test('closing the proxy sends the reports that wait', async () => {
        const t = await setup({ runtime });
        await (await t.post(callTool('wire', SENT))).text();
        assert.equal(t.fake.calls.outcomes.length, 0);
        await t.close();
        assert.equal(t.fake.calls.outcomes.length, 1);
    });
});

// ── stdio bridge ────────────────────────────────────────────────────

describe('secure --stdio: redemption, outcome reports and sessions', () => {
    async function start(runtime, proxyOptions = {}) {
        const fake = fakeRuntime({ pinningMode: 'record', ...runtime });
        const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, serverKey: SERVER_KEY, fetch: fake.fetch, env: {}, logger: () => {} });
        const bridge = new StdioBridge({ command: [process.execPath, FIXTURE], auth, toolPolicy: false, log: () => {} });
        const proxy = createSecureProxy({ auth, bridge, path: '/mcp', toolPolicy: false, identityHeaders: true, publicPaths: [], log: () => {}, ...proxyOptions });
        const base = await listen(proxy);
        const post = (body, sessionId, headers = {}) =>
            fetch(`${base}/mcp`, {
                method: 'POST',
                headers: {
                    ...HEADERS,
                    authorization: `Bearer ${makeToken(AGENT)}`,
                    ...(sessionId ? { 'mcp-session-id': sessionId, 'mcp-protocol-version': '2025-11-25' } : {}),
                    ...headers,
                },
                body: JSON.stringify(body),
            });
        const response = await post(initialize);
        assert.equal(response.status, 200);
        const sessionId = response.headers.get('mcp-session-id');
        await response.text();
        await post({ jsonrpc: '2.0', method: 'notifications/initialized' }, sessionId);
        return {
            fake,
            auth,
            base,
            post,
            sessionId,
            async close() {
                await bridge.close();
                proxy.close();
                proxy.closeAllConnections?.();
                await auth.close();
            },
        };
    }

    test('an approval is redeemed before the child receives the call, and the outcome is reported', async () => {
        const jit = jitToken();
        const t = await start({ policyEnabled: true, tools: { export: { effect: 'grant' }, whoami: { effect: 'everyone' }, grow: { effect: 'block' } }, grants: ['*:export'] }, { jit: { export: APPROVAL } });
        t.fake.state.redeem.set(jit, { uses: 1, call_sha256: callDigest('export', {}) });
        try {
            const first = await rpcBody(await t.post(callTool('export'), t.sessionId, { 'x-lumoauth-jit-token': jit }));
            assert.equal(textOf(first), 'exported');
            assert.equal(t.fake.calls.redeem.length, 1);
            const again = await (await t.post(callTool('export', {}, 5), t.sessionId, { 'x-lumoauth-jit-token': jit })).json();
            assert.match(textOf(again), /^This approval was used already/);

            t.auth.runtime.events.flush();
            await t.auth.runtime.settled();
            assert.deepEqual(
                t.fake.calls.outcomes.map((event) => `${event.tool} ${event.outcome} ${event.error_code ?? ''}`.trim()).sort(),
                ['export not_run approval_used', 'export succeeded'],
            );
            assert.ok(Number.isInteger(t.fake.calls.outcomes.find((event) => event.outcome === 'succeeded').duration_ms));
        } finally {
            await t.close();
        }
    });

    test('a session that the bridge does not hold: answered before any question to LumoAuth', async () => {
        const t = await start({ policyEnabled: true, tools: { export: { effect: 'grant' } }, grants: ['*:export'] });
        t.fake.state.counted.add('export');
        try {
            const asked = t.fake.calls.authorizeOne.length;
            const unknown = await t.post(callTool('export'), 'no-such-session');
            assert.equal(unknown.status, 404);
            // Another caller cannot use the session either.
            const other = await fetch(`${t.base}/mcp`, {
                method: 'POST',
                headers: { ...HEADERS, authorization: `Bearer ${makeToken({ sub: 'agent_agt_7', is_agent: true })}`, 'mcp-session-id': t.sessionId },
                body: JSON.stringify(callTool('export')),
            });
            assert.equal(other.status, 404);
            assert.equal(t.fake.calls.authorizeOne.length, asked, 'no use was counted');
        } finally {
            await t.close();
        }
    });
});

// ── ext-authz ───────────────────────────────────────────────────────

describe('ext-authz: redemption, limits and what it can report', () => {
    async function start(runtime = {}, options = {}, claims = AGENT) {
        const fake = fakeRuntime({ pinningMode: 'record', ...runtime });
        const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, serverKey: SERVER_KEY, fetch: fake.fetch, env: {}, logger: () => {} });
        const server = createExtAuthzServer({ auth, log: () => {}, ...options });
        const base = await listen(server);
        const check = (body, headers = {}) =>
            fetch(`${base}/mcp`, {
                method: 'POST',
                headers: { 'content-type': 'application/json', authorization: `Bearer ${makeToken(claims)}`, ...headers },
                body: body === undefined ? undefined : JSON.stringify(body),
            });
        return {
            fake,
            auth,
            check,
            async close() {
                server.close();
                await auth.close();
            },
        };
    }

    test('an approval is redeemed for the call that Envoy sent, before the answer 200', async () => {
        const jit = jitToken();
        const t = await start({}, { jit: { wire: APPROVAL }, jitAmount: { wire: { amount: 'amount', currency: 'currency' } } });
        t.fake.state.redeem.set(jit, { uses: 1, call_sha256: callDigest('wire', SENT), amount: '50.00', currency: 'USD' });
        try {
            const allowed = await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit });
            assert.equal(allowed.status, 200);
            assert.deepEqual(
                t.fake.calls.redeem.map(({ token, body }) => ({ token, body })),
                [{ token: jit, body: { call_sha256: callDigest('wire', SENT), amount: '50.00', currency: 'USD' } }],
            );
            const again = await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit });
            assert.equal(again.status, 403);
            assert.ok(again.headers.get('insufficient-authorization-details'));
            assert.match(textOf(await again.json()), /^This approval was used already\. Ask for a new approval\. authorization_details_hint=/);
        } finally {
            await t.close();
        }
    });

    test('authorization_details of the access token itself are no approval', async () => {
        const t = await start({}, { jit: { wire: APPROVAL } }, { ...AGENT, authorization_details: [APPROVAL] });
        t.fake.state.redeemAnswer = { status: 200, body: { redeemed: true } };
        try {
            const refused = await t.check(callTool('wire', SENT));
            assert.equal(refused.status, 403);
            assert.ok(refused.headers.get('insufficient-authorization-details'));
            assert.equal(textOf(await refused.json()), NO_APPROVAL);
            assert.equal(t.fake.calls.redeem.length, 0);
            const jit = jitToken();
            assert.equal((await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).status, 200);
            assert.deepEqual(t.fake.calls.redeem.map((call) => call.token), [jit]);
        } finally {
            await t.close();
        }
    });

    test('without the whole body the digest cannot be computed: a tool with an approval rule is refused, and nothing is redeemed', async () => {
        const jit = jitToken();
        const t = await start({}, { jit: { wire: APPROVAL }, maxBodyBytes: 200 });
        t.fake.state.redeem.set(jit, { uses: 9 });
        try {
            // Envoy cut the body (allow_partial_message).
            const partial = await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit, 'x-envoy-auth-partial-body': 'true' });
            assert.equal(partial.status, 413);
            // A body above the limit of this service.
            const large = await t.check(callTool('wire', { ...SENT, pad: 'x'.repeat(500) }), { 'x-lumoauth-jit-token': jit });
            assert.equal(large.status, 413);
            // Envoy sent no body (no with_request_body).
            const none = await t.check(undefined, { 'x-lumoauth-jit-token': jit });
            assert.equal(none.status, 400);
            assert.equal(t.fake.calls.redeem.length, 0);
        } finally {
            await t.close();
        }
    });

    test('a limit refuses the call: 403 with the sentence, Retry-After and the limit', async () => {
        const t = await start({ policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] });
        t.fake.state.limits.set('wire', { message: 'Limit reached: At most 5 times per hour.', retry_after: 45, limit_id: 'lim_7' });
        try {
            const refused = await t.check(callTool('wire', SENT));
            assert.equal(refused.status, 403);
            assert.equal(refused.headers.get('retry-after'), '45');
            assert.equal(refused.headers.get('x-lumoauth-denied-tool'), 'wire');
            const body = await refused.json();
            assert.equal(textOf(body), 'Limit reached: At most 5 times per hour. Try again in 45 seconds.');
            assert.deepEqual(body.result._meta, { error: 'limit_exceeded', retry_after: 45, limit_id: 'lim_7' });
        } finally {
            await t.close();
        }
    });

    test('this service never sees the answer of the MCP server: it reports not_run, and no other outcome', async () => {
        const jit = jitToken();
        const t = await start({ policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] }, { jit: { wire: APPROVAL } });
        t.fake.state.redeem.set(jit, { uses: 1 });
        try {
            assert.equal((await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).status, 200);
            assert.equal((await t.check(callTool('wire', SENT), { 'x-lumoauth-jit-token': jit })).status, 403);
            t.auth.runtime.events.flush();
            await t.auth.runtime.settled();
            assert.deepEqual(
                t.fake.calls.outcomes.map((event) => [event.outcome, event.error_code]),
                [['not_run', 'approval_used']],
            );
        } finally {
            await t.close();
        }
    });

    test('trace context: a message without a header names the trace; the calls to LumoAuth and the upstream header join it', async () => {
        const t = await start({ policyEnabled: true, tools: { wire: { effect: 'grant' } }, grants: ['*:wire'] });
        try {
            const allowed = await t.check(callTool('wire', SENT, 4, { traceparent: '00-aaaabbbbccccddddeeeeffff00001111-1234567890abcdef-01' }));
            assert.equal(allowed.status, 200);
            const sent = t.fake.calls.runtime.find((call) => call.path === '/tools/authorize').traceparent;
            assert.equal(TRACE.exec(sent)[1], 'aaaabbbbccccddddeeeeffff00001111');
            assert.equal(allowed.headers.get('traceparent'), sent);
            assert.equal(allowed.headers.get('x-lumoauth-trace-id'), 'aaaabbbbccccddddeeeeffff00001111');
        } finally {
            await t.close();
        }
    });
});
