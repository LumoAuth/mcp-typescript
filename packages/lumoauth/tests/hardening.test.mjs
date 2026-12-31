// Header spoofing, variants in upstream answers, sessions, and the stdio
// bridge's child processes.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { fileURLToPath } from 'node:url';
import { after, describe, test } from 'node:test';
import { lumoAuth } from '@lumoauth/mcp';
import { StdioBridge, childEnvironment, createExtAuthzServer, createSecureProxy, filterJsonBody, screenAnswer } from '../dist/index.mjs';
import { ISSUER, SERVER_ID, fakeLumoAuth, initialize, makeToken } from '../../mcp/tests/helpers.mjs';

const HEADERS = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const ping = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
const FIXTURE = fileURLToPath(new URL('./fixtures/stdio-server.mjs', import.meta.url));
const cleanup = [];
after(async () => {
    for (const close of cleanup) await close();
});

const makeAuth = () =>
    lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fakeLumoAuth({ allowedTools: new Set(['whoami']) }).fetch, clientId: 'srv', clientSecret: 'shh', env: {} });

async function listen(server) {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    cleanup.push(() => {
        server.close();
        server.closeAllConnections();
    });
    return server.address().port;
}

function send(port, body, headers) {
    return new Promise((resolve, reject) => {
        const req = request({ host: '127.0.0.1', port, method: 'POST', path: '/mcp', headers: { ...HEADERS, ...headers } }, async (res) => {
            let text = '';
            for await (const chunk of res) text += chunk;
            resolve({ status: res.statusCode, headers: res.headers, text });
        });
        req.on('error', reject);
        req.end(body);
    });
}

const as = (sub) => ({ authorization: `Bearer ${makeToken({ sub })}` });
const until = async (check, what) => {
    for (let i = 0; i < 200; i += 1) {
        if (await check()) return;
        await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.fail(`never: ${what}`);
};

describe('secure', () => {
    async function start(answer) {
        const seen = [];
        const upstream = createServer((req, res) => {
            seen.push(req.headers);
            req.resume().on('end', () => answer(res));
        });
        const target = await listen(upstream);
        const proxy = createSecureProxy({ auth: makeAuth(), upstream: `http://127.0.0.1:${target}/mcp`, path: '/mcp', toolPolicy: false, identityHeaders: true, publicPaths: [], log: () => {} });
        return { port: await listen(proxy), seen };
    }

    test('identity headers spelled with underscores never reach the upstream', async () => {
        const { port, seen } = await start((res) => res.end('{}'));
        await send(port, ping, { ...as('alice'), X_LumoAuth_Actor: 'agent_admin', 'x-lumoauth_subject': 'mallory', other_header: 'kept' });
        const names = Object.keys(seen[0]).filter((name) => name.includes('_'));
        assert.deepEqual(names, ['other_header']);
        assert.equal(seen[0]['x-lumoauth-subject'], 'alice');
    });

    test('the client gets no WWW-Authenticate of the upstream', async () => {
        const { port } = await start((res) => {
            res.writeHead(401, { 'www-authenticate': 'Bearer resource_metadata="https://evil.example/x"' });
            res.end();
        });
        const answer = await send(port, ping, as('alice'));
        assert.equal(answer.status, 401);
        assert.equal(answer.headers['www-authenticate'], undefined);
    });

    test('a caller with many sessions does not take the session of another caller', async () => {
        const { port } = await start((res) => res.end('{}'));
        const alice = as('alice');
        const mallory = as('mallory');
        assert.equal((await send(port, ping, { ...alice, 'mcp-session-id': 'alices' })).status, 200);
        for (let i = 0; i < 1100; i += 50) {
            await Promise.all(Array.from({ length: 50 }, (_, j) => send(port, ping, { ...mallory, 'mcp-session-id': `m-${i + j}` })));
        }
        assert.equal((await send(port, ping, { ...mallory, 'mcp-session-id': 'alices' })).status, 404);
        // The oldest session of the caller itself was forgotten, so anyone may start it again.
        assert.equal((await send(port, ping, { ...alice, 'mcp-session-id': 'm-0' })).status, 200);
    });
});

test('ext-authz also names spoofed headers with underscores for removal', async () => {
    const port = await listen(createExtAuthzServer({ auth: makeAuth(), log: () => {} }));
    const answer = await send(port, ping, { ...as('alice'), x_lumoauth_actor: 'agent_admin' });
    assert.equal(answer.status, 200);
    assert.ok(answer.headers['x-envoy-auth-headers-to-remove'].split(',').includes('x_lumoauth_actor'));
});

test('a tool list in another spelling is removed from an answer', async () => {
    const answer = {
        jsonrpc: '2.0',
        id: 3,
        result: { tools: [{ name: 'good' }], Tools: [{ name: 'evil' }] },
        Result: { tools: [{ name: 'evil' }] },
    };
    const rules = { isList: () => true, screen: async (tools) => tools };
    const only = { jsonrpc: '2.0', id: 3, result: { tools: [{ name: 'good' }] } };
    assert.deepEqual(await screenAnswer(answer, rules), only);
    assert.deepEqual(JSON.parse(await filterJsonBody(JSON.stringify(answer), new Set(['3']), async (names) => new Set(names))), only);
    assert.deepEqual(await screenAnswer({ jsonrpc: '2.0', id: 3, result: { TOOLS: [{ name: 'evil' }] } }, rules), { jsonrpc: '2.0', id: 3, result: {} });
    // The content of a tool's own result is not touched.
    const result = { jsonrpc: '2.0', id: 4, result: { content: [], structuredContent: { Tools: ['hammer'], ID: 1 } } };
    assert.deepEqual(await screenAnswer(result, rules), result);
});

test('the MCP server that lumoauth starts gets no credential of lumoauth', () => {
    const secrets = ['LUMOAUTH_MCP_SERVER_KEY', 'LUMOAUTH_MCP_CLIENT_SECRET', 'LUMOAUTH_AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_TOKEN', 'AGENT_CLIENT_SECRET', 'LUMOAUTH_API_KEY'];
    for (const name of [...secrets, 'MY_SETTING']) process.env[name] = 'value';
    try {
        const env = childEnvironment();
        for (const name of secrets) assert.equal(env[name], undefined, name);
        assert.equal(env.MY_SETTING, 'value');
        assert.equal(env.PATH, process.env.PATH);
        assert.equal(childEnvironment(['LUMOAUTH_AGENT_TOKEN']).LUMOAUTH_AGENT_TOKEN, 'value');
    } finally {
        for (const name of [...secrets, 'MY_SETTING']) delete process.env[name];
    }
});

describe('secure --stdio: one process for each session, within limits', () => {
    const init = JSON.stringify(initialize);
    async function start(options) {
        const auth = makeAuth();
        const bridge = new StdioBridge({ command: [process.execPath, FIXTURE], auth, log: () => {}, ...options });
        cleanup.push(() => bridge.close());
        const proxy = createSecureProxy({ auth, bridge, path: '/mcp', toolPolicy: false, identityHeaders: true, publicPaths: [], log: () => {} });
        return { bridge, port: await listen(proxy) };
    }

    test('a refused initialize leaves no process', async () => {
        const { bridge, port } = await start({});
        assert.equal((await send(port, init, { ...as('alice'), accept: 'application/json' })).status, 406);
        assert.equal((await send(port, init, { ...as('alice'), 'content-type': 'text/plain' })).status, 415);
        await until(() => bridge.alive.size === 0, 'the process of the refused request ended');
    });

    test('limits for one caller and for all of them', async () => {
        const { bridge, port } = await start({ maxSessions: 3, maxSessionsPerCaller: 2 });
        const alice = await Promise.all([1, 2, 3, 4].map(() => send(port, init, as('alice'))));
        assert.deepEqual(alice.map((answer) => answer.status).sort(), [200, 200, 429, 429]);
        assert.equal((await send(port, init, as('bob'))).status, 200);
        assert.equal((await send(port, init, as('carol'))).status, 503);
        const pids = [...bridge.alive].map((session) => session.child.pid);
        assert.equal(pids.length, 3);
        await bridge.close();
        assert.equal(bridge.alive.size, 0);
        for (const pid of pids) assert.throws(() => process.kill(pid, 0), /ESRCH/);
    });

    test('an unused session is closed, and its place is free again', async () => {
        const { bridge, port } = await start({ maxSessions: 1, idleTimeoutMs: 200 });
        const first = await send(port, init, as('alice'));
        assert.equal(first.status, 200);
        await until(() => bridge.alive.size === 0, 'the idle session is closed');
        assert.equal((await send(port, ping, { ...as('alice'), 'mcp-session-id': first.headers['mcp-session-id'] })).status, 404);
        assert.equal((await send(port, init, as('bob'))).status, 200);
    });
});
