// `lumoauth dev` from an empty machine: the loopback answer of /connect, the
// device sign-in, the registration, the stored key and the demo server.
import { guardedEnv } from '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { JWKS, SERVER_ID } from '../../mcp/tests/helpers.mjs';
import { SERVER_KEY, fakeRuntime } from '../../mcp/tests/runtime-helpers.mjs';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const PORT = 18791;
const RESOURCE = `http://localhost:${PORT}/mcp`;

describe('lumoauth dev', () => {
    let lumo;
    let base;
    let fake;
    const seen = [];
    let polls = 0;
    let refuseRegistration = false;
    /** What GET /admin/next-steps answers, and the API keys that asked. */
    let nextSteps = { status: 404, body: { error: 'not_found' } };
    const seenKeys = [];
    const home = mkdtempSync(join(tmpdir(), 'lumoauth-dev-'));

    before(async () => {
        lumo = createServer((req, res) => {
            const chunks = [];
            req.on('data', (chunk) => chunks.push(chunk));
            req.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                const reply = (status, document) => {
                    res.writeHead(status, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(document));
                };
                const issuer = `${base}/orgs/acme/api/v1`;
                const path = req.url.replace('/orgs/acme/api/v1', '');
                seen.push({ path, text, authorization: req.headers.authorization });
                if (path === '/oauth/device_authorization') {
                    return reply(200, { device_code: 'dc', user_code: 'ABCD-EFGH', verification_uri_complete: `${base}/approve?user_code=ABCD-EFGH`, interval: 1, expires_in: 60 });
                }
                if (path === '/oauth/token') return ++polls === 1 ? reply(400, { error: 'authorization_pending' }) : reply(200, { access_token: 'tok' });
                if (path === '/admin/next-steps') {
                    seenKeys.push(req.headers['x-api-key']);
                    return reply(nextSteps.status, nextSteps.body);
                }
                if (path === '/admin/mcp/local-servers') {
                    if (refuseRegistration) return reply(403, { message: 'Your plan allows 3 MCP servers.' });
                    return reply(201, { data: { server_id: SERVER_ID, name: 'LumoAuth demo', created: true }, server_key: SERVER_KEY });
                }
                if (path === `/.well-known/oauth-protected-resource/mcp/${SERVER_ID}`) return reply(200, { resource: RESOURCE, scopes_supported: ['mcp:read'], authorization_servers: [issuer] });
                if (path === '/.well-known/openid-configuration') return reply(200, { issuer, jwks_uri: `${issuer}/.well-known/jwks.json` });
                if (path === '/.well-known/jwks.json') return reply(200, JWKS);
                const answer = fake.handle(req.method, `${base}${req.url}`, req.headers, text);
                return answer ? reply(answer.status, answer.body) : reply(404, { error: 'not_found' });
            });
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        base = `http://127.0.0.1:${lumo.address().port}`;
        fake = fakeRuntime({ issuer: `${base}/orgs/acme/api/v1`, baselineAt: null, tools: {} });
    });
    after(() => lumo.close());

    /** Start `lumoauth dev`; PATH is empty, so that no browser of this machine opens. */
    function start(args = [], stateHome = home, env = {}) {
        const child = spawn(process.execPath, [CLI, 'dev', '--port', String(PORT), '--lumoauth-url', base, ...args], {
            env: guardedEnv({ PATH: '/nonexistent', LUMOAUTH_DEV_HOME: stateHome, ...env }),
        });
        let out = '';
        child.stderr.on('data', (chunk) => (out += chunk));
        const exited = new Promise((resolve) => child.on('exit', resolve));
        const until = async (pattern) => {
            for (let i = 0; i < 100; i++) {
                const match = out.match(pattern);
                if (match) return match;
                await new Promise((resolve) => setTimeout(resolve, 50));
            }
            throw new Error(`no ${pattern} in:\n${out}`);
        };
        return { until, exited, output: () => out, stop: async () => (child.kill('SIGTERM'), exited) };
    }

    test('signs in, registers, keeps the key for its user only, and serves', async () => {
        const run = start();
        const [, port, state] = await run.until(/\/connect\?port=(\d+)&state=([\w-]+)/);
        const wrong = await fetch(`http://127.0.0.1:${port}/?org=evil&state=${'x'.repeat(32)}`, { redirect: 'manual' });
        assert.equal(wrong.status, 404, 'an answer with another state is dropped');
        const back = await fetch(`http://127.0.0.1:${port}/?org=acme&state=${state}`, { redirect: 'manual' });
        assert.equal(back.status, 302);
        assert.equal(back.headers.get('location'), `${base}/approve?user_code=ABCD-EFGH`);
        await run.until(/Press Ctrl\+C/);

        const registration = seen.find((r) => r.path === '/admin/mcp/local-servers');
        assert.equal(registration.authorization, 'Bearer tok');
        assert.deepEqual(JSON.parse(registration.text), {
            resource_uri: RESOURCE,
            name: 'LumoAuth demo',
            tool_policy_presets: ['read_everyone', 'writes_ask', 'block_destructive'],
        });
        assert.equal(new URLSearchParams(seen[0].text).get('client_id'), 'lumoauth-dev');
        assert.ok(!run.output().includes(SERVER_KEY), 'the key is not printed');
        assert.equal((await fetch(`http://127.0.0.1:${PORT}/mcp`, { method: 'POST' })).status, 401);
        const file = join(home, 'dev.json');
        assert.equal(statSync(file).mode & 0o777, 0o600);
        assert.equal(JSON.parse(readFileSync(file, 'utf8'))[`${base} ${RESOURCE}`].serverKey, SERVER_KEY);
        await run.stop();
    });

    test('the next start needs no browser', async () => {
        const before = seen.filter((r) => r.path === '/oauth/device_authorization').length;
        const run = start();
        await run.until(/Press Ctrl\+C/);
        assert.equal(seen.filter((r) => r.path === '/oauth/device_authorization').length, before);
        await run.stop();
    });

    test('with an API key, the start says why LumoAuth refused a request', async () => {
        nextSteps = {
            status: 200,
            body: {
                data: {
                    main: {
                        key: 'next.refused.mcp.resource.mcp_server.demo',
                        kind: 'refused',
                        title: 'A connection to LumoAuth demo was refused',
                        cause: 'The client asked for a token for another address than the one that is registered.',
                        fix: 'Give the client the registered address.',
                        action: { label: 'Open the MCP server', url: `${base}/orgs/acme/portal/mcp-servers/demo` },
                    },
                    others: [],
                },
            },
        };
        const run = start([], home, { LUMOAUTH_API_KEY: 'lmk_dev_test' });
        await run.until(/Press Ctrl\+C/);
        await run.until(/ {2}LumoAuth: A connection to LumoAuth demo was refused: The client asked for a token for another address/);
        await run.until(/ {2}→ Give the client the registered address\. http:\/\/127\.0\.0\.1:\d+\/orgs\/acme\/portal\/mcp-servers\/demo/);
        assert.deepEqual(seenKeys, ['lmk_dev_test']);
        assert.ok(!run.output().includes('lmk_dev_test'), 'the key is not printed');
        await run.stop();
    });

    test('an earlier LumoAuth, or no API key: the start prints no tip', async () => {
        seenKeys.length = 0;
        nextSteps = { status: 404, body: { error: 'not_found', message: 'No route found' } };
        const old = start([], home, { LUMOAUTH_API_KEY: 'lmk_dev_test' });
        await old.until(/Press Ctrl\+C/);
        for (let i = 0; i < 40 && seenKeys.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 50));
        assert.deepEqual(seenKeys, ['lmk_dev_test']);
        await old.stop();
        assert.doesNotMatch(old.output(), /^ {2}LumoAuth: |^ {2}→|No route found|not_found/m);

        seenKeys.length = 0;
        nextSteps = { status: 200, body: { data: { main: { key: 'k', kind: 'refused', title: 'Never asked for', cause: 'c', fix: 'f' }, others: [] } } };
        const plain = start();
        await plain.until(/Press Ctrl\+C/);
        await new Promise((resolve) => setTimeout(resolve, 300));
        await plain.stop();
        assert.deepEqual(seenKeys, []);
        assert.doesNotMatch(plain.output(), /Never asked for/);
    });

    test('a refused registration is shown as LumoAuth says it', async () => {
        refuseRegistration = true;
        const run = start(['--org', 'acme', '--no-browser'], mkdtempSync(join(tmpdir(), 'lumoauth-dev-')));
        assert.equal(await run.exited, 1);
        assert.match(run.output(), /was not registered: Your plan allows 3 MCP servers\./);
        refuseRegistration = false;
    });

    test('a command without --stdio or --upstream is refused before any sign-in', async () => {
        const run = start(['--', 'node', 'server.js']);
        assert.equal(await run.exited, 1);
        assert.match(run.output(), /say how the server speaks MCP/);
    });
});
