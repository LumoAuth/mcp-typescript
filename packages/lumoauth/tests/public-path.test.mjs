// A request passes without a token only as a GET or HEAD of exactly a public
// path. `fetch` resolves `..` itself, so these tests write the path raw.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, request } from 'node:http';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { lumoAuth } from '@lumoauth/mcp';
import { amountFromArguments, createExtAuthzServer, createSecureProxy } from '../dist/index.mjs';
import { AGENT, ISSUER, SERVER_ID, fakeLumoAuth, makeToken } from '../../mcp/tests/helpers.mjs';

const CALL = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'whoami', arguments: {} } });
const alice = { authorization: `Bearer ${makeToken({ sub: 'alice' })}` };
const METADATA = '/.well-known/oauth-protected-resource/mcp';

function send(port, method, path, { headers = {}, body } = {}) {
    return new Promise((resolve, reject) => {
        const length = body === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) };
        const req = request({ host: '127.0.0.1', port, method, path, headers: { ...length, ...headers } }, async (res) => {
            let text = '';
            for await (const chunk of res) text += chunk;
            resolve({ status: res.statusCode, headers: res.headers, text });
        });
        req.on('error', reject);
        req.end(body);
    });
}

const listen = async (server) => {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return server.address().port;
};

const makeAuth = () =>
    lumoAuth({
        issuer: ISSUER,
        orgId: 'acme',
        serverId: SERVER_ID,
        fetch: fakeLumoAuth({ allowedTools: new Set(['whoami']) }).fetch,
        clientId: 'srv',
        clientSecret: 'shh',
        agentClientId: AGENT.clientId,
        agentClientSecret: AGENT.clientSecret,
        env: {},
    });

/** Paths that a URL parser turns into `/healthz`, or that only look like it. */
const TRICKS = [
    '/mcp/../healthz',
    '/mcp/../healthz?x=1',
    '/mcp/%2e%2e/healthz',
    '/mcp/%2E./healthz',
    '/mcp/..\\healthz',
    '/./healthz',
    '//healthz',
    '/healthz/',
    '/healthz/../mcp',
    '/healthz#/../mcp',
    'http://127.0.0.1/healthz',
];

describe('ext-authz: what passes without a token', () => {
    let server;
    let port;
    before(async () => {
        server = createExtAuthzServer({ auth: makeAuth(), toolPolicy: true, vaultConnections: { github: 'conn_gh_prod' }, log: () => {} });
        port = await listen(server);
    });
    after(() => server.close());

    test('GET and HEAD of a public path', async () => {
        for (const method of ['GET', 'HEAD']) {
            for (const path of ['/healthz', '/readyz', '/healthz?full=1']) assert.equal((await send(port, method, path)).status, 200, `${method} ${path}`);
        }
    });

    test('no other method, and no request with a body', async () => {
        for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
            assert.equal((await send(port, method, '/healthz', { body: CALL })).status, 401, method);
            assert.equal((await send(port, method, '/healthz')).status, 401, `${method} without a body`);
        }
        assert.equal((await send(port, 'GET', '/healthz', { body: CALL })).status, 401);
        assert.equal((await send(port, 'GET', '/healthz', { headers: { 'transfer-encoding': 'chunked' } })).status, 401);
    });

    test('no path that is only a public path after normalising', async () => {
        for (const path of TRICKS) {
            for (const method of ['GET', 'POST']) {
                const answer = await send(port, method, path, method === 'POST' ? { body: CALL } : {});
                assert.equal(answer.status, 401, `${method} ${path}`);
            }
        }
    });

    test('a discovery document only under its exact path', async () => {
        assert.equal((await send(port, 'GET', METADATA)).status, 200);
        for (const path of [`/mcp/..${METADATA}`, `/mcp/%2e%2e${METADATA}`]) assert.equal((await send(port, 'GET', path)).status, 401, path);
    });

    test('other /.well-known/ paths never answer with a Token Vault token', async () => {
        for (const path of ['/.well-known/x', '/.well-known/', '/.well-known/../mcp', `${METADATA}/x`, '/.well-known/oauth-protected-resource']) {
            const answer = await send(port, 'GET', path, { headers: alice });
            assert.equal(answer.status, 404, path);
            assert.deepEqual(Object.keys(answer.headers).filter((name) => name.startsWith('x-lumoauth-')), [], path);
        }
        const mcp = await send(port, 'POST', '/mcp', { headers: alice, body: CALL });
        assert.equal(mcp.status, 200);
        assert.match(mcp.headers['x-lumoauth-vault-github-token'], /^vault_tok_/);
    });
});

describe('secure: what passes without a token', () => {
    let upstream;
    let proxy;
    let port;
    let seen = [];
    before(async () => {
        // Answers on every path, as an SDK transport behind a bare http server does.
        upstream = createServer((req, res) => {
            seen.push(`${req.method} ${req.url}`);
            req.resume().on('end', () => res.end('ok'));
        });
        const target = await listen(upstream);
        proxy = createSecureProxy({
            auth: makeAuth(),
            upstream: `http://127.0.0.1:${target}/mcp`,
            path: '/mcp',
            toolPolicy: true,
            identityHeaders: true,
            publicPaths: ['/healthz'],
            log: () => {},
        });
        port = await listen(proxy);
    });
    after(() => {
        proxy.close();
        upstream.close();
    });

    test('GET and HEAD reach the upstream, everything else needs a token', async () => {
        assert.equal((await send(port, 'GET', '/healthz')).status, 200);
        assert.equal((await send(port, 'HEAD', '/healthz')).status, 200);
        assert.deepEqual(seen, ['GET /healthz', 'HEAD /healthz']);
        seen = [];
        for (const path of ['/healthz', ...TRICKS]) assert.equal((await send(port, 'POST', path, { body: CALL })).status, 401, path);
        for (const path of TRICKS) assert.equal((await send(port, 'GET', path)).status, 401, path);
        assert.equal((await send(port, 'GET', '/healthz', { body: CALL })).status, 401);
        assert.deepEqual(seen, []);
    });
});

test('--jit-amount: an argument name in another case leaves the amount unreadable', () => {
    const amountOf = amountFromArguments({ amount: 'amount', currency: 'currency' });
    assert.deepEqual(amountOf({ amount: '50.00', currency: 'EUR', Name: 'x' }), { amount: '50.00', currency: 'EUR' });
    assert.equal(amountOf({ to: 'bob' }), undefined);
    for (const args of [{ amount: '50.00', currency: 'EUR', Amount: '9999' }, { Amount: '9999' }, { amount: '50.00', currency: 'EUR', CURRENCY: 'USD' }]) {
        assert.deepEqual(amountOf(args), { amount: undefined, currency: undefined }, JSON.stringify(args));
    }
    // Two configured names that differ only in case are both read as written.
    assert.deepEqual(amountFromArguments({ amount: 'a', currency: 'A' })({ a: '1.00', A: 'EUR' }), { amount: '1.00', currency: 'EUR' });
});

test('the check service listens on 127.0.0.1 unless --host names another address', async () => {
    const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
    for (const [args, address] of [[[], '127.0.0.1'], [['--host', '127.0.0.2'], '127.0.0.2']]) {
        const child = spawn(process.execPath, [cli, 'ext-authz', '--port', '0', '--issuer', 'http://127.0.0.1:9/orgs/acme/api/v1', '--resource', 'https://mcp.example.com/mcp', ...args], {
            env: { PATH: process.env.PATH },
        });
        let output = '';
        try {
            await new Promise((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error(`no start-up line: ${output}`)), 10_000);
                const read = (chunk) => {
                    output += chunk;
                    if (output.includes('listening on')) resolve(clearTimeout(timer));
                };
                child.stdout.on('data', read);
                child.stderr.on('data', read);
                child.on('exit', () => reject(new Error(`exited: ${output}`)));
            });
        } finally {
            child.kill();
        }
        assert.match(output, new RegExp(`listening on http://${address.replaceAll('.', '\\.')}:\\d+`));
    }
});
