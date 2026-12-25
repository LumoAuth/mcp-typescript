// `lumoauth secure` end to end: a real MCP server without authentication
// behind the proxy, and a stdio server behind the bridge.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { DpopProofSigner } from '@lumoauth/agent';
import { lumoAuth } from '@lumoauth/mcp';
import { StdioBridge, allowedToolNames, createExtAuthzServer, createSecureProxy, publicRequestUrl } from '../dist/index.mjs';
import {
    AGENT,
    ISSUER,
    METADATA_URL,
    RESOURCE,
    SERVER_ID,
    fakeLumoAuth,
    initialize,
    makeJitToken,
    makeToken,
} from '../../mcp/tests/helpers.mjs';

const HEADERS = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const listTools = { jsonrpc: '2.0', id: 3, method: 'tools/list' };
const callTool = (name) => ({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name, arguments: {} } });
const initialized = { jsonrpc: '2.0', method: 'notifications/initialized' };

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

const toolNames = (body) => body.result.tools.map((tool) => tool.name).sort();
const textOf = (body) => body.result?.content?.[0]?.text;

function upstreamServer() {
    const server = new McpServer({ name: 'upstream', version: '1.0.0' });
    server.registerTool('whoami', { description: 'Echo the identity headers' }, async (extra) => ({
        content: [{ type: 'text', text: String(extra.requestInfo?.headers?.['x-lumoauth-subject'] ?? '') }],
    }));
    server.registerTool('export', { description: 'Export everything' }, async () => ({
        content: [{ type: 'text', text: 'exported' }],
    }));
    return server;
}

/** An MCP server with no authentication: stateful + SSE, or stateless + JSON. */
async function startUpstream({ json }) {
    const seen = [];
    const sessions = new Map();
    const app = express();
    app.use(express.json());
    app.get('/health', (req, res) => res.json({ ok: true }));
    app.all('/mcp', async (req, res) => {
        seen.push({ method: req.method, headers: { ...req.headers }, body: req.body });
        if (json) {
            const server = upstreamServer();
            const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
            res.on('close', () => {
                transport.close();
                server.close();
            });
            await server.connect(transport);
            await transport.handleRequest(req, res, req.body);
            return;
        }
        let transport = sessions.get(req.headers['mcp-session-id']);
        if (!transport) {
            transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: () => randomUUID(),
                onsessioninitialized: (id) => sessions.set(id, transport),
            });
            await upstreamServer().connect(transport);
        }
        await transport.handleRequest(req, res, req.body);
    });
    const listener = await new Promise((resolve) => {
        const l = app.listen(0, '127.0.0.1', () => resolve(l));
    });
    return { url: `http://127.0.0.1:${listener.address().port}/mcp`, seen, close: () => listener.close() };
}

function makeAuth(fake) {
    return lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fake.fetch, clientId: 'srv', clientSecret: 'shh', agentClientId: AGENT.clientId, agentClientSecret: AGENT.clientSecret, env: {} });
}

async function listen(server) {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${server.address().port}`;
}

describe('secure --upstream (stateful, Server-Sent Events)', () => {
    const fake = fakeLumoAuth({ allowedTools: new Set(['whoami']) });
    const alice = `Bearer ${makeToken({ sub: 'alice' })}`;
    let upstream;
    let proxy;
    let base;
    let sessionId;

    before(async () => {
        upstream = await startUpstream({ json: false });
        proxy = createSecureProxy({
            auth: makeAuth(fake),
            upstream: upstream.url,
            path: '/mcp',
            toolPolicy: true,
            identityHeaders: true,
            publicPaths: ['/health'],
            log: () => {},
        });
        base = await listen(proxy);
    });
    after(() => {
        proxy.close();
        upstream.close();
    });

    const post = (body, headers = {}) =>
        fetch(`${base}/mcp`, { method: 'POST', headers: { ...HEADERS, ...headers }, body: JSON.stringify(body) });
    const session = () => ({ 'mcp-session-id': sessionId, 'mcp-protocol-version': '2025-11-25' });

    test('discovery and the 401 challenge', async () => {
        assert.equal((await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json()).resource, RESOURCE);
        const response = await post(initialize);
        assert.equal(response.status, 401);
        assert.equal(response.headers.get('www-authenticate'), `Bearer scope="mcp:read", resource_metadata="${METADATA_URL}"`);
        assert.equal(upstream.seen.length, 0, 'nothing reached the upstream');
    });

    test('initialize: the token stays at the proxy, the identity goes upstream', async () => {
        const response = await post(initialize, { authorization: alice, 'x-lumoauth-subject': 'mallory' });
        assert.equal(response.status, 200);
        sessionId = response.headers.get('mcp-session-id');
        assert.ok(sessionId);
        assert.equal((await rpcBody(response)).result.serverInfo.name, 'upstream');
        const headers = upstream.seen.at(-1).headers;
        assert.equal(headers.authorization, undefined);
        assert.equal(headers['x-lumoauth-subject'], 'alice');
        assert.equal(headers['x-lumoauth-subject-type'], 'user');
        assert.equal((await post(initialized, { authorization: alice, ...session() })).status, 202);
    });

    test('tools/list is filtered by LumoAuth policy (SSE answer)', async () => {
        const response = await post(listTools, { authorization: alice, ...session() });
        assert.match(response.headers.get('content-type'), /text\/event-stream/);
        assert.deepEqual(toolNames(await rpcBody(response)), ['whoami']);
    });

    test('a refused tools/call never reaches the upstream', async () => {
        const before = upstream.seen.length;
        const body = await rpcBody(await post(callTool('export'), { authorization: alice, ...session() }));
        assert.equal(body.result.isError, true);
        assert.match(textOf(body), /LumoAuth policy/);
        assert.equal(upstream.seen.length, before);
        const allowed = await rpcBody(await post(callTool('whoami'), { authorization: alice, ...session() }));
        assert.equal(textOf(allowed), 'alice');
    });

    test('another caller cannot use the session', async () => {
        const response = await post(listTools, { authorization: `Bearer ${makeToken({ sub: 'bob' })}`, ...session() });
        assert.equal(response.status, 404);
    });

    test('public paths skip authentication', async () => {
        const response = await fetch(`${base}/health`);
        assert.deepEqual(await response.json(), { ok: true });
    });

    test('identity headers from the client never reach the upstream', async () => {
        const forged = {
            'x-lumoauth-subject': 'mallory',
            'x-lumoauth-actor': 'agent_agt_forged',
            'x-lumoauth-is-jit': 'true',
            'x-lumoauth-agent-id': 'agt_forged',
            'x-lumoauth-vault-github-token': 'forged-vault-token',
            'x-lumoauth-jit-token': 'not-a-jwt',
        };
        const response = await post(initialize, { authorization: alice, ...forged });
        assert.equal(response.status, 200);
        const headers = upstream.seen.at(-1).headers;
        assert.equal(headers['x-lumoauth-subject'], 'alice');
        for (const name of Object.keys(forged).filter((n) => n !== 'x-lumoauth-subject')) {
            assert.equal(headers[name], undefined, name);
        }
    });

    test('DPoP-bound tokens: the proof is checked against the public URL', async () => {
        const signer = DpopProofSigner.generate();
        const token = makeToken({ sub: 'alice', cnf: { jkt: signer.thumbprint } });
        const response = await post(initialize, {
            authorization: `DPoP ${token}`,
            dpop: signer.createProof({ method: 'POST', url: RESOURCE, accessToken: token }),
        });
        assert.equal(response.status, 200);
        assert.equal(upstream.seen.at(-1).headers.dpop, undefined);
    });
});

describe('secure --upstream (stateless, JSON)', () => {
    const fake = fakeLumoAuth({ allowedTools: new Set(['whoami']) });
    let upstream;
    let proxy;
    let base;

    before(async () => {
        upstream = await startUpstream({ json: true });
        proxy = createSecureProxy({
            auth: makeAuth(fake),
            upstream: upstream.url,
            path: '/mcp',
            toolPolicy: true,
            identityHeaders: false,
            publicPaths: [],
            log: () => {},
        });
        base = await listen(proxy);
    });
    after(() => {
        proxy.close();
        upstream.close();
    });

    test('tools/list is filtered (JSON answer) and identity headers can be off', async () => {
        const response = await fetch(`${base}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${makeToken()}` },
            body: JSON.stringify(listTools),
        });
        assert.match(response.headers.get('content-type'), /application\/json/);
        assert.deepEqual(toolNames(await rpcBody(response)), ['whoami']);
        assert.equal(upstream.seen.at(-1).headers['x-lumoauth-subject'], undefined);
    });
});

describe('secure --stdio', () => {
    const fake = fakeLumoAuth({ allowedTools: new Set(['whoami']) });
    const auth = makeAuth(fake);
    const alice = `Bearer ${makeToken({ sub: 'alice' })}`;
    const fixture = fileURLToPath(new URL('./fixtures/stdio-server.mjs', import.meta.url));
    let bridge;
    let proxy;
    let base;

    before(async () => {
        bridge = new StdioBridge({
            command: [process.execPath, fixture],
            filterTools: (caller, names) => allowedToolNames(auth, caller, names),
            log: () => {},
        });
        proxy = createSecureProxy({ auth, bridge, path: '/mcp', toolPolicy: true, identityHeaders: true, publicPaths: [], log: () => {} });
        base = await listen(proxy);
    });
    after(async () => {
        await bridge.close();
        proxy.close();
    });

    const post = (body, headers = {}) =>
        fetch(`${base}/mcp`, { method: 'POST', headers: { ...HEADERS, ...headers }, body: JSON.stringify(body) });

    async function open(authorization, protocolVersion = '2025-11-25') {
        const response = await post({ ...initialize, params: { ...initialize.params, protocolVersion } }, { authorization });
        assert.equal(response.status, 200);
        const body = await rpcBody(response);
        const id = response.headers.get('mcp-session-id');
        const headers = { authorization, 'mcp-session-id': id, 'mcp-protocol-version': body.result.protocolVersion };
        assert.equal((await post(initialized, headers)).status, 202);
        return { body, headers };
    }

    test('a stdio server behind LumoAuth: list, call, refuse', async () => {
        const { body, headers } = await open(alice);
        assert.equal(body.result.serverInfo.name, 'stdio-fixture');
        assert.deepEqual(toolNames(await rpcBody(await post(listTools, headers))), ['whoami']);
        assert.match(textOf(await rpcBody(await post(callTool('whoami'), headers))), /^pid \d+$/);
        const refused = await rpcBody(await post(callTool('export'), headers));
        assert.equal(refused.result.isError, true);
    });

    test('a client asking for a newer revision gets one the bridge serves', async () => {
        const { body } = await open(alice, '2099-01-01');
        assert.notEqual(body.result.protocolVersion, '2099-01-01');
    });

    test('each session has its own process and belongs to its caller', async () => {
        const first = await open(alice);
        const second = await open(alice);
        const pid = async (headers) => textOf(await rpcBody(await post(callTool('whoami'), headers)));
        assert.notEqual(await pid(first.headers), await pid(second.headers));
        const bob = { ...first.headers, authorization: `Bearer ${makeToken({ sub: 'bob' })}` };
        assert.equal((await post(listTools, bob)).status, 404);
    });

    test('requests without a session must initialize first', async () => {
        const response = await post(listTools, { authorization: alice });
        assert.equal(response.status, 400);
    });
});

describe('JIT, Vault header injection, traceparent & Envoy ext_authz mode', () => {
    const fake = fakeLumoAuth({ allowedTools: new Set(['whoami']) });
    let upstream;
    let proxy;
    let proxyBase;
    let extAuthz;
    let extBase;

    before(async () => {
        upstream = await startUpstream({ json: true });
        const auth = makeAuth(fake);
        proxy = createSecureProxy({
            auth,
            upstream: upstream.url,
            path: '/mcp',
            toolPolicy: true,
            identityHeaders: true,
            publicPaths: ['/health'],
            jit: { whoami: { type: 'identity_inspection', actions: ['read'] } },
            vaultConnections: { github: 'conn_gh_prod' },
            log: () => {},
        });
        proxyBase = await listen(proxy);

        extAuthz = createExtAuthzServer({
            auth,
            toolPolicy: true,
            identityHeaders: true,
            publicPaths: ['/healthz'],
            jit: { whoami: { type: 'identity_inspection', actions: ['read'] } },
            vaultConnections: { github: 'conn_gh_prod' },
            log: () => {},
        });
        extBase = await listen(extAuthz);
    });

    after(() => {
        proxy.close();
        extAuthz.close();
        upstream.close();
    });

    test('proxy enforces JIT on tools/call and injects Vault token + trace headers upstream when granted', async () => {
        const tp = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
        const plainToken = makeToken({ sub: 'alice' });

        // 1. Denied without JIT details
        const deniedRes = await fetch(`${proxyBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${plainToken}` },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(deniedRes.status, 200);
        assert.ok(deniedRes.headers.get('insufficient-authorization-details'));
        const deniedBody = await rpcBody(deniedRes);
        assert.equal(deniedBody.result.isError, true);
        assert.equal(deniedBody.result._meta.error, 'insufficient_authorization_details');

        // 2. Entries in the access token itself are a standing consent, not an approval: denied in the same way.
        const withDetails = makeToken({
            sub: 'agent_agt_42',
            is_agent: true,
            client_id: 'agt_42',
            jit: true,
            authorization_details: [{ type: 'identity_inspection', actions: ['read'] }],
        });
        const standing = await fetch(`${proxyBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${withDetails}` },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.ok(standing.headers.get('insufficient-authorization-details'));
        assert.equal((await rpcBody(standing)).result._meta.error, 'insufficient_authorization_details');

        // 3. Allowed with the JIT token of an approval: injects X-LumoAuth-Vault-Github-Token, X-LumoAuth-Trace-Id, X-LumoAuth-Is-Jit
        const jitToken = makeJitToken({ permissions: { authorization_details: [{ type: 'identity_inspection', actions: ['read'] }] } });
        const okRes = await fetch(`${proxyBase}/mcp`, {
            method: 'POST',
            headers: {
                ...HEADERS,
                'mcp-protocol-version': '2025-11-25',
                authorization: `Bearer ${withDetails}`,
                'x-lumoauth-jit-token': jitToken,
                traceparent: tp,
            },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(okRes.status, 200);
        assert.equal((await rpcBody(okRes)).result.isError, undefined);
        const lastUpstream = upstream.seen.at(-1).headers;
        assert.equal(lastUpstream['x-lumoauth-subject'], 'agent_agt_42');
        assert.equal(lastUpstream['x-lumoauth-trace-id'], '4bf92f3577b34da6a3ce929d0e0e4736');
        assert.equal(lastUpstream['x-lumoauth-is-jit'], 'true');
        assert.match(lastUpstream['x-lumoauth-vault-github-token'], /^vault_tok_conn_gh_prod_/);
        assert.equal(lastUpstream.traceparent, tp);
    });

    test('the JIT token that LumoAuth issues is accepted in X-LumoAuth-Jit-Token, and never passed on', async () => {
        const agent = `Bearer ${makeToken({ sub: 'agent_agt_42', is_agent: true, client_id: 'agt_42' })}`;
        const jitToken = makeJitToken({ permissions: { authorization_details: [{ type: 'identity_inspection', actions: ['read'] }] } });
        const call = (base, headers) =>
            fetch(`${base}/mcp`, {
                method: 'POST',
                headers: { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: agent, ...headers },
                body: JSON.stringify(callTool('whoami')),
            });

        const proxied = await call(proxyBase, { 'x-lumoauth-jit-token': jitToken });
        assert.equal(proxied.status, 200);
        assert.equal((await rpcBody(proxied)).result.isError, undefined);
        const seen = upstream.seen.at(-1).headers;
        assert.equal(seen['x-lumoauth-is-jit'], 'true');
        assert.equal(seen['x-lumoauth-jit-token'], undefined);

        const checked = await call(extBase, { 'x-lumoauth-jit-token': jitToken });
        assert.equal(checked.status, 200);
        assert.equal(checked.headers.get('x-lumoauth-is-jit'), 'true');
        assert.ok(checked.headers.get('x-envoy-auth-headers-to-remove').split(',').includes('x-lumoauth-jit-token'));

        // Another agent cannot use it.
        const other = `Bearer ${makeToken({ sub: 'agent_agt_7', is_agent: true, client_id: 'agt_7' })}`;
        const refused = await call(extBase, { authorization: other, 'x-lumoauth-jit-token': jitToken });
        assert.equal(refused.status, 403);
        assert.ok(refused.headers.get('insufficient-authorization-details'));
    });

    test('Envoy ext_authz server handles health, discovery, 401 challenge, toolPolicy, JIT, and upstream headers', async () => {
        // 1. Public health check
        assert.equal((await fetch(`${extBase}/healthz`)).status, 200);

        // 2. Discovery document
        const disc = await fetch(`${extBase}/.well-known/oauth-protected-resource/mcp`);
        assert.equal(disc.status, 200);
        assert.equal((await disc.json()).resource, RESOURCE);

        // 3. Unauthenticated -> 401 challenge
        const unauth = await fetch(`${extBase}/mcp`, { method: 'POST' });
        assert.equal(unauth.status, 401);
        assert.match(unauth.headers.get('www-authenticate'), /resource_metadata=/);

        // 4. Denied by ToolPolicy -> 403 with X-LumoAuth-Denied-Tool
        const plainToken = makeToken({ sub: 'alice' });
        const deniedPolicy = await fetch(`${extBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, authorization: `Bearer ${plainToken}` },
            body: JSON.stringify(callTool('export')),
        });
        assert.equal(deniedPolicy.status, 403);
        assert.equal(deniedPolicy.headers.get('x-lumoauth-denied-tool'), 'export');

        // 5. Denied by JIT -> 403 with Insufficient-Authorization-Details
        const deniedJit = await fetch(`${extBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, authorization: `Bearer ${plainToken}` },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(deniedJit.status, 403);
        // One object, the shape that LumoAuth and POST /jit/request use.
        const hint = { type: 'identity_inspection', actions: ['read'] };
        assert.deepEqual(JSON.parse(Buffer.from(deniedJit.headers.get('insufficient-authorization-details'), 'base64').toString()), hint);
        assert.deepEqual((await deniedJit.json()).result._meta.authorization_details_hint, hint);
        assert.match(deniedJit.headers.get('www-authenticate'), /insufficient_authorization_details/);

        // 6. Allowed -> 200 OK with X-LumoAuth-* and Vault headers for Envoy upstream injection
        const tp = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
        const agentToken = makeToken({
            sub: 'agent_agt_42',
            is_agent: true,
            client_id: 'agt_42',
            // A standing consent in the access token: it is no approval.
            authorization_details: [{ type: 'identity_inspection', actions: ['read'] }],
        });
        const standing = await fetch(`${extBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, authorization: `Bearer ${agentToken}` },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(standing.status, 403);
        assert.ok(standing.headers.get('insufficient-authorization-details'));
        const jitToken = makeJitToken({ permissions: { authorization_details: [{ type: 'identity_inspection', actions: ['read'] }] } });
        const allowed = await fetch(`${extBase}/mcp`, {
            method: 'POST',
            headers: {
                ...HEADERS,
                authorization: `Bearer ${agentToken}`,
                'x-lumoauth-jit-token': jitToken,
                traceparent: tp,
                'x-envoy-original-path': '/mcp',
            },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(allowed.status, 200);
        assert.equal(allowed.headers.get('x-lumoauth-subject'), 'agent_agt_42');
        assert.equal(allowed.headers.get('x-lumoauth-trace-id'), '4bf92f3577b34da6a3ce929d0e0e4736');
        assert.equal(allowed.headers.get('x-lumoauth-is-jit'), 'true');
        assert.match(allowed.headers.get('x-lumoauth-vault-github-token'), /^vault_tok_conn_gh_prod_/);
        // Envoy replaces a header that the answer sets: the client's own
        // traceparent is passed on as it is, so the answer sets none.
        assert.equal(allowed.headers.get('traceparent'), null);

        // 7. A client without a trace: the upstream receives the trace that the check service started.
        const untraced = await fetch(`${extBase}/mcp`, {
            method: 'POST',
            headers: { ...HEADERS, authorization: `Bearer ${agentToken}`, 'x-lumoauth-jit-token': jitToken },
            body: JSON.stringify(callTool('whoami')),
        });
        assert.equal(untraced.status, 200);
        const started = /^00-([0-9a-f]{32})-[0-9a-f]{16}-01$/.exec(untraced.headers.get('traceparent'));
        assert.ok(started);
        assert.equal(untraced.headers.get('x-lumoauth-trace-id'), started[1]);
    });
});

describe('Envoy ext_authz mode: client X-LumoAuth-* headers never reach the upstream', () => {
    const fake = fakeLumoAuth({ allowedTools: new Set(['whoami']) });
    const forged = {
        'x-lumoauth-subject': 'mallory',
        'x-lumoauth-subject-type': 'user',
        'x-lumoauth-agent-id': 'agt_forged',
        'x-lumoauth-actor': 'agent_agt_forged',
        'x-lumoauth-client-id': 'forged-client',
        'x-lumoauth-scopes': 'admin:*',
        'x-lumoauth-trace-id': 'ffffffffffffffffffffffffffffffff',
        'x-lumoauth-is-jit': 'true',
        'x-lumoauth-vault-github-token': 'forged-vault-token',
        'x-lumoauth-vault-other-token': 'forged-other-token',
        'x-lumoauth-jit-token': 'not-a-jwt',
    };
    let upstream;
    let servers = [];

    before(async () => {
        upstream = await startUpstream({ json: true });
    });
    after(() => {
        for (const server of servers) server.close();
        upstream.close();
    });

    async function checkService(options = {}) {
        const server = createExtAuthzServer({
            auth: makeAuth(fake),
            identityHeaders: true,
            publicPaths: ['/healthz'],
            vaultConnections: { github: 'conn_gh_prod' },
            log: () => {},
            ...options,
        });
        servers.push(server);
        return listen(server);
    }

    /**
     * What Envoy does with the answer of the check service: deny on any
     * status but 200; else set the headers of `allowed_upstream_headers`
     * (prefix `x-lumoauth-`, `traceparent`), remove those named in
     * `x-envoy-auth-headers-to-remove`, and pass every other header on.
     */
    async function throughEnvoy(checkBase, path, headers, body) {
        const check = await fetch(`${checkBase}${path}`, { method: 'POST', headers, body });
        if (check.status !== 200) return check;
        const forwarded = new Headers(headers);
        check.headers.forEach((value, name) => {
            if (name.startsWith('x-lumoauth-') || name === 'traceparent') forwarded.set(name, value);
        });
        for (const name of (check.headers.get('x-envoy-auth-headers-to-remove') ?? '').split(',')) {
            if (name.trim()) forwarded.delete(name.trim());
        }
        forwarded.delete('authorization');
        forwarded.delete('dpop');
        return fetch(`${new URL(upstream.url).origin}${path}`, { method: 'POST', headers: forwarded, body });
    }

    const lumoHeaders = (headers) => Object.fromEntries(Object.entries(headers).filter(([name]) => name.startsWith('x-lumoauth-')));

    test('a user: only the values of the check service arrive', async () => {
        const base = await checkService();
        const headers = { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${makeToken({ sub: 'alice' })}`, ...forged };
        const response = await throughEnvoy(base, '/mcp', headers, JSON.stringify(listTools));
        assert.equal(response.status, 200);
        const seen = lumoHeaders(upstream.seen.at(-1).headers);
        assert.deepEqual(Object.keys(seen).sort(), [
            'x-lumoauth-client-id',
            'x-lumoauth-scopes',
            'x-lumoauth-subject',
            'x-lumoauth-subject-type',
            // The trace that the check service started for this request, never the client's value.
            'x-lumoauth-trace-id',
            'x-lumoauth-vault-github-token',
        ]);
        assert.notEqual(seen['x-lumoauth-trace-id'], forged['x-lumoauth-trace-id']);
        assert.match(seen['x-lumoauth-trace-id'], /^[0-9a-f]{32}$/);
        assert.equal(seen['x-lumoauth-subject'], 'alice');
        assert.equal(seen['x-lumoauth-scopes'], 'mcp:read');
        assert.match(seen['x-lumoauth-vault-github-token'], /^vault_tok_conn_gh_prod_/);
    });

    test('an agent acting for a user: actor and agent id come from the token', async () => {
        const base = await checkService({ vaultConnections: undefined });
        const token = makeToken({ sub: 'agent_agt_real', is_agent: true, act: { sub: 'agent_agt_outer' } });
        const headers = { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${token}`, ...forged };
        assert.equal((await throughEnvoy(base, '/mcp', headers, JSON.stringify(listTools))).status, 200);
        const seen = lumoHeaders(upstream.seen.at(-1).headers);
        assert.equal(seen['x-lumoauth-agent-id'], 'agt_real');
        assert.equal(seen['x-lumoauth-actor'], 'agent_agt_outer');
        assert.equal(seen['x-lumoauth-is-jit'], undefined);
        assert.equal(seen['x-lumoauth-vault-github-token'], undefined);
        assert.equal(seen['x-lumoauth-jit-token'], undefined);
    });

    test('identity headers off: no X-LumoAuth-* header arrives at all', async () => {
        const base = await checkService({ identityHeaders: false, vaultConnections: undefined });
        const headers = { ...HEADERS, 'mcp-protocol-version': '2025-11-25', authorization: `Bearer ${makeToken()}`, ...forged };
        assert.equal((await throughEnvoy(base, '/mcp', headers, JSON.stringify(listTools))).status, 200);
        assert.deepEqual(lumoHeaders(upstream.seen.at(-1).headers), {});
    });

    test('public paths and discovery answers also remove them', async () => {
        const base = await checkService();
        for (const path of ['/healthz', '/.well-known/oauth-protected-resource/mcp']) {
            const check = await fetch(`${base}${path}`, { headers: forged });
            assert.equal(check.status, 200, path);
            const removed = check.headers.get('x-envoy-auth-headers-to-remove').split(',');
            for (const name of Object.keys(forged)) assert.ok(removed.includes(name), `${path}: ${name}`);
        }
    });

    test('a refusal sets no identity header', async () => {
        const base = await checkService();
        const check = await fetch(`${base}/mcp`, { method: 'POST', headers: { ...HEADERS, ...forged } });
        assert.equal(check.status, 401);
        assert.equal(check.headers.get('x-lumoauth-subject'), null);
    });
});

describe('Envoy ext_authz mode: the path and DPoP htu behind a gateway', () => {
    const servers = [];
    after(() => {
        for (const server of servers) server.close();
    });

    async function checkService(authOptions = {}) {
        const fake = fakeLumoAuth();
        const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fake.fetch, env: {}, ...authOptions });
        const server = createExtAuthzServer({ auth, publicPaths: ['/healthz'], log: () => {} });
        servers.push(server);
        return listen(server);
    }

    // What Envoy sends: the client's method and path, its Host, Authorization and DPoP.
    function check(base, { path = '/mcp', signedUrl, headers = {} } = {}) {
        const signer = DpopProofSigner.generate();
        const token = makeToken({ sub: 'agent_agt_42', is_agent: true, cnf: { jkt: signer.thumbprint } });
        return fetch(`${base}${path}`, {
            method: 'POST',
            headers: {
                ...HEADERS,
                authorization: `DPoP ${token}`,
                dpop: signer.createProof({ method: 'POST', url: signedUrl, accessToken: token }),
                ...headers,
            },
            body: JSON.stringify(listTools),
        });
    }

    test('Envoy at the Resource URI: the proof for the public URL is accepted', async () => {
        const base = await checkService();
        assert.equal((await check(base, { signedUrl: RESOURCE })).status, 200);
        const other = await check(base, { signedUrl: 'https://mcp.example.com/other' });
        assert.equal(other.status, 401);
        assert.match(other.headers.get('www-authenticate'), /invalid_dpop_proof/);
    });

    test('a proxy in front removes a prefix: --public-url makes the htu the public URL', async () => {
        const signedUrl = 'https://gw.example.com/invoices/mcp';
        const plain = await checkService();
        assert.equal((await check(plain, { signedUrl })).status, 401);
        const configured = await checkService({ requestUrl: publicRequestUrl('https://gw.example.com/invoices/') });
        assert.equal((await check(configured, { signedUrl })).status, 200);
    });

    test('headers that a client can send never choose the path (no way around the token check)', async () => {
        const base = await checkService();
        for (const name of ['x-envoy-original-path', 'x-forwarded-uri']) {
            const response = await fetch(`${base}/mcp`, { method: 'POST', headers: { ...HEADERS, [name]: '/healthz' } });
            assert.equal(response.status, 401, name);
        }
        assert.equal((await fetch(`${base}/healthz`)).status, 200);
    });

    test('--public-url must be an absolute http(s) URL without a query', () => {
        assert.throws(() => publicRequestUrl('/invoices'), /absolute URL/);
        assert.throws(() => publicRequestUrl('https://gw.example.com/invoices?x=1'), /without a query/);
        assert.equal(publicRequestUrl('https://gw.example.com/invoices')({ url: '/mcp?x=1' }), 'https://gw.example.com/invoices/mcp');
    });
});
