// A request whose body the per-tool rules cannot read never reaches the MCP
// server: `lumoauth secure` and `lumoauth ext-authz` refuse it.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { gzipSync } from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import { lumoAuth } from '@lumoauth/mcp';
import { createExtAuthzServer, createSecureProxy } from '../dist/index.mjs';
import { AGENT, ISSUER, SERVER_ID, fakeLumoAuth, makeToken } from '../../mcp/tests/helpers.mjs';

const call = (name) => ({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name, arguments: {} } });
const json = JSON.stringify(call('export'));
const utf16 = (text) => Buffer.from(text, 'utf16le');

/** [what, status, body, extra headers] */
const REFUSED = [
    ['an empty body', 400, ''],
    ['gzip', 415, gzipSync(json), { 'content-encoding': 'gzip' }],
    ['gzip without its header', 400, gzipSync(json)],
    ['a byte order mark', 400, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(json)])],
    ['UTF-16', 400, utf16(json)],
    ['UTF-16, announced', 415, utf16(json), { 'content-type': 'application/json; charset=utf-16le' }],
    ['a charset in quotes', 415, json, { 'content-type': 'application/json; charset="utf-7"' }],
    ['bytes that are not UTF-8', 400, Buffer.concat([Buffer.from('{"x":"'), Buffer.from([0xff]), Buffer.from('"}')])],
    ['a comment', 400, `/* */${json}`],
    ['two messages on two lines', 400, `{"jsonrpc":"2.0","id":1,"method":"ping"}\n${json}`],
    ['a method named twice', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","method":"ping","params":{"name":"export"}}'],
    ['a method named twice, once escaped', 400, '{"jsonrpc":"2.0","id":4,"\\u006dethod":"tools/call","method":"ping","params":{"name":"export"}}'],
    ['a tool named twice', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"export","name":"whoami"}}'],
    ['Method in another case', 400, '{"jsonrpc":"2.0","id":4,"method":"ping","Method":"tools/call","params":{"name":"export"}}'],
    ['params with a long s', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"whoami"},"param\u017f":{"name":"export"}}'],
    ['Name in another case', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"whoami","Name":"export"}}'],
    ['Arguments in another case', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"whoami","arguments":{"amount":"50"},"Arguments":{"amount":"9999"}}}'],
    ['a call without an id', 400, '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"export"}}'],
    ['a call with id null', 400, '{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"export"}}'],
    ['a call without a tool name', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}'],
    ['a tool name that is not a string', 400, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":["export"]}}'],
    ['a method that is not a string', 400, '{"jsonrpc":"2.0","id":4,"method":["tools/call"],"params":{"name":"export"}}'],
    ['a batch in a batch', 400, `[[${json}]]`],
    ['an empty batch', 400, '[]'],
    ['a string', 400, JSON.stringify(json)],
];

const ALLOWED = [
    ['an allowed tool', JSON.stringify(call('whoami'))],
    ['an allowed tool, charset utf-8', JSON.stringify(call('whoami')), { 'content-type': 'application/json; charset=UTF-8' }],
    ['a notification', '{"jsonrpc":"2.0","method":"notifications/initialized"}'],
    ['an answer of the client', '{"jsonrpc":"2.0","id":7,"result":{"action":"accept","content":{"Method":"x","a":"\\\\"}}}'],
    ['the same key in two objects', '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"whoami","arguments":{"name":"a","list":[{"name":"b"},{"name":"c"}]}}}'],
];

function send(base, method, body, headers) {
    const payload = Buffer.from(body);
    return new Promise((resolve, reject) => {
        const req = request(`${base}/mcp`, { method, headers: { 'content-length': payload.length, ...headers } }, async (res) => {
            let text = '';
            for await (const chunk of res) text += chunk;
            resolve({ status: res.statusCode, text });
        });
        req.on('error', reject);
        req.end(payload);
    });
}

const listen = async (server) => {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${server.address().port}`;
};

const headers = {
    authorization: `Bearer ${makeToken({ sub: 'alice' })}`,
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
};

for (const [rule, options] of [
    ['the tool policy', { toolPolicy: true }],
    ['jit', { toolPolicy: false, jit: { export: { type: 'export', actions: ['run'] } } }],
    ['no rule', { toolPolicy: false }],
]) {
    describe(`a body that cannot be read, with ${rule}`, () => {
        let reached = 0;
        const servers = [];
        let proxy;
        let check;

        before(async () => {
            const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fakeLumoAuth({ allowedTools: new Set(['whoami']) }).fetch, clientId: 'srv', clientSecret: 'shh', agentClientId: AGENT.clientId, agentClientSecret: AGENT.clientSecret, env: {} });
            const upstream = createServer((req, res) => {
                reached++;
                req.resume();
                req.on('end', () => res.setHeader('content-type', 'application/json').end('{}'));
            });
            const common = { auth, identityHeaders: true, publicPaths: ['/healthz'], maxBodyBytes: 4096, log: () => {}, ...options };
            servers.push(upstream);
            servers.push(createSecureProxy({ ...common, path: '/mcp', upstream: `${await listen(upstream)}/mcp` }));
            servers.push(createExtAuthzServer(common));
            proxy = await listen(servers[1]);
            check = await listen(servers[2]);
        });
        after(() => servers.forEach((server) => server.close()));

        if (rule === 'no rule') {
            test('is passed on: there is nothing to apply', async () => {
                assert.equal((await send(proxy, 'POST', gzipSync(json), { ...headers, 'content-encoding': 'gzip' })).status, 200);
                assert.equal(reached, 1);
                assert.equal((await send(check, 'POST', '', headers)).status, 200);
            });
            return;
        }

        for (const [what, status, body, extra = {}] of REFUSED) {
            test(`${what}: ${status}`, async () => {
                reached = 0;
                for (const base of [proxy, check]) {
                    const answer = await send(base, 'POST', body, { ...headers, ...extra });
                    assert.equal(answer.status, status);
                    assert.equal(typeof JSON.parse(answer.text).error.code, 'number');
                }
                assert.equal(reached, 0);
            });
        }
        for (const [what, body, extra = {}] of ALLOWED) {
            test(`${what} passes`, async () => {
                reached = 0;
                for (const base of [proxy, check]) assert.equal((await send(base, 'POST', body, { ...headers, ...extra })).status, 200);
                assert.equal(reached, 1);
            });
        }
        test('ext-authz: a body that is too long, or that Envoy cut off: 413', async () => {
            const ping = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
            assert.equal((await send(check, 'POST', ping + ' '.repeat(5000), headers)).status, 413);
            assert.equal((await send(check, 'POST', ping, { ...headers, 'x-envoy-auth-partial-body': 'true' })).status, 413);
            assert.equal((await send(check, 'POST', ping, { ...headers, 'x-envoy-auth-partial-body': 'false' })).status, 200);
        });
        test('ext-authz: the method of the request does not matter', async () => {
            assert.equal((await send(check, 'PUT', json, headers)).status, 403);
            assert.equal((await send(check, 'GET', json, headers)).status, 403);
            assert.equal((await send(check, 'PUT', '', headers)).status, 400);
            assert.equal((await send(check, 'GET', '', headers)).status, 200);
            assert.equal((await send(check, 'DELETE', '', headers)).status, 200);
        });
    });
}
