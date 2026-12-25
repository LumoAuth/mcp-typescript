// The quick start of the README, run as it is written: the `server.mjs`
// block is taken from README.md and started against a fake LumoAuth that is
// served over HTTP. The portal guide and the docs quickstart show the same
// code, so a change that breaks this test breaks them too.
import { guardedEnv } from './network-guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { JWKS, SERVER_ID, makeToken } from './helpers.mjs';
import { SERVER_KEY, fakeRuntime } from './runtime-helpers.mjs';

const PACKAGE = fileURLToPath(new URL('..', import.meta.url));
const README = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
const HEADERS = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };

/** The first fenced `js` block of the README that starts with this line. */
function block(firstLine) {
    const start = README.indexOf(`\`\`\`js\n${firstLine}`);
    assert.notEqual(start, -1, `the README has a js block that starts with: ${firstLine}`);
    const from = start + '```js\n'.length;
    return README.slice(from, README.indexOf('\n```', from));
}

async function freePort() {
    const probe = createServer();
    await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
    const { port } = probe.address();
    await new Promise((resolve) => probe.close(resolve));
    return port;
}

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

describe('README quick start', () => {
    let lumo;
    let issuer;
    let fake;
    let child;
    let port;
    let output = '';

    before(async () => {
        port = await freePort();
        const resource = `http://localhost:${port}/mcp`;
        lumo = createServer((req, res) => {
            const chunks = [];
            req.on('data', (chunk) => chunks.push(chunk));
            req.on('end', () => {
                const reply = (status, document) => {
                    res.writeHead(status, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(document));
                };
                const documents = {
                    [`/orgs/acme/api/v1/.well-known/oauth-protected-resource/mcp/${SERVER_ID}`]: {
                        resource,
                        authorization_servers: [issuer],
                        scopes_supported: ['mcp:read'],
                    },
                    '/orgs/acme/api/v1/.well-known/openid-configuration': { issuer, jwks_uri: `${issuer}/.well-known/jwks.json` },
                    '/orgs/acme/api/v1/.well-known/jwks.json': JWKS,
                };
                if (documents[req.url]) return reply(200, documents[req.url]);
                const url = `${issuer.replace('/orgs/acme/api/v1', '')}${req.url}`;
                const answer = fake.handle(req.method, url, req.headers, Buffer.concat(chunks).toString('utf8'));
                if (!answer) return reply(404, { error: 'not_found' });
                if (req.url.endsWith('/runtime/tools') && answer.status === 200) {
                    // The rule of the quick start: read-only tools for everyone who can sign in.
                    for (const { definition } of JSON.parse(Buffer.concat(chunks).toString('utf8')).tools) {
                        if (definition.annotations?.readOnlyHint === true) {
                            Object.assign(fake.state.tools.get(definition.name), { effect: 'everyone', tier: 'read' });
                        }
                    }
                }
                return reply(answer.status, answer.body);
            });
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        const base = `http://127.0.0.1:${lumo.address().port}`;
        issuer = `${base}/orgs/acme/api/v1`;
        // A newly registered server: per-tool grants on, no tool known yet.
        fake = fakeRuntime({ issuer, policyEnabled: true, baselineAt: null, tools: {} });

        const code = block("import express from 'express';");
        assert.ok(code.includes('app.listen(3000);'));
        assert.ok(code.includes('auth.secureTools(server);'), 'the quick start secures the tools');
        child = spawn(process.execPath, ['--input-type=module', '-e', code.replace('app.listen(3000);', `app.listen(${port});`)], {
            cwd: PACKAGE,
            stdio: ['ignore', 'pipe', 'pipe'],
            env: guardedEnv({
                PATH: process.env.PATH,
                LUMOAUTH_URL: base,
                LUMOAUTH_ORG_ID: 'acme',
                LUMOAUTH_MCP_SERVER_ID: SERVER_ID,
                LUMOAUTH_MCP_SERVER_KEY: SERVER_KEY,
            }),
        });
        await new Promise((resolve, reject) => {
            const read = (chunk) => {
                output += chunk;
                if (output.includes('LumoAuth: server ')) resolve();
            };
            child.stdout.on('data', read);
            child.stderr.on('data', read);
            child.once('exit', (code) => reject(new Error(`the quick start exited with ${code}: ${output}`)));
        });
        // The summary is written by `await auth.ready()`, before the server listens.
        for (let i = 0; i < 50; i++) {
            try {
                await fetch(`http://localhost:${port}/mcp`, { method: 'POST' });
                break;
            } catch {
                await new Promise((resolve) => setTimeout(resolve, 100));
            }
        }
    });
    after(() => {
        child?.kill('SIGTERM');
        lumo?.close();
    });

    const post = (body, authorization) =>
        fetch(`http://localhost:${port}/mcp`, { method: 'POST', headers: { ...HEADERS, ...(authorization ? { authorization } : {}) }, body: JSON.stringify(body) });
    const token = () => `Bearer ${makeToken({ iss: issuer, aud: `http://localhost:${port}/mcp` })}`;

    test('the start-up line is the one that the README shows', () => {
        const line = `[lumoauth] LumoAuth: server ${SERVER_ID} active; stop checks on (5 s / 60 s); tool pinning enforce (no baseline yet: the first tool list becomes the baseline); per-tool grants on`;
        assert.ok(output.includes(line), output);
        assert.ok(README.includes(line), 'the README shows this line');
        assert.ok(!output.includes(SERVER_KEY.slice(5)), 'the key is not printed');
    });

    test('a call without a token gets the 401 of step 3', async () => {
        const response = await fetch(`http://localhost:${port}/mcp`, { method: 'POST' });
        assert.equal(response.status, 401);
        assert.equal(
            response.headers.get('www-authenticate'),
            `Bearer scope="mcp:read", resource_metadata="http://localhost:${port}/.well-known/oauth-protected-resource/mcp"`,
        );
    });

    test('a signed-in caller lists whoami and calls it, on the first run of a new server', async () => {
        const authorization = token();
        const list = await rpcBody(await post({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, authorization));
        assert.deepEqual(list.result.tools.map((tool) => tool.name), ['whoami']);
        const call = await rpcBody(await post({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'whoami', arguments: {} } }, authorization));
        assert.deepEqual(call.result.content, [{ type: 'text', text: 'user-123' }]);
        assert.equal(fake.calls.tools.length, 1, 'the tool list was reported once');
        assert.deepEqual(fake.calls.tools[0].client.name, '@lumoauth/mcp');
    });
});
