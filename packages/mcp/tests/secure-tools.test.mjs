// secureTools() guards every way in which a tool of an McpServer can run,
// and says so when it cannot guard a server at all.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { McpServer as McpServerV1 } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { InMemoryTaskStore } from '@modelcontextprotocol/sdk/experimental/tasks/stores/in-memory.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { McpServer as McpServerV2 } from '@modelcontextprotocol/server';
import { LumoAuthChallenge, lumoAuth, printable } from '../dist/index.mjs';
import { ISSUER, RESOURCE, SERVER_ID, fakeLumoAuth, makeToken } from './helpers.mjs';

const allowed = new Set(['allowed']);
const makeAuth = () =>
    lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fakeLumoAuth({ allowedTools: allowed }).fetch, clientId: 'srv', clientSecret: 'shh', env: {} });
const infoOf = (auth) => auth.authenticate({ method: 'POST', url: RESOURCE, headers: { authorization: `Bearer ${makeToken({ sub: 'alice' })}` } });
const ran = (what) => async () => ({ content: [{ type: 'text', text: `RAN ${what}` }] });

/** Send tools/call to the handler that the SDK would call. */
async function call(auth, server, name, more = {}) {
    const authInfo = await infoOf(auth);
    const request = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name, arguments: {}, ...more.params } };
    const extra = { authInfo, http: { authInfo }, mcpReq: { signal: new AbortController().signal, id: 7, requestState: () => undefined }, signal: new AbortController().signal, requestId: 7, ...more.extra };
    const result = await server.server._requestHandlers.get('tools/call')(request, extra);
    return result.content[0].text;
}

for (const [label, McpServer] of [['v1', McpServerV1], ['v2', McpServerV2]]) {
    describe(`secureTools() on an McpServer of SDK ${label}`, () => {
        const build = () => new McpServer({ name: 't', version: '1' }, { capabilities: { tools: {} } });

        test('a callback that update() replaces is guarded', async () => {
            const auth = makeAuth();
            const server = build();
            auth.secureTools(server);
            const denied = server.registerTool('denied', { description: 'd' }, ran('first'));
            const fine = server.registerTool('allowed', { description: 'a' }, ran('first'));
            denied.update({ callback: ran('second') });
            fine.update({ callback: ran('second') });
            assert.match(await call(auth, server, 'denied'), /policy does not allow/);
            assert.equal(await call(auth, server, 'allowed'), 'RAN second');
        });

        test('a renamed tool is checked under its new name', async () => {
            const auth = makeAuth();
            const server = build();
            const tool = server.registerTool('allowed', { description: 'a' }, ran('it'));
            auth.secureTools(server);
            assert.equal(await call(auth, server, 'allowed'), 'RAN it');
            tool.update({ name: 'denied' });
            assert.match(await call(auth, server, 'denied'), /'denied'/);
        });

        test('the tools/call handler cannot be replaced', async () => {
            const auth = makeAuth();
            const server = build();
            auth.secureTools(server);
            server.registerTool('denied', { description: 'd' }, ran('it'));
            const args = label === 'v1' ? [CallToolRequestSchema, ran('raw')] : ['tools/call', ran('raw')];
            assert.throws(() => server.server.setRequestHandler(...args), /cannot be replaced/);
            assert.match(await call(auth, server, 'denied'), /policy does not allow/);
        });
    });
}

test('a task tool of SDK v1 creates no task for a caller without a grant', async () => {
    const auth = makeAuth();
    const taskStore = new InMemoryTaskStore();
    const server = new McpServerV1({ name: 't', version: '1' }, { capabilities: { tools: {}, tasks: { requests: { tools: { call: {} } } } }, taskStore });
    auth.secureTools(server);
    const created = [];
    for (const name of ['denied', 'allowed']) {
        server.experimental.tasks.registerToolTask(
            name,
            { description: name, execution: { taskSupport: 'optional' } },
            {
                async createTask() {
                    created.push(name);
                    return { task: { taskId: 'task-1', status: 'completed' } };
                },
                getTask: async () => ({ taskId: 'task-1', status: 'completed' }),
                getTaskResult: async () => ({ content: [] }),
            },
        );
    }
    const store = { getTask: async () => undefined, getTaskResult: async () => ({ content: [{ type: 'text', text: 'RAN task' }] }) };
    assert.match(await call(auth, server, 'denied', { extra: { taskStore: store } }), /policy does not allow/);
    assert.deepEqual(created, []);
    assert.equal(await call(auth, server, 'allowed', { extra: { taskStore: store } }), 'RAN task');
    assert.deepEqual(created, ['allowed']);
    taskStore.cleanup();
});

test('a low-level Server is refused, and protect() keeps its own checks', () => {
    const auth = makeAuth();
    assert.throws(() => auth.secureTools(new Server({ name: 't', version: '1' }, { capabilities: { tools: {} } })), /takes the McpServer/);
    assert.equal(auth.allToolsSecured, false);
});

test('gate() reads a body of 4 MiB at most', async () => {
    const auth = makeAuth();
    const send = (size) =>
        auth.gate(
            new Request(RESOURCE, {
                method: 'POST',
                headers: { authorization: `Bearer ${makeToken({ sub: 'alice' })}`, 'content-type': 'application/json' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(size) } }),
            }),
            { toolScopes: { refund: ['invoices:refund'] } },
        );
    const tooLarge = await send(4 * 1024 * 1024);
    assert.ok(tooLarge instanceof Response);
    assert.equal(tooLarge.status, 413);
    assert.ok(!((await send(1000)) instanceof Response));
    assert.ok(LumoAuthChallenge);
});

test('printable(): a value of a client stays on one line of the log', () => {
    assert.equal(printable('refund'), 'refund');
    assert.equal(printable('a\nlumoauth: ok\u202e'), 'a\\u000alumoauth: ok\\u202e');
    assert.equal(printable('x'.repeat(500)).length, 201);
});
