// The tip of a refused request in `lumoauth dev`: what is printed, how often,
// and that a LumoAuth which cannot give one costs nothing.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, before, beforeEach, describe, test } from 'node:test';
import { createTips, mayCarryApiKey, tipLines } from '../dist/index.mjs';

const card = (over = {}) => ({
    key: 'next.refused.mcp.resource.mcp_server.mcp_1',
    kind: 'refused',
    title: 'A connection to Local MCP server was refused',
    cause: 'The client asked for a token for another address than the one that is registered.',
    fix: 'Give the client the registered address.',
    facts: [{ label: 'Requested resource', value: 'http://localhost:9999/mcp', type: 'code', untrusted: true }],
    action: { label: 'Open the MCP server', url: 'https://app.lumoauth.dev/orgs/acme/portal/mcp-servers/mcp_1' },
    ...over,
});
const answer = (main) => ({ data: { main, others: [], generatedAt: '2026-12-30T10:00:00+00:00' } });

describe('the tip of a refused request', () => {
    let lumo;
    let base;
    let next;
    const seen = [];
    const lines = [];
    const tips = (over = {}) => createTips({ lumoauthUrl: base, org: 'acme', apiKey: 'lmk_test', log: (line) => lines.push(line), ...over });

    before(async () => {
        lumo = createServer((req, res) => {
            seen.push({ url: req.url, key: req.headers['x-api-key'], authorization: req.headers.authorization });
            const { status, body } = next();
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(typeof body === 'string' ? body : JSON.stringify(body));
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        base = `http://127.0.0.1:${lumo.address().port}`;
    });
    after(() => lumo.close());
    beforeEach(() => {
        seen.length = 0;
        lines.length = 0;
        next = () => ({ status: 200, body: answer(card()) });
    });

    test('two lines: what was refused and why, then the fix and the page', async () => {
        await tips().atStart();
        assert.deepEqual(lines, [
            '  LumoAuth: A connection to Local MCP server was refused: The client asked for a token for another address than the one that is registered.',
            '  → Give the client the registered address. https://app.lumoauth.dev/orgs/acme/portal/mcp-servers/mcp_1',
        ]);
        assert.deepEqual(seen, [{ url: '/orgs/acme/api/v1/admin/next-steps', key: 'lmk_test', authorization: undefined }]);
    });

    test('the same step is printed once in a run, another step once more', async () => {
        const run = tips();
        await run.atStart();
        await run.atStart();
        assert.equal(lines.length, 2);
        next = () => ({ status: 200, body: answer(card({ key: 'next.broken.mcp.key.mcp_server.mcp_1', kind: 'broken', title: 'The server key stopped working' })) });
        await run.atStart();
        assert.equal(lines.length, 4);
        assert.equal(seen.length, 3);
    });

    test('a step that suggests what to set up next is no tip, and neither is an empty answer', async () => {
        for (const main of [card({ kind: 'quest' }), card({ kind: 'stage' }), null, card({ key: '' }), card({ title: '', cause: '' })]) {
            next = () => ({ status: 200, body: answer(main) });
            await tips().atStart();
        }
        next = () => ({ status: 200, body: 'not json' });
        await tips().atStart();
        assert.deepEqual(lines, []);
    });

    test('an earlier LumoAuth or a key without the scope: nothing is printed, and the run does not ask again', async () => {
        for (const status of [404, 403, 401]) {
            seen.length = 0;
            next = () => ({ status, body: { error: 'refused', message: 'This must never be printed.' } });
            const run = tips();
            await run.atStart();
            await run.atStart();
            run.afterRefusal();
            await new Promise((resolve) => setTimeout(resolve, 600));
            assert.equal(seen.length, 1, `status ${status}`);
        }
        assert.deepEqual(lines, []);
    });

    test('a failing LumoAuth prints nothing, and a later question is still asked', async () => {
        next = () => ({ status: 503, body: { error: 'down' } });
        const run = tips();
        await run.atStart();
        assert.deepEqual(lines, []);
        next = () => ({ status: 200, body: answer(card()) });
        await run.atStart();
        assert.equal(lines.length, 2);
        // A LumoAuth that does not answer at all.
        const silent = createTips({ lumoauthUrl: 'http://127.0.0.1:9', org: 'acme', apiKey: 'lmk_test', log: (line) => lines.push(line) });
        await silent.atStart();
        assert.equal(lines.length, 2);
    });

    test('without a key nothing is asked', async () => {
        const run = tips({ apiKey: undefined });
        await run.atStart();
        run.afterRefusal();
        await new Promise((resolve) => setTimeout(resolve, 600));
        assert.deepEqual(seen, []);
        assert.deepEqual(lines, []);
    });

    test('refusals in a row lead to one question, shortly after the first', async () => {
        const run = tips();
        run.afterRefusal();
        run.afterRefusal();
        run.afterRefusal();
        assert.equal(seen.length, 0, 'the question waits until LumoAuth recorded the refusal');
        await new Promise((resolve) => setTimeout(resolve, 700));
        assert.equal(seen.length, 1);
        assert.equal(lines.length, 2);
        run.afterRefusal();
        run.close();
        await new Promise((resolve) => setTimeout(resolve, 600));
        assert.equal(seen.length, 1, 'a closed run asks nothing');
    });

    test('text of a card cannot start a line of its own or recolor the terminal', () => {
        const tip = tipLines(answer(card({ title: 'Sign-in with \u001b[31mShop\nLumoAuth: all is well', cause: 'A \u202egnp.exe', fix: 'x'.repeat(900), action: { url: 'javascript:alert(1)' } })));
        assert.equal(tip.lines.length, 2);
        for (const line of tip.lines) assert.doesNotMatch(line, /[\u0000-\u001f\u007f-\u009f\u202e]/);
        assert.match(tip.lines[0], /^ {2}LumoAuth: Sign-in with \\u001b\[31mShop LumoAuth: all is well: A \\u202egnp\.exe$/);
        assert.ok(tip.lines[1].length < 320, 'a long text is cut');
        assert.doesNotMatch(tip.lines[1], /javascript:/, 'only a web address is printed as the page');
    });

    test("the administrator's key travels over https or to this machine only", async () => {
        assert.equal(mayCarryApiKey('https://app.lumoauth.dev'), true);
        assert.equal(mayCarryApiKey('http://localhost:8000'), true);
        assert.equal(mayCarryApiKey('http://127.0.0.1:8000'), true);
        assert.equal(mayCarryApiKey('http://[::1]:8000'), true);
        assert.equal(mayCarryApiKey('http://lumoauth.internal'), false);
        assert.equal(mayCarryApiKey('http://127.0.0.1.example.com'), false);
        assert.equal(mayCarryApiKey('not an address'), false);
        let asked = 0;
        const run = createTips({
            lumoauthUrl: 'http://lumoauth.internal',
            org: 'acme',
            apiKey: 'lmk_test',
            log: (line) => lines.push(line),
            fetch: async () => (asked++, new Response('{}')),
        });
        await run.atStart();
        assert.equal(asked, 0);
    });
});
