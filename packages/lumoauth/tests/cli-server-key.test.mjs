// The real `lumoauth` binary with a server key, against a fake LumoAuth
// served over HTTP: `check`, the start-up summary of `secure`, the flags.
import { guardedEnv } from '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { KEY_REQUIRED_MESSAGE, toolDefinitionHash } from '@lumoauth/mcp';
import { JWKS, SERVER_ID } from '../../mcp/tests/helpers.mjs';
import { REVIEW_URL, SEED, SERVER_KEY, fakeRuntime, kidOf } from '../../mcp/tests/runtime-helpers.mjs';
import { startFakeUpstream, tool } from './fake-upstream.mjs';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const run = promisify(execFile);
const SECRET = SERVER_KEY.slice(5);
const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

/** Run the binary; resolves with the exit code and both outputs, also when it fails. */
async function cli(args, env = {}) {
    try {
        const { stdout, stderr } = await run(process.execPath, [CLI, ...args], { env: guardedEnv({ PATH: process.env.PATH, ...env }) });
        return { code: 0, stdout, stderr };
    } catch (error) {
        return { code: error.code, stdout: error.stdout ?? '', stderr: error.stderr ?? '' };
    }
}

describe('lumoauth binary with a server key', () => {
    let lumo;
    let issuer;
    let fake;
    let upstream;
    const registration = { resource: 'http://127.0.0.1:18767/mcp', scopes_supported: ['mcp:read'] };
    const exportTool = tool('export', 'Export everything');

    before(async () => {
        upstream = await startFakeUpstream({ tools: [exportTool, tool('wipe', 'Delete all invoices')], answers: 'json' });
        lumo = createServer((req, res) => {
            const chunks = [];
            req.on('data', (chunk) => chunks.push(chunk));
            req.on('end', () => {
                const reply = (status, document, headers = {}) => {
                    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
                    res.end(JSON.stringify(document));
                };
                const documents = {
                    [`/orgs/acme/api/v1/.well-known/oauth-protected-resource/mcp/${SERVER_ID}`]: { ...registration, authorization_servers: [issuer] },
                    '/orgs/acme/api/v1/.well-known/openid-configuration': {
                        issuer,
                        jwks_uri: `${issuer}/.well-known/jwks.json`,
                        code_challenge_methods_supported: ['S256'],
                    },
                    '/orgs/acme/api/v1/.well-known/jwks.json': JWKS,
                };
                if (documents[req.url]) return reply(200, documents[req.url]);
                const answer = fake.handle(req.method, `${issuer.replace('/orgs/acme/api/v1', '')}${req.url}`, req.headers, Buffer.concat(chunks).toString('utf8'));
                if (answer) return reply(answer.status, answer.body, answer.headers);
                return reply(404, { error: 'not_found' });
            });
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        issuer = `http://127.0.0.1:${lumo.address().port}/orgs/acme/api/v1`;
        fake = fakeRuntime({
            issuer,
            baselineAt: '2026-01-01T00:00:00Z',
            tools: { export: { approved_hash: toolDefinitionHash(exportTool) }, wipe: {} },
        });
    });
    after(() => {
        lumo.close();
        upstream.close();
    });

    const base = () => ['--issuer', issuer, '--server', SERVER_ID];
    const withKey = { LUMOAUTH_MCP_SERVER_KEY: SERVER_KEY };

    test('check: the key is configured and accepted, with the pinning mode, the tool counts and the grants', async () => {
        const { code, stdout, stderr } = await cli(['check', ...base()], withKey);
        assert.equal(code, 0, stderr);
        assert.match(stdout, new RegExp(`server key\\s+configured \\(key id ${kidOf(SEED)}\\)`));
        assert.match(stdout, /key accepted\s+yes/);
        assert.match(stdout, /server status\s+active/);
        assert.match(stdout, /stop checks\s+on: LumoAuth confirms a token every 5 s for a state-changing tool call, every 60 s for other requests/);
        assert.match(stdout, /tool pinning\s+enforce: a new or changed tool is withheld until it is approved/);
        assert.match(stdout, /tools\s+1 approved, 1 withheld/);
        assert.match(stdout, /per-tool grants\s+off/);
        assert.ok(stdout.includes(REVIEW_URL));
        assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET), 'the key is never printed');
    });

    test('check: per-tool grants on, and the mode record', async () => {
        fake.state.policyEnabled = true;
        fake.state.pinningMode = 'record';
        try {
            const { code, stdout } = await cli(['check', ...base()], withKey);
            assert.equal(code, 0);
            assert.match(stdout, /tool pinning\s+record: a new or changed tool is reported, and stays available/);
            assert.match(stdout, /tools\s+1 approved, 1 not approved/);
            assert.match(stdout, /per-tool grants\s+on/);
        } finally {
            fake.state.policyEnabled = false;
            fake.state.pinningMode = 'enforce';
        }
    });

    test('check: a key that LumoAuth refuses gives exit code 1 and says where the key is', async () => {
        fake.state.keyRefused = true;
        try {
            const { code, stdout, stderr } = await cli(['check', ...base()], withKey);
            assert.equal(code, 1);
            assert.match(stdout, /key accepted\s+NO: LumoAuth does not accept the key \(key id [0-9a-f]{16}\)/);
            assert.match(stdout, /"Server key"/);
            assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET));
        } finally {
            fake.state.keyRefused = false;
        }
    });

    test('check: LumoAuth refuses the times of the assertion: its sentence about the clock is shown as it is', async () => {
        fake.state.clockRefused = true;
        try {
            const { code, stdout, stderr } = await cli(['check', ...base()], withKey);
            assert.equal(code, 1);
            assert.match(
                stdout,
                /key accepted\s+NO: LumoAuth does not accept the assertion of the key \(key id [0-9a-f]{16}\): The assertion is not valid yet: check the clock of the MCP server \(iat is 240 seconds ahead\)\./,
            );
            assert.ok(!/Copy the current key/.test(stdout), 'the key is not the problem');
            assert.ok(!stdout.includes(SECRET) && !stderr.includes(SECRET));
        } finally {
            fake.state.clockRefused = false;
        }
    });

    test('flags: --jit-amount names a tool and two arguments; --no-outcome-reports is in the help', async () => {
        for (const bad of ['refund', 'refund=amount', 'refund=amount,currency,more']) {
            const { code, stderr } = await cli(['secure', '--upstream', upstream.url, '--jit-amount', bad, ...base()], withKey);
            assert.equal(code, 1, bad);
            assert.match(stderr, /--jit-amount must be <tool>=<amountArg>,<currencyArg>, for example refund=amount,currency/);
        }
        const help = (await cli(['--help'])).stdout;
        assert.match(help, /--jit-amount <tool=amountArg,currencyArg>/);
        assert.match(help, /--no-outcome-reports/);
        assert.match(help, /LUMOAUTH_MCP_REPORT_OUTCOMES=0/);
        assert.match(help, /Arguments, results\s+and error messages are never sent/);
    });

    test('check: a server that is switched off gives exit code 1', async () => {
        fake.state.status = 'suspended';
        try {
            const { code, stdout } = await cli(['check', ...base()], withKey);
            assert.equal(code, 1);
            assert.match(stdout, /server status\s+suspended: every request is refused/);
        } finally {
            fake.state.status = 'active';
        }
    });

    test('check: no key, and a registration that needs one: exit code 1 with the next step', async () => {
        const none = await cli(['check', ...base()]);
        assert.equal(none.code, 0);
        assert.match(none.stdout, /server key\s+not configured: no stop checks and no tool pinning \(set LUMOAUTH_MCP_SERVER_KEY\)/);
        registration.lumoauth_server_key_required = true;
        try {
            const { code, stdout } = await cli(['check', ...base()]);
            assert.equal(code, 1);
            assert.match(stdout, /server key\s+NOT CONFIGURED, and the registration needs one/);
            assert.ok(stdout.includes(KEY_REQUIRED_MESSAGE));
        } finally {
            delete registration.lumoauth_server_key_required;
        }
    });

    test('a key of the wrong shape stops the start with a message that does not repeat it', async () => {
        const wrong = 'lmsk_this-is-not-a-key-but-it-is-a-secret';
        for (const command of [['check'], ['secure', '--upstream', upstream.url]]) {
            const { code, stderr, stdout } = await cli([...command, ...base()], { LUMOAUTH_MCP_SERVER_KEY: wrong });
            assert.equal(code, 1);
            assert.match(stderr, /LUMOAUTH_MCP_SERVER_KEY is not a server key/);
            assert.match(stderr, /"Server key"/);
            assert.ok(!stderr.includes(wrong.slice(5)) && !stdout.includes(wrong.slice(5)));
        }
    });

    test('there is no --server-key flag, and the help says why', async () => {
        const { code, stderr } = await cli(['secure', '--upstream', upstream.url, '--server-key', SERVER_KEY, ...base()]);
        assert.equal(code, 1);
        assert.match(stderr, /there is no --server-key flag, because a flag shows in the process list\. Set LUMOAUTH_MCP_SERVER_KEY/);
        assert.ok(!stderr.includes(SECRET));
        const help = (await cli(['--help'])).stdout;
        assert.match(help, /LUMOAUTH_MCP_SERVER_KEY/);
        assert.match(help, /read from the\s+environment only/);
        assert.match(help, /--outage-grace <seconds>/);
        assert.match(help, /--no-stop-checks/);
        assert.ok(!/^\s+--server-key/m.test(help));
    });

    test('flags: --outage-grace must be a number of seconds', async () => {
        const { code, stderr } = await cli(['secure', '--upstream', upstream.url, '--outage-grace', 'soon', ...base()], withKey);
        assert.equal(code, 1);
        assert.match(stderr, /--outage-grace must be a number of seconds, 0 or more, got 'soon'/);
    });

    test('the version of the binary is the version of the package', async () => {
        assert.equal((await cli(['--version'])).stdout.trim(), manifest.version);
        assert.equal(manifest.dependencies['@lumoauth/mcp'], `^${manifest.version}`);
        // The release workflow looks for exactly this line.
        const source = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8');
        assert.ok(source.includes(`const VERSION = '${manifest.version}';`));
    });

    test('secure: with the key and no other flag, one summary line; the tool list is read at start-up without a token', async () => {
        const seenBefore = upstream.seen.length;
        const child = spawn(
            process.execPath,
            [
                CLI,
                'secure',
                ...base(),
                ...['--port', '18767', '--host', '127.0.0.1', '--upstream', upstream.url, '--no-stop-checks', '--outage-grace', '10'],
                // The flags of this release are accepted.
                ...['--jit', 'wipe=destructive_action', '--jit-amount', 'wipe=amount,currency', '--no-outcome-reports'],
            ],
            { stdio: ['ignore', 'ignore', 'pipe'], env: guardedEnv({ PATH: process.env.PATH, ...withKey }) },
        );
        try {
            let stderr = '';
            await new Promise((resolve, reject) => {
                child.stderr.on('data', (chunk) => {
                    stderr += chunk;
                    if (/LumoAuth: server .*\n/.test(stderr)) resolve();
                });
                child.once('exit', (code) => reject(new Error(`exited ${code}: ${stderr}`)));
            });
            const summary = stderr.split('\n').filter((line) => line.startsWith('LumoAuth: server'));
            assert.deepEqual(summary, [
                `LumoAuth: server ${SERVER_ID} active; stop checks OFF; tool pinning enforce (1 approved, 1 withheld); per-tool grants off`,
            ]);
            assert.match(stderr, /lumoauth: Stop checks are off/);
            assert.match(stderr, /lumoauth: The tool 'wipe' is withheld: its definition is new\./);
            assert.ok(!stderr.includes(SECRET));
            const own = upstream.seen.slice(seenBefore);
            assert.deepEqual(own.map((entry) => entry.body?.method ?? entry.method), ['initialize', 'notifications/initialized', 'tools/list', 'DELETE']);
            for (const entry of own) assert.equal(entry.headers.authorization, undefined);
            assert.deepEqual(fake.calls.tools.at(-1).client, { name: 'lumoauth', version: manifest.version });
            assert.equal((await fetch('http://127.0.0.1:18767/mcp', { method: 'POST', body: '{}' })).status, 401);
        } finally {
            child.kill('SIGTERM');
        }
    });
});
