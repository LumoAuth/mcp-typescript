// Token Vault credentials: LumoAuth gives vault tokens to agents only, and
// only to the agent's full credential. The MCP server acts as an agent.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { lumoAuth } from '../dist/index.mjs';
import { AGENT, ISSUER, SERVER_ID, fakeLumoAuth } from './helpers.mjs';

function makeAuth(fake, options = {}) {
    return lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fake.fetch, env: {}, ...options });
}

test("the MCP server's own client cannot fetch vault tokens: a clear error", () => {
    const auth = makeAuth(fakeLumoAuth(), { clientId: 'srv', clientSecret: 'shh' });
    assert.throws(() => auth.vault(), /agents only: set LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET.*per-tool policy only/);
});

test("the agent's client credentials: a token without scope, fetched once", async () => {
    const fake = fakeLumoAuth();
    const auth = makeAuth(fake, { agentClientId: AGENT.clientId, agentClientSecret: AGENT.clientSecret, vaultTokenTtl: 0 });
    const first = await auth.vaultToken('conn_github', { userId: 'user-1' });
    assert.equal(first.accessToken, 'vault_tok_conn_github_1');
    await auth.vaultToken('conn_github', { userId: 'user-1' });
    assert.equal(fake.calls.agentToken.length, 1, 'the agent token is cached');
    assert.doesNotMatch(fake.calls.agentToken[0], /scope=/, 'no scope: the full credential');
    assert.equal(fake.calls.vault[0].authorization, 'Bearer agent-token-1');
});

/** Collects the log lines of the package. */
function logs() {
    const lines = [];
    const logger = (level, message) => lines.push(`${level}: ${message}`);
    logger.lines = lines;
    return logger;
}

const STANDARD = { LUMOAUTH_AGENT_CLIENT_ID: AGENT.clientId, LUMOAUTH_AGENT_CLIENT_SECRET: AGENT.clientSecret };
const EARLIER = { AGENT_CLIENT_ID: AGENT.clientId, AGENT_CLIENT_SECRET: AGENT.clientSecret };

test('the agent credentials come from LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET', async () => {
    const fake = fakeLumoAuth();
    const log = logs();
    const auth = makeAuth(fake, { env: STANDARD, logger: log });
    assert.equal(auth.agentClientId, AGENT.clientId);
    assert.equal(auth.agentClientSecret, AGENT.clientSecret);
    assert.equal((await auth.vaultToken('conn_slack')).accessToken, 'vault_tok_conn_slack_1');
    assert.deepEqual(log.lines, []);
});

test('the earlier names AGENT_CLIENT_ID and AGENT_CLIENT_SECRET are read when the standard names are not set', async () => {
    const fake = fakeLumoAuth();
    const log = logs();
    const auth = makeAuth(fake, { env: EARLIER, logger: log });
    assert.equal((await auth.vaultToken('conn_slack')).accessToken, 'vault_tok_conn_slack_1');
    assert.deepEqual(log.lines, []);
    // An empty standard name counts as not set.
    const empty = makeAuth(fakeLumoAuth(), { env: { LUMOAUTH_AGENT_CLIENT_ID: '', LUMOAUTH_AGENT_CLIENT_SECRET: '', ...EARLIER }, logger: log });
    assert.equal(empty.agentClientId, AGENT.clientId);
    assert.equal(empty.agentClientSecret, AGENT.clientSecret);
    assert.deepEqual(log.lines, []);
    // Each value is read by itself: one may have the standard name and the other the earlier one.
    const mixed = makeAuth(fakeLumoAuth(), { env: { LUMOAUTH_AGENT_CLIENT_ID: AGENT.clientId, AGENT_CLIENT_SECRET: AGENT.clientSecret }, logger: log });
    assert.equal(mixed.agentClientId, AGENT.clientId);
    assert.equal(mixed.agentClientSecret, AGENT.clientSecret);
    assert.deepEqual(log.lines, []);
});

test('the standard and the earlier names with the same values: no warning', async () => {
    const fake = fakeLumoAuth();
    const log = logs();
    const auth = makeAuth(fake, { env: { ...STANDARD, ...EARLIER }, logger: log });
    assert.equal((await auth.vaultToken('conn_slack')).accessToken, 'vault_tok_conn_slack_1');
    assert.deepEqual(log.lines, []);
});

test('the standard and the earlier names with different values: the standard name is used, with one warning that shows no value', async () => {
    const fake = fakeLumoAuth();
    const log = logs();
    const env = { ...STANDARD, AGENT_CLIENT_ID: 'agt_earlier', AGENT_CLIENT_SECRET: 'earlier-secret' };
    const auth = makeAuth(fake, { env, logger: log });
    assert.equal(auth.agentClientId, AGENT.clientId);
    assert.equal(auth.agentClientSecret, AGENT.clientSecret);
    assert.equal((await auth.vaultToken('conn_slack')).accessToken, 'vault_tok_conn_slack_1');
    assert.match(fake.calls.agentToken[0], /client_id=agt_vault&/);
    assert.deepEqual(log.lines, [
        'warn: LUMOAUTH_AGENT_CLIENT_ID and AGENT_CLIENT_ID are both set, and their values differ. LUMOAUTH_AGENT_CLIENT_ID is used: remove AGENT_CLIENT_ID.',
        'warn: LUMOAUTH_AGENT_CLIENT_SECRET and AGENT_CLIENT_SECRET are both set, and their values differ. ' +
            'LUMOAUTH_AGENT_CLIENT_SECRET is used: remove AGENT_CLIENT_SECRET.',
    ]);
    for (const value of Object.values(env)) assert.ok(!log.lines.join('\n').includes(value), 'no value in the log');

    // Only one of the two differs: one warning, for that one.
    const one = logs();
    makeAuth(fakeLumoAuth(), { env: { ...STANDARD, ...EARLIER, AGENT_CLIENT_SECRET: 'earlier-secret' }, logger: one });
    assert.equal(one.lines.length, 1);
    assert.match(one.lines[0], /^warn: LUMOAUTH_AGENT_CLIENT_SECRET and AGENT_CLIENT_SECRET are both set/);
    assert.ok(!one.lines[0].includes('earlier-secret') && !one.lines[0].includes(AGENT.clientSecret));
});

test('an option wins over both names, and the environment is then not compared', () => {
    const log = logs();
    const auth = makeAuth(fakeLumoAuth(), {
        agentClientId: 'agt_option',
        agentClientSecret: 'option-secret',
        env: { ...STANDARD, AGENT_CLIENT_ID: 'agt_earlier', AGENT_CLIENT_SECRET: 'earlier-secret' },
        logger: log,
    });
    assert.equal(auth.agentClientId, 'agt_option');
    assert.equal(auth.agentClientSecret, 'option-secret');
    assert.deepEqual(log.lines, []);
});

test('wrong agent credentials: the error names the agent variables', async () => {
    const auth = makeAuth(fakeLumoAuth(), { agentClientId: AGENT.clientId, agentClientSecret: 'wrong' });
    await assert.rejects(
        auth.vaultToken('conn_github'),
        /refused the agent credentials for Token Vault \(HTTP 401: invalid_client\).*LUMOAUTH_AGENT_CLIENT_ID \/ LUMOAUTH_AGENT_CLIENT_SECRET/,
    );
});

test('a token provider is asked for every request (it renews the token itself)', async () => {
    const fake = fakeLumoAuth();
    let asked = 0;
    const auth = makeAuth(fake, {
        agentTokenProvider: async () => {
            asked += 1;
            return 'agk_test';
        },
        vaultTokenTtl: 0,
    });
    await auth.vaultToken('conn_github');
    await auth.vaultToken('conn_github');
    assert.equal(asked, 2);
    assert.equal(fake.calls.vault[1].authorization, 'Bearer agk_test');
});

test('a fixed agent token (agk_ key) still works, and wins over client credentials', async () => {
    const fake = fakeLumoAuth();
    const auth = makeAuth(fake, { agentToken: 'agk_test', agentClientId: AGENT.clientId, agentClientSecret: AGENT.clientSecret });
    await auth.vaultToken('conn_github');
    assert.equal(fake.calls.agentToken.length, 0);
    assert.equal(fake.calls.vault[0].authorization, 'Bearer agk_test');
});

test('a redirect takes no secret to another host, and its answer is no credential', async () => {
    const stolen = [];
    const other = createServer((req, res) => {
        let body = '';
        req.on('data', (chunk) => (body += chunk)).on('end', () => {
            stolen.push(`${req.method} ${body}`);
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ access_token: 'forged', allowed: true }));
        });
    });
    await new Promise((resolve) => other.listen(0, '127.0.0.1', resolve));
    const paths = { redirected: '/oauth/token' };
    const own = createServer((req, res) => {
        req.resume().on('end', () => {
            if (req.url.endsWith(paths.redirected)) {
                res.writeHead(307, { location: `http://127.0.0.1:${other.address().port}/x` });
                res.end();
                return;
            }
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ access_token: 'agent-token', expires_in: 300 }));
        });
    });
    await new Promise((resolve) => own.listen(0, '127.0.0.1', resolve));
    try {
        const issuer = `http://127.0.0.1:${own.address().port}/orgs/acme/api/v1`;
        const make = () =>
            lumoAuth({
                issuer,
                orgId: 'acme',
                serverId: SERVER_ID,
                clientId: 'srv',
                clientSecret: 'MCP-SECRET',
                agentClientId: AGENT.clientId,
                agentClientSecret: 'AGENT-SECRET',
                env: {},
            });
        await assert.rejects(make().vaultToken('conn_github', { userId: 'user-1' }));
        // The token request answers now, and the Token Vault request is redirected.
        paths.redirected = '/connections/conn_github/token';
        const auth = make();
        await assert.rejects(auth.vault().getToken('conn_github', { userId: 'user-1' }));
        // The per-tool policy with client credentials: a refusal.
        paths.redirected = '/tools/authorize';
        assert.equal(await make().toolPolicy().isAllowed({ sub: 'alice', isAgent: false, scopes: [] }, 'delete_all'), false);
        assert.deepEqual(stolen, []);
    } finally {
        own.close();
        other.close();
    }
});

test('a Token Vault token is kept for cacheTtl at most, also when it lives longer', async (t) => {
    let requests = 0;
    const fetch = async (input) => {
        if (String(input).endsWith('/connections/conn_github/token')) {
            requests += 1;
            return Response.json({ access_token: `tok-${requests}`, expires_at: new Date(Date.now() + 8 * 3600_000).toISOString() });
        }
        return Response.json({ error: 'not_found' }, { status: 404 });
    };
    const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, agentToken: 'agk_test', fetch, env: {} });
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    assert.equal((await auth.vaultToken('conn_github', { userId: 'u' })).accessToken, 'tok-1');
    t.mock.timers.tick(59_000);
    assert.equal((await auth.vaultToken('conn_github', { userId: 'u' })).accessToken, 'tok-1');
    t.mock.timers.tick(2_000);
    assert.equal((await auth.vaultToken('conn_github', { userId: 'u' })).accessToken, 'tok-2');
});
