// Token Vault credentials: LumoAuth gives vault tokens to agents only, and
// only to the agent's full credential. The MCP server acts as an agent.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lumoAuth } from '../dist/index.mjs';
import { AGENT, ISSUER, SERVER_ID, fakeLumoAuth } from './helpers.mjs';

function makeAuth(fake, options = {}) {
    return lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch: fake.fetch, env: {}, ...options });
}

test("the MCP server's own client cannot fetch vault tokens: a clear error", () => {
    const auth = makeAuth(fakeLumoAuth(), { clientId: 'srv', clientSecret: 'shh' });
    assert.throws(() => auth.vault(), /agents only: set AGENT_CLIENT_ID and AGENT_CLIENT_SECRET.*per-tool policy only/);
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

test('the agent credentials come from AGENT_CLIENT_ID and AGENT_CLIENT_SECRET', async () => {
    const fake = fakeLumoAuth();
    const auth = makeAuth(fake, { env: { AGENT_CLIENT_ID: AGENT.clientId, AGENT_CLIENT_SECRET: AGENT.clientSecret } });
    assert.equal((await auth.vaultToken('conn_slack')).accessToken, 'vault_tok_conn_slack_1');
});

test('wrong agent credentials: the error names the agent variables', async () => {
    const auth = makeAuth(fakeLumoAuth(), { agentClientId: AGENT.clientId, agentClientSecret: 'wrong' });
    await assert.rejects(auth.vaultToken('conn_github'), /refused the agent credentials for Token Vault \(HTTP 401: invalid_client\).*AGENT_CLIENT_ID/);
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
