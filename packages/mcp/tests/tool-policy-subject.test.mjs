// Whom the per-tool policy asks about when an agent acts for someone else.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lumoAuth } from '../dist/index.mjs';
import { ISSUER, RESOURCE, SERVER_ID, fakeLumoAuth, makeToken } from './helpers.mjs';

const DELEGATED = { sub: 'user-1', act: { sub: 'agent_agt_9', act: { sub: 'agent_agt_7' } } };

async function ask(claims, options = {}, allow = () => true) {
    const fake = fakeLumoAuth({ allowedTools: new Set(['refund']) });
    const asked = [];
    const fetch = async (input, init) => {
        if (String(input?.url ?? input).endsWith('/tools/authorize')) {
            const { subject } = JSON.parse(init.body);
            asked.push(`${subject.type} ${subject.id}`);
            if (!allow(subject)) return Response.json({ allowed: false }, { status: 403 });
        }
        return fake.fetch(input, init);
    };
    const auth = lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, clientId: 'srv', clientSecret: 'shh', fetch, env: {}, ...options });
    const info = await auth.authenticate({ method: 'POST', url: new URL(RESOURCE).pathname, headers: { authorization: `Bearer ${makeToken(claims)}` } });
    return { allowed: await auth.toolPolicy().isAllowed(info.extra.caller, 'refund'), asked };
}

test('a delegated call is about the agent that acts now', async () => {
    assert.deepEqual(await ask(DELEGATED), { allowed: true, asked: ['agent agent_agt_9'] });
    assert.deepEqual(await ask(DELEGATED, { delegatedCalls: 'agent' }), { allowed: true, asked: ['agent agent_agt_9'] });
});

test('an agent without the grant is refused, whatever the person may do', async () => {
    const result = await ask(DELEGATED, {}, (subject) => subject.type === 'user');
    assert.deepEqual(result, { allowed: false, asked: ['agent agent_agt_9'] });
});

test("'both' needs the grant of each, 'subject' asks about the person", async () => {
    const both = { delegatedCalls: 'both' };
    // The person first and the agent last: LumoAuth counts a use when it
    // allows the agent's question, so that question comes when the rest is settled.
    assert.deepEqual(await ask(DELEGATED, both), { allowed: true, asked: ['user user-1', 'agent agent_agt_9'] });
    assert.equal((await ask(DELEGATED, both, (s) => s.type === 'agent')).allowed, false);
    assert.equal((await ask(DELEGATED, both, (s) => s.type === 'user')).allowed, false);
    assert.deepEqual((await ask(DELEGATED, { delegatedCalls: 'subject' })).asked, ['user user-1']);
});

test('without an acting agent, the question is about the caller', async () => {
    assert.deepEqual((await ask({ sub: 'user-1' })).asked, ['user user-1']);
    assert.deepEqual((await ask({ sub: 'agent_agt_9', is_agent: true })).asked, ['agent agent_agt_9']);
    assert.deepEqual((await ask({ sub: 'user-1', act: { sub: 'client_abc' } })).asked, ['user user-1']);
});

test('an unknown mode is a configuration error', async () => {
    await assert.rejects(ask(DELEGATED, { delegatedCalls: 'user' }), /delegatedCalls/);
});
