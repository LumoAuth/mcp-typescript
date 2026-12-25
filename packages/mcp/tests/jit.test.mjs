// The JIT token that LumoAuth issues for an approved request, in the
// X-LumoAuth-Jit-Token header: what is accepted and what is refused.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
    InsufficientAuthorizationDetailsError,
    JitTokenError,
    ToolAccessDeniedError,
    ensureJit,
    lumoAuth,
    verifyJitToken,
} from '../dist/index.mjs';
import { ISSUER, SERVER_ID, fakeLumoAuth, forgeJitToken, makeJitToken, makeToken } from './helpers.mjs';
import { JwksCache } from '@lumoauth/agent';

const WIRE = { type: 'payment_initiation', actions: ['wire'] };
const agentToken = (claims = {}) => makeToken({ sub: 'agent_agt_42', is_agent: true, client_id: 'agt_42', ...claims });
const delegatedToken = (claims = {}) => makeToken({ sub: 'user-123', act: { sub: 'agent_agt_42' }, ...claims });
const delegatedJit = (claims = {}, permissions = {}) =>
    makeJitToken({ sub: 'user-123', permissions: { act: { sub: 'agent_agt_42' }, ...permissions }, ...claims });

function makeAuth(extra = {}) {
    const { fetch } = fakeLumoAuth();
    return lumoAuth({ issuer: ISSUER, orgId: 'acme', serverId: SERVER_ID, fetch, env: {}, ...extra });
}

async function callerFor(accessToken, jitToken, auth = makeAuth()) {
    const headers = { authorization: `Bearer ${accessToken}` };
    if (jitToken !== undefined) headers['x-lumoauth-jit-token'] = jitToken;
    return (await auth.authenticate({ method: 'POST', url: '/mcp', headers })).extra.caller;
}

test('an agent on its own: the approval is accepted', async () => {
    const caller = await callerFor(agentToken(), makeJitToken());
    assert.equal(caller.isJit, true);
    assert.deepEqual(caller.authorizationDetails, [WIRE]);
    assert.equal(caller.jitTokenError, undefined);
});

test('an agent acting for a user: the approval is accepted', async () => {
    const caller = await callerFor(delegatedToken(), delegatedJit());
    assert.equal(caller.isJit, true);
    assert.deepEqual(caller.authorizationDetails, [WIRE]);
});

test('typ JWT in any case; aud as a list', async () => {
    const caller = await callerFor(agentToken(), makeJitToken({ aud: ['acme', 'other'] }, { typ: 'jwt' }));
    assert.equal(caller.isJit, true);
});

test('the organization is read from the issuer when no orgId is configured', async () => {
    const auth = makeAuth({ orgId: undefined });
    assert.equal((await callerFor(agentToken(), makeJitToken(), auth)).isJit, true);
});

const refusals = [
    ['typ at+jwt (an access token is not an approval)', () => makeJitToken({}, { typ: 'at+jwt' }), /typ must be JWT/],
    ['no typ', () => makeJitToken({}, { typ: undefined }), /typ must be JWT/],
    ['alg HS256', () => makeJitToken({}, { alg: 'HS256' }), /alg "HS256" is not allowed/],
    ['alg none', () => makeJitToken({}, { alg: 'none' }), /alg "none" is not allowed/],
    ['no kid', () => makeJitToken({}, { kid: undefined }), /no kid/],
    ['unknown kid', () => makeJitToken({}, { kid: 'k9' }), /no signing key/],
    ['another key', () => forgeJitToken(), /signature is invalid/],
    ['another issuer', () => makeJitToken({ iss: 'https://app.lumoauth.dev/orgs/other/api/v1' }), /another issuer/],
    ['aud is the MCP resource', () => makeJitToken({ aud: 'https://mcp.example.com/mcp' }), /another organization/],
    ['aud is another organization', () => makeJitToken({ aud: 'other' }), /another organization/],
    ['jit missing', () => makeJitToken({ jit: undefined }), /not a JIT token/],
    ['jit "true" as a string', () => makeJitToken({ jit: 'true' }), /not a JIT token/],
    ['expired', () => makeJitToken({ exp: Math.floor(Date.now() / 1000) - 120 }), /expired/],
    ['nbf in the future', () => makeJitToken({ nbf: Math.floor(Date.now() / 1000) + 600 }), /not valid yet \(nbf\)/],
    ['iat in the future', () => makeJitToken({ iat: Math.floor(Date.now() / 1000) + 600 }), /not valid yet \(iat\)/],
    ['no permissions', () => makeJitToken({ permissions: null }), /has no permissions/],
    ['no agent_id', () => makeJitToken({ permissions: { agent_id: undefined } }), /names no agent/],
    ['nothing approved', () => makeJitToken({ permissions: { authorization_details: [] } }), /approves nothing/],
    ['another agent', () => makeJitToken({ sub: 'agent_agt_7', permissions: { agent_id: 'agt_7' } }), /another caller/],
    ['same sub, another agent named', () => makeJitToken({ permissions: { agent_id: 'agt_7' } }), /another caller/],
    ['not a JWT', () => 'abc.def', /not a JWT/],
];

for (const [name, make, reason] of refusals) {
    test(`refused: ${name}`, async () => {
        const caller = await callerFor(agentToken(), make());
        assert.equal(caller.isJit, false);
        assert.deepEqual(caller.authorizationDetails, []);
        assert.match(caller.jitTokenError, reason);
    });
}

test('refused: an agent approval used while acting for a user, and the reverse', async () => {
    const ownApprovalInDelegatedCall = await callerFor(delegatedToken(), makeJitToken());
    assert.match(ownApprovalInDelegatedCall.jitTokenError, /another caller/);
    const delegatedApprovalAlone = await callerFor(agentToken(), delegatedJit());
    assert.match(delegatedApprovalAlone.jitTokenError, /another caller/);
});

test('refused: the user holds the agent’s approval for them, without the agent', async () => {
    const caller = await callerFor(makeToken({ sub: 'user-123' }), delegatedJit());
    assert.match(caller.jitTokenError, /another caller/);
});

test('refused: the delegated approval names another acting agent', async () => {
    const caller = await callerFor(delegatedToken(), delegatedJit({}, { act: { sub: 'agent_agt_7' } }));
    assert.match(caller.jitTokenError, /another caller/);
});

test('refused: no organization known (custom issuer, no orgId)', async () => {
    const { fetch } = fakeLumoAuth();
    const issuer = 'https://auth.acme.com/api/v1';
    const token = makeToken({ sub: 'agent_agt_42', iss: issuer });
    const auth = lumoAuth({ issuer, serverId: SERVER_ID, fetch: async (url, init) => fetch(String(url).replace(issuer, ISSUER), init), env: {} });
    const caller = await callerFor(token, makeJitToken({ iss: issuer }), auth);
    assert.match(caller.jitTokenError, /LUMOAUTH_ORG_ID/);
});

test('verifyJitToken: the claims of an approval', async () => {
    const { fetch } = fakeLumoAuth();
    const verified = await verifyJitToken(makeJitToken(), { issuer: `${ISSUER}/`, orgId: 'acme', jwksCache: new JwksCache(fetch) });
    assert.deepEqual(verified.authorizationDetails, [WIRE]);
    assert.equal(verified.agentId, 'agt_42');
    assert.equal(verified.subject, 'agent_agt_42');
    assert.equal(verified.taskId, 'task_1');
    assert.equal(verified.requestId, 'jit_req_99');
    await assert.rejects(
        verifyJitToken(makeJitToken({ jit: false }), { issuer: ISSUER, orgId: 'acme', jwksCache: new JwksCache(fetch) }),
        (error) => error instanceof JitTokenError && error.code === 'invalid_jit_token',
    );
});

test('ensureJit: an approval for another record is refused with the hint', async () => {
    const approval = makeJitToken({ permissions: { authorization_details: [{ ...WIRE, identifier: 'INV-1' }] } });
    const caller = await callerFor(agentToken(), approval);
    assert.throws(() => ensureJit(caller, 'wire', { ...WIRE, identifier: 'INV-2' }), InsufficientAuthorizationDetailsError);

    const refused = await callerFor(agentToken(), makeJitToken({ aud: 'other' }));
    assert.throws(
        () => ensureJit(refused, 'wire', WIRE),
        (error) =>
            error instanceof InsufficientAuthorizationDetailsError &&
            /X-LumoAuth-Jit-Token header was not accepted: the JIT token is for another organization/.test(error.message),
    );
});

test('ensureJit outside secureTools() and guard(): refused at once, also for a caller with the approval, because nothing could confirm it', async () => {
    const approval = makeJitToken({ permissions: { authorization_details: [{ ...WIRE, identifier: 'INV-1' }] } });
    const caller = await callerFor(agentToken(), approval);
    const notConfirmed = (error) =>
        error instanceof ToolAccessDeniedError && error.reason === 'approval_not_confirmed' && /LumoAuth did not confirm the approval/.test(error.message);
    // The refusal is thrown by the call itself, so a handler that does not await it cannot miss it.
    assert.throws(() => ensureJit(caller, 'wire', { ...WIRE, identifier: 'INV-1' }), notConfirmed);
    assert.throws(() => ensureJit({ authInfo: { extra: { caller } } }, 'wire', { ...WIRE, identifier: 'INV-1' }), notConfirmed);
});

test('the hint is one object, as LumoAuth and POST /jit/request use it', () => {
    const refund = { type: 'payment_initiation', actions: ['refund'], identifier: 'INV-1' };
    const error = new InsufficientAuthorizationDetailsError('refund', [refund]);
    assert.deepEqual(error.hint, refund);
    assert.deepEqual(error.toJSON().authorization_details_hint, refund);
    assert.deepEqual(JSON.parse(Buffer.from(error.headerValue, 'base64').toString('utf8')), refund);
    assert.match(error.message, /authorization_details_hint=\{"type":"payment_initiation","actions":\["refund"\],"identifier":"INV-1"\}$/);

    // Two missing: the hint is the first, every entry stays in requiredDetails.
    const two = new InsufficientAuthorizationDetailsError('refund', [refund, WIRE]);
    assert.deepEqual(two.toJSON().authorization_details_hint, refund);
    assert.deepEqual(two.requiredDetails, [refund, WIRE]);
    assert.match(two.message, /The hint is the first of 2 missing approvals\./);
});

test('no header: no approval, no error', async () => {
    const caller = await callerFor(agentToken(), undefined);
    assert.equal(caller.isJit, false);
    assert.equal(caller.jitTokenError, undefined);
});
