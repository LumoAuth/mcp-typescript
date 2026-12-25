// The server key (`LUMOAUTH_MCP_SERVER_KEY`) and the assertion that the
// package signs with it for every call to LumoAuth.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import { describe, test } from 'node:test';
import { ServerKey, authorizeToolCall, lumoAuth } from '../dist/index.mjs';
import { ISSUER, RESOURCE, SERVER_ID, fakeLumoAuth, makeToken } from './helpers.mjs';
import { SEED, SERVER_KEY, fakeRuntime, kidOf, readAssertion } from './runtime-helpers.mjs';

describe('server key', () => {
    test('the key id is the first 16 hex characters of the SHA-256 of the public key', () => {
        const key = ServerKey.parse(SERVER_KEY);
        assert.equal(key.kid, kidOf(SEED));
        assert.match(key.kid, /^[0-9a-f]{16}$/);
    });

    test('the assertion: header, claims and an Ed25519 signature that verifies', () => {
        const key = ServerKey.parse(SERVER_KEY);
        const now = 1_800_000_000;
        const assertion = key.assertion(SERVER_ID, ISSUER, now);
        const { header, claims, valid } = readAssertion(assertion);
        assert.equal(valid, true, 'the public key of the seed verifies the signature');
        assert.deepEqual(header, { alg: 'EdDSA', typ: 'lumoauth-mcp-server+jwt', kid: kidOf(SEED) });
        assert.equal(claims.iss, SERVER_ID);
        assert.equal(claims.sub, SERVER_ID);
        assert.equal(claims.aud, ISSUER);
        assert.equal(claims.iat, now);
        assert.equal(claims.exp, now + 60);
        assert.match(claims.jti, /^[0-9a-f]{32}$/);
        assert.deepEqual(Object.keys(claims).sort(), ['aud', 'exp', 'iat', 'iss', 'jti', 'sub']);
    });

    test('every call signs a new assertion: no assertion is used for two requests', () => {
        const key = ServerKey.parse(SERVER_KEY);
        const now = 1_800_000_000;
        const first = key.assertion(SERVER_ID, ISSUER, now);
        const second = key.assertion(SERVER_ID, ISSUER, now);
        assert.notEqual(second, first);
        assert.notEqual(readAssertion(second).claims.jti, readAssertion(first).claims.jti);
        for (const assertion of [first, second]) {
            const { claims, valid } = readAssertion(assertion);
            assert.equal(valid, true);
            assert.equal(claims.exp - claims.iat, 60, 'LumoAuth refuses an assertion that is valid for longer');
            assert.match(claims.jti, /^[A-Za-z0-9._~-]{16,128}$/);
        }
    });

    test('a key of the wrong shape is a configuration error that names where the key is, and never repeats the value', () => {
        const wrong = ['lmsk_short', `lmsx_${SEED.toString('base64url')}`, `${SERVER_KEY}A`, `lmsk_${SEED.toString('base64')}=`, ''];
        for (const text of wrong) {
            assert.throws(
                () => ServerKey.parse(text),
                (error) => {
                    assert.equal(error.name, 'LumoAuthConfigError');
                    assert.match(error.message, /LUMOAUTH_MCP_SERVER_KEY/);
                    assert.match(error.message, /Server key/);
                    if (text.length > 8) assert.ok(!error.message.includes(text.slice(5)), 'the value is not in the message');
                    return true;
                },
            );
        }
    });

    test('the key does not show when it is logged or serialized', () => {
        const key = ServerKey.parse(SERVER_KEY);
        const secret = SERVER_KEY.slice(5);
        for (const text of [JSON.stringify(key), JSON.stringify({ key }), inspect(key), inspect({ key }, { depth: 5 }), String(key)]) {
            assert.ok(!text.includes(secret), text);
            assert.ok(!text.includes(SEED.toString('hex')));
        }
    });

    test('lumoAuth(): the key comes from the option or from LUMOAUTH_MCP_SERVER_KEY, and is not kept as text', () => {
        const fake = fakeRuntime();
        const fromEnv = lumoAuth({ issuer: ISSUER, fetch: fake.fetch, env: { LUMOAUTH_MCP_SERVER_ID: SERVER_ID, LUMOAUTH_MCP_SERVER_KEY: SERVER_KEY } });
        const fromOption = lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: SERVER_KEY, fetch: fake.fetch, env: {} });
        for (const auth of [fromEnv, fromOption]) {
            assert.equal(auth.hasServerKey, true);
            assert.equal(auth.runtime.kid, kidOf(SEED));
            assert.ok(!inspect(auth, { depth: 6 }).includes(SERVER_KEY.slice(5)), 'the key text is not on the object');
        }
        assert.equal(lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, fetch: fakeLumoAuth().fetch, env: {} }).hasServerKey, false);
    });

    test('a key without a server id, and a wrong outage grace, are configuration errors', () => {
        assert.throws(
            () => lumoAuth({ issuer: ISSUER, resource: 'https://mcp.example.com/mcp', serverKey: SERVER_KEY, env: {} }),
            /LUMOAUTH_MCP_SERVER_KEY needs LUMOAUTH_MCP_SERVER_ID/,
        );
        assert.throws(
            () => lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: SERVER_KEY, env: { LUMOAUTH_MCP_OUTAGE_GRACE: 'soon' } }),
            /outage grace/,
        );
        assert.throws(() => lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: 'lmsk_nope', env: {} }), /LUMOAUTH_MCP_SERVER_KEY/);
    });

    test('every runtime call carries a fresh, valid assertion and never the key', async () => {
        const fake = fakeRuntime();
        const seen = [];
        const fetch = (input, init = {}) => {
            seen.push({ url: String(input), headers: new Headers(init.headers), body: init.body === undefined ? '' : String(init.body) });
            return fake.fetch(input, init);
        };
        const auth = lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: SERVER_KEY, fetch, env: {}, logger: () => {} });
        await auth.ready();
        assert.equal(fake.calls.config, 1);
        const runtimeCalls = seen.filter((call) => call.url.includes('/runtime/'));
        assert.equal(runtimeCalls.length, 1);
        assert.equal(readAssertion(runtimeCalls[0].headers.get('authorization').slice(7)).valid, true);
        for (const call of seen) {
            const sent = `${call.url} ${[...call.headers].join(' ')} ${call.body}`;
            assert.ok(!sent.includes(SERVER_KEY.slice(5)), 'the key is never sent');
        }
        auth.close();
    });

    test('two requests to LumoAuth in a row carry two assertions with different jti values, also when a request is tried again', async () => {
        const fake = fakeRuntime({ policyEnabled: true, tools: { refund: { effect: 'grant' } }, grants: ['user-123:refund'] });
        // No decision is kept, so each call asks LumoAuth.
        const auth = lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: SERVER_KEY, fetch: fake.fetch, env: {}, logger: () => {}, toolDecisionTtl: 0 });
        const info = await auth.authenticate({ method: 'POST', url: `${RESOURCE}`, headers: { authorization: `Bearer ${makeToken()}` } });
        for (let i = 0; i < 3; i++) {
            const decision = await authorizeToolCall({ auth, tool: 'refund', info, pin: 'name' });
            assert.equal(decision.allowed, true);
        }
        // The fake answers 401 assertion_used to a second request with the same assertion, as LumoAuth does.
        assert.equal(fake.calls.authorizeOne.length, 3);
        const jtis = fake.calls.runtime.map((call) => call.jti);
        assert.ok(jtis.length >= 5, 'config, token-status and three questions');
        assert.equal(new Set(jtis).size, jtis.length, 'every request has its own jti');

        // A request that failed is tried again with a new assertion.
        fake.state.down = true;
        await auth.runtime.loadConfig().catch(() => undefined);
        fake.state.down = false;
        await auth.runtime.loadConfig();
        const all = fake.calls.runtime.map((call) => call.jti);
        assert.equal(new Set(all).size, all.length);
        await auth.close();
    });

    test('LumoAuth refuses the times of an assertion: the log line shows its sentence about the clock', async () => {
        const fake = fakeRuntime();
        fake.state.clockRefused = true;
        const lines = [];
        const auth = lumoAuth({ issuer: ISSUER, serverId: SERVER_ID, serverKey: SERVER_KEY, fetch: fake.fetch, env: {}, logger: (level, message) => lines.push(`${level}: ${message}`) });
        await auth.ready();
        const line = lines.find((entry) => /clock/.test(entry));
        assert.ok(line, lines.join('\n'));
        assert.match(line, /The assertion is not valid yet: check the clock of the MCP server \(iat is 240 seconds ahead\)\./);
        assert.doesNotMatch(line, /Copy the key from/, 'the key is good, so the line does not send the developer to the key');
        await auth.close();
    });
});
