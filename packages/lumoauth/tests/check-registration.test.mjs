// `lumoauth check` reports whether an MCP client can register itself: the
// discovery document always names a registration endpoint, so the check asks
// the endpoint with an empty request (no credential, no redirect URI), which
// LumoAuth answers before anything is created.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { JWKS } from '../../mcp/tests/helpers.mjs';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const SERVER_ID = 'mcp_0123456789abcdef01234567';
const run = promisify(execFile);

// How the registration endpoint of each fake organization answers `{}`.
const REGISTRATION = {
    open: [400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris is required and must be an array' }],
    token: [401, { error: 'access_denied', error_description: 'Initial Access Token required' }],
    off: [403, { error: 'access_denied', error_description: 'Dynamic client registration is not enabled for this tenant.' }],
    broken: [500, { error: 'server_error' }],
};

describe('lumoauth check: dynamic registration', () => {
    let lumo;
    let origin;
    const probes = [];

    before(async () => {
        lumo = createServer((req, res) => {
            let body = '';
            req.on('data', (chunk) => { body += chunk; });
            req.on('end', () => {
                const match = /^\/orgs\/([a-z]+)\/api\/v1(\/.*)$/.exec(req.url ?? '');
                const [, org, rest] = match ?? [];
                const issuer = `${origin}/orgs/${org}/api/v1`;
                const reply = (status, document) => {
                    res.statusCode = status;
                    res.setHeader('Content-Type', 'application/json');
                    res.end(JSON.stringify(document));
                };
                if (rest === `/.well-known/oauth-protected-resource/mcp/${SERVER_ID}`) {
                    return reply(200, { resource: 'http://127.0.0.1:18766/mcp', authorization_servers: [issuer], scopes_supported: ['mcp:read'] });
                }
                if (rest === '/.well-known/openid-configuration') {
                    return reply(200, {
                        issuer,
                        jwks_uri: `${issuer}/.well-known/jwks.json`,
                        code_challenge_methods_supported: ['S256'],
                        ...(org === 'none' ? {} : { registration_endpoint: `${issuer}/connect/register` }),
                    });
                }
                if (rest === '/.well-known/jwks.json') return reply(200, JWKS);
                if (rest === '/connect/register' && req.method === 'POST' && REGISTRATION[org]) {
                    probes.push({ org, body, authorization: req.headers.authorization, apiKey: req.headers['x-api-key'] });
                    return reply(...REGISTRATION[org]);
                }
                return reply(404, { error: 'not_found' });
            });
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        origin = `http://127.0.0.1:${lumo.address().port}`;
    });
    after(() => lumo.close());

    const check = async (org) => {
        const { stdout } = await run(process.execPath, [CLI, 'check', '--issuer', `${origin}/orgs/${org}/api/v1`, '--server', SERVER_ID]);
        return stdout.split('\n').find((line) => line.includes('dynamic registration')) ?? '';
    };

    test('open registration (the endpoint asks for redirect URIs): yes', async () => {
        assert.match(await check('open'), /dynamic registration\s+yes$/);
    });

    test('an initial access token is needed: not by itself', async () => {
        assert.match(await check('token'), /dynamic registration\s+no: .*initial access token/);
    });

    test('switched off (403): no', async () => {
        assert.match(await check('off'), /dynamic registration\s+no: .*not enabled/);
    });

    test('another answer is reported as unknown; no endpoint is no', async () => {
        assert.match(await check('broken'), /dynamic registration\s+unknown \(HTTP 500 from http:\/\/127\.0\.0\.1:\d+\/orgs\/broken\/api\/v1\/connect\/register\)/);
        assert.match(await check('none'), /dynamic registration\s+no$/);
    });

    test('the probe is an empty JSON object without a credential, so it can never register a client', () => {
        assert.ok(probes.length >= 4);
        for (const probe of probes) {
            assert.equal(probe.body, '{}');
            assert.equal(probe.authorization, undefined);
            assert.equal(probe.apiKey, undefined);
        }
    });
});
