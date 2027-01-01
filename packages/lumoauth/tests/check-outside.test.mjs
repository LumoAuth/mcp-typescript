// `lumoauth check <url>` looks at an MCP server from the outside, as a
// client meets it. It needs no account: the tests run the binary without any
// LumoAuth setting, against a fake MCP server with its authorization server.
// The first path segment of an address chooses what the fake does wrong.
import '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const SERVER_KEY = 'lmsk_this_key_must_never_leave_the_machine_0123456789';
const API_KEY = 'lmk_this_key_must_never_leave_the_machine_0123456789';

describe('lumoauth check <url>: the outside checks', () => {
    let server;
    let origin;
    let deadOrigin;
    /** Every request that the fake received. */
    const seen = [];

    before(async () => {
        // An address where nothing listens.
        const gone = createServer();
        await new Promise((resolve) => gone.listen(0, '127.0.0.1', resolve));
        deadOrigin = `http://127.0.0.1:${gone.address().port}`;
        await new Promise((resolve) => gone.close(resolve));

        server = createServer((req, res) => {
            let body = '';
            req.on('data', (chunk) => { body += chunk; });
            req.on('end', () => {
                seen.push({ method: req.method, url: req.url, headers: req.headers, body });
                const reply = (status, document, headers = {}) => {
                    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
                    res.end(document === undefined ? '' : JSON.stringify(document));
                };
                const wellKnown = /^\/\.well-known\/(oauth-protected-resource|oauth-authorization-server)\/([a-z]+)\/(mcp|as)$/.exec(req.url ?? '');
                if (wellKnown && req.method === 'GET') {
                    const [, kind, profile] = wellKnown;
                    const issuer = profile === 'deadas' ? `${deadOrigin}/as` : `${origin}/${profile}/as`;
                    if (kind === 'oauth-protected-resource') {
                        if (profile === 'nometadata') return reply(404, { error: 'not_found' });
                        return reply(200, {
                            resource: profile === 'wrongresource' ? 'https://other.example/mcp' : `${origin}/${profile}/mcp`,
                            authorization_servers: profile === 'noissuer' ? [] : [issuer],
                            ...(profile === 'dpop' ? { dpop_bound_access_tokens_required: true } : {}),
                        });
                    }
                    return reply(200, {
                        issuer: profile === 'wrongissuer' ? `${origin}/someone-else` : issuer,
                        authorization_endpoint: `${issuer}/authorize`,
                        token_endpoint: `${issuer}/token`,
                        registration_endpoint: `${origin}/${profile}/register`,
                        code_challenge_methods_supported: profile === 'nopkce' ? [] : ['S256'],
                        authorization_response_iss_parameter_supported: profile !== 'noiss',
                        client_id_metadata_document_supported: profile !== 'nocimd',
                        resource_indicators_supported: true,
                        dpop_signing_alg_values_supported: ['ES256'],
                    });
                }
                const path = /^\/([a-z]+)\/(mcp|register)$/.exec(req.url ?? '');
                if (!path) return reply(404, { error: 'not_found' });
                const [, profile, what] = path;
                if (what === 'register') {
                    if (req.method !== 'POST') return reply(405);
                    return profile === 'dcropen' ? reply(400, { error: 'invalid_redirect_uri' }) : reply(403, { error: 'access_denied' });
                }
                if (req.method === 'DELETE') return reply(204);
                if (req.method !== 'POST') return reply(405);
                if (profile === 'redirect') return reply(307, undefined, { Location: 'https://elsewhere.example/mcp' });

                const message = JSON.parse(body || '{}');
                const authorization = req.headers.authorization;
                const tools = { jsonrpc: '2.0', id: message.id, result: { tools: [{ name: 'list_invoices', inputSchema: { type: 'object' } }] } };
                const challenge = profile === 'nochallenge'
                    ? {}
                    : { 'WWW-Authenticate': `${profile === 'dpop' ? 'DPoP' : 'Bearer'} scope="invoices:read", resource_metadata="${origin}/.well-known/oauth-protected-resource/${profile}/mcp"` };

                // A server on an earlier MCP revision that checks no token.
                if (profile === 'legacyopen') {
                    if (req.headers['mcp-protocol-version'] === '2026-07-28') {
                        return reply(400, { jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Bad Request: Unsupported protocol version: 2026-07-28 (supported versions: 2025-11-25, 2025-06-18)' } });
                    }
                    if (message.method === 'initialize') {
                        return reply(200, { jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'legacy', version: '1' } } }, { 'Mcp-Session-Id': 'session-1' });
                    }
                    if (message.method === 'notifications/initialized') return reply(202);
                    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
                    return res.end(`event: message\ndata: ${JSON.stringify(tools)}\n\n`);
                }
                if (profile === 'open') return reply(200, tools);
                if (!authorization) return reply(401, { error: 'invalid_token' }, challenge);
                const token = authorization.replace(/^(Bearer|DPoP) /, '');
                if (profile === 'anytoken') return reply(200, tools);
                if (profile === 'unsigned' && token.endsWith('.')) return reply(200, tools);
                if (profile === 'forged' && token.split('.').length === 3 && !token.endsWith('.')) return reply(200, tools);
                if (profile === 'badrequest') return reply(418, { error: 'teapot' });
                return reply(401, { error: 'invalid_token' }, { 'WWW-Authenticate': 'Bearer error="invalid_token"' });
            });
        });
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        origin = `http://127.0.0.1:${server.address().port}`;
    });
    after(() => server.close());

    /** Run the binary as a person with no LumoAuth setting at all. */
    const lumoauth = (args, extraEnv = {}) =>
        new Promise((resolve) => {
            const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('LUMOAUTH_')));
            execFile(process.execPath, [CLI, ...args], { env: { ...env, ...extraEnv } }, (error, stdout, stderr) => {
                resolve({ code: error ? error.code : 0, stdout, stderr });
            });
        });
    const report = async (profile, extraEnv) => {
        const result = await lumoauth(['check', `${origin}/${profile}/mcp`, '--json'], extraEnv);
        return { ...result, report: JSON.parse(result.stdout) };
    };
    const find = (result, id) => {
        const check = result.report.checks.find((item) => item.id === id);
        assert.ok(check, `check ${id} is missing: ${result.report.checks.map((item) => item.id).join(', ')}`);
        return check;
    };

    test('a server that checks everything passes, without an account', async () => {
        const result = await report('good');
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.report.ok, true);
        assert.equal(result.report.first_failure, null);
        assert.equal(result.report.summary.failed, 0);
        for (const id of [
            'address.reach', 'challenge.no_token', 'challenge.header', 'metadata.document', 'metadata.resource',
            'metadata.authorization_servers', 'as.metadata', 'as.issuer', 'as.endpoints', 'as.pkce', 'as.resource', 'as.iss',
            'registration.cimd', 'refusals.random', 'refusals.unsigned', 'refusals.forged',
        ]) {
            assert.equal(find(result, id).status, 'pass', id);
        }
        assert.equal(find(result, 'registration.dcr').status, 'info');
        assert.equal(find(result, 'dpop.required').status, 'info');
        assert.deepEqual(
            { issuer: result.report.server.issuer, dpop: result.report.server.requires_dpop, cimd: result.report.server.client_id_metadata_documents, dcr: result.report.server.dynamic_client_registration, pkce: result.report.server.pkce_s256 },
            { issuer: `${origin}/good/as`, dpop: 'no', cimd: 'yes', dcr: 'needs_token', pkce: 'yes' },
        );
    });

    test('the text form names each check, and where the checks with a token are', async () => {
        const result = await lumoauth(['check', `${origin}/good/mcp`]);
        assert.equal(result.code, 0, result.stderr);
        for (const line of [
            `MCP server ${origin}/good/mcp`, 'Without a token', '✓ A call without a token is refused', 'Protected resource metadata',
            'Authorization server', '✓ PKCE with S256 is offered', 'Calls that the server must refuse',
            '✓ A token signed with a foreign key is refused', '0 failed', `lumo mcp doctor ${origin}/good/mcp --interactive`,
        ]) {
            assert.ok(result.stdout.includes(line), `the text lacks "${line}":\n${result.stdout}`);
        }
        assert.doesNotMatch(result.stdout, /First problem/);
    });

    test('a server that answers without a token fails, with what to do', async () => {
        const result = await lumoauth(['check', `${origin}/open/mcp`]);
        assert.equal(result.code, 1);
        assert.match(result.stdout, /✗ A call without a token is refused/);
        assert.match(result.stdout, /First problem \(security\): A call without a token is refused\n {2}The server answered tools\/list without any token\./);
        assert.match(result.stdout, /\n {2}Fix: Check the token before the request reaches a tool\./);
        assert.match(result.stdout, /\n {2}See: MCP authorization; RFC 6750 §3/);
    });

    test('a server on an earlier MCP revision is asked with the handshake, and the session is ended', async () => {
        const start = seen.length;
        const result = await report('legacyopen');
        assert.equal(result.code, 1);
        assert.equal(find(result, 'challenge.no_token').status, 'fail');
        assert.equal(result.report.server.protocol_version, '2025-11-25');
        const mine = seen.slice(start);
        assert.deepEqual(mine.map((request) => request.method), ['POST', 'POST', 'POST', 'POST', 'DELETE']);
        assert.equal(mine[4].headers['mcp-session-id'], 'session-1');
    });

    test('each refusal is checked by itself', async () => {
        const any = await report('anytoken');
        assert.equal(any.code, 1);
        for (const id of ['refusals.random', 'refusals.unsigned', 'refusals.forged']) {
            assert.equal(find(any, id).status, 'fail', id);
            assert.equal(find(any, id).security, true);
        }
        assert.equal(any.report.first_failure.id, 'refusals.random');
        assert.equal(any.report.summary.security_failures, 3);

        const unsigned = await report('unsigned');
        assert.equal(find(unsigned, 'refusals.random').status, 'pass');
        assert.equal(find(unsigned, 'refusals.unsigned').status, 'fail');
        assert.match(find(unsigned, 'refusals.unsigned').fix, /never "none"/);
        assert.equal(find(unsigned, 'refusals.forged').status, 'pass');

        const forged = await report('forged');
        assert.equal(find(forged, 'refusals.unsigned').status, 'pass');
        assert.equal(find(forged, 'refusals.forged').status, 'fail');

        // Another status than 401 is a warning: the server did no work.
        const other = await report('badrequest');
        assert.equal(other.code, 0);
        assert.equal(find(other, 'refusals.random').status, 'warn');
        assert.match(find(other, 'refusals.random').detail, /HTTP 418 in place of 401/);
    });

    test('the tokens of the refusal checks are made up, and carry the right issuer and audience', async () => {
        const start = seen.length;
        await report('good');
        const sent = seen.slice(start).map((request) => request.headers.authorization).filter(Boolean);
        assert.equal(sent.length, 3);
        assert.match(sent[0], /^Bearer lumoauth-check-[0-9a-f]{32}$/);
        const claims = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
        const header = (token) => JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
        const unsigned = sent[1].slice('Bearer '.length);
        assert.equal(header(unsigned).alg, 'none');
        assert.equal(unsigned.split('.')[2], '');
        const forged = sent[2].slice('Bearer '.length);
        assert.equal(header(forged).alg, 'ES256');
        assert.equal(Buffer.from(forged.split('.')[2], 'base64url').length, 64);
        for (const token of [unsigned, forged]) {
            assert.equal(claims(token).iss, `${origin}/good/as`);
            assert.equal(claims(token).aud, `${origin}/good/mcp`);
            assert.equal(claims(token).scope, 'invoices:read');
        }
    });

    test('no credential of the environment leaves the machine or reaches the output', async () => {
        const start = seen.length;
        const result = await report('dcropen', { LUMOAUTH_MCP_SERVER_KEY: SERVER_KEY, LUMOAUTH_API_KEY: API_KEY, LUMOAUTH_ORG_ID: 'acme', LUMOAUTH_MCP_SERVER_ID: 'mcp_0123456789abcdef01234567' });
        assert.equal(result.code, 0, result.stderr);
        const mine = seen.slice(start);
        const wire = JSON.stringify(mine);
        for (const secret of [SERVER_KEY, API_KEY]) {
            assert.ok(!wire.includes(secret), 'a key of the environment was sent');
            assert.ok(!(result.stdout + result.stderr).includes(secret), 'a key of the environment was printed');
        }
        // The organization of the environment is not asked either: every request went to the address and to what it names.
        assert.ok(mine.every((request) => !request.url.includes('/orgs/')));

        // The registration probe carries no credential and a redirect address that no server accepts.
        const probe = mine.find((request) => request.url === '/dcropen/register');
        assert.equal(probe.headers.authorization, undefined);
        assert.deepEqual(JSON.parse(probe.body).redirect_uris, ['not a uri']);
        assert.equal(find(result, 'registration.dcr').status, 'pass');
        assert.equal(result.report.server.dynamic_client_registration, 'open');
    });

    test('what is wrong in the metadata is named, with the fix', async () => {
        const cases = {
            nochallenge: ['challenge.header', 'warn', /no WWW-Authenticate header/, /WWW-Authenticate: Bearer resource_metadata="http:\/\/127\.0\.0\.1:\d+\/\.well-known\/oauth-protected-resource\/nochallenge\/mcp"/],
            wrongresource: ['metadata.resource', 'fail', /resource is "https:\/\/other\.example\/mcp"/, /Make the two equal/],
            noissuer: ['metadata.authorization_servers', 'fail', /authorization_servers is missing or empty/, /Add "authorization_servers"/],
            wrongissuer: ['as.issuer', 'fail', /A client must refuse this metadata/, /exact issuer value/],
            nopkce: ['as.pkce', 'fail', /does not list S256/, /Switch on PKCE/],
            noiss: ['as.iss', 'warn', /does not advertise the iss parameter/, /Switch on the iss parameter/],
            deadas: ['as.metadata', 'fail', /could not be reached\. Nothing accepts connections/, /Start the server/],
        };
        for (const [profile, [id, status, detail, fix]] of Object.entries(cases)) {
            const result = await report(profile);
            const check = find(result, id);
            assert.equal(check.status, status, `${profile}: ${id}`);
            assert.match(check.detail, detail, profile);
            assert.match(check.fix, fix, profile);
            assert.equal(result.code, status === 'fail' ? 1 : 0, profile);
            if (status === 'fail') assert.ok(result.report.first_failure, profile);
        }
        const none = await report('nocimd');
        assert.equal(find(none, 'registration.cimd').status, 'info');
        assert.equal(find(none, 'registration.automatic').status, 'warn');
    });

    test('a server that requires DPoP is reported as such', async () => {
        const result = await report('dpop');
        assert.equal(find(result, 'dpop.required').status, 'pass');
        assert.equal(result.report.server.requires_dpop, 'yes');
        assert.deepEqual(result.report.server.challenge_schemes, ['DPoP']);
    });

    test('an address that is no MCP endpoint fails at the first step', async () => {
        const missing = await lumoauth(['check', `${origin}/nothing`]);
        assert.equal(missing.code, 1);
        assert.match(missing.stdout, /First problem: The server answers at this address\n {2}The address answered HTTP 404 to an MCP request\.\n {2}Fix: Pass the address of the MCP endpoint itself/);

        const redirect = await report('redirect');
        assert.match(find(redirect, 'address.reach').detail, /redirect \(HTTP 307\) to https:\/\/elsewhere\.example\/mcp/);

        const dead = await lumoauth(['check', `${deadOrigin}/mcp`]);
        assert.equal(dead.code, 1);
        assert.match(dead.stdout, /Nothing accepts connections at this address\.\n {2}Fix: Start the server/);

        // Plain http outside this machine is refused before any request is sent.
        const start = seen.length;
        const plain = await lumoauth(['check', 'http://mcp.example.com/mcp', '--json']);
        assert.equal(plain.code, 1);
        assert.equal(JSON.parse(plain.stdout).first_failure.id, 'address.tls');
        assert.equal(seen.length, start);

        const fragment = await lumoauth(['check', `${origin}/good/mcp#part`, '--json']);
        assert.equal(JSON.parse(fragment.stdout).first_failure.id, 'address.fragment');
    });

    test('the check takes one address and no LumoAuth option', async () => {
        const two = await lumoauth(['check', `${origin}/good/mcp`, `${origin}/open/mcp`]);
        assert.equal(two.code, 1);
        assert.match(two.stderr, /check takes one address/);
        const option = await lumoauth(['check', `${origin}/good/mcp`, '--org', 'acme']);
        assert.equal(option.code, 1);
        assert.match(option.stderr, /check <url> takes one address and the option --json only/);
        assert.match(option.stderr, /--org/);
    });

    test('an address that is the value of an option belongs to the check of your own setup', async () => {
        // --issuer and --resource take an address. It is a setting, not a server to check from the outside.
        for (const args of [
            ['check', '--issuer', `${origin}/good/orgs/acme/api/v1`, '--server', 'mcp_nope'],
            ['check', `--issuer=${origin}/good/orgs/acme/api/v1`, '--server', 'mcp_nope'],
            ['check', '--org', 'acme', '--lumoauth-url', origin, '--resource', `${origin}/good/mcp`],
        ]) {
            const result = await lumoauth(args);
            assert.doesNotMatch(result.stdout, /^MCP server /, args.join(' '));
            assert.doesNotMatch(result.stderr, /Unknown option|check <url> takes one address/, args.join(' '));
        }
    });

    test('the help names the form with an address', async () => {
        const help = await lumoauth(['--help']);
        assert.match(help.stdout, /npx lumoauth check <url> \[--json\]/);
        assert.match(help.stdout, /needs no LumoAuth\s+account and no key/);
    });
});
