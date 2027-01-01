// `lumoauth init` in a project folder: what it reads from package.json, the
// enrollment by code, the stored key, the environment file, the two project
// files, and a second run that changes nothing.
import { guardedEnv } from '../../mcp/tests/network-guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { after, before, describe, test } from 'node:test';

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const STARTER_CLIENT = 'lumo_0123456789abcdef01234567';
const ENROLLMENT_CODE = 'enrollment-code-that-is-never-shown-0123456789';

const thumbprintOf = (jwk) => createHash('sha256').update(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`).digest('base64url');
const fingerprintOf = (thumbprint) => thumbprint.slice(0, 16).match(/.{1,4}/g).join('-');

describe('lumoauth init', () => {
    let lumo;
    let base;
    /** Every request that the stand-in for LumoAuth got. */
    const seen = [];
    /** How the stand-in answers: what the person does on the page, and what the organization has. */
    let world;
    const reset = () => {
        world = { decision: 'approve', pollsBeforeAnswer: 1, starterApp: STARTER_CLIENT, wrongFingerprint: false, grantDelegation: true, polls: 0, key: null };
        seen.length = 0;
    };

    before(async () => {
        reset();
        lumo = createServer((req, res) => {
            const chunks = [];
            req.on('data', (chunk) => chunks.push(chunk));
            req.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                const reply = (status, document) => {
                    res.writeHead(status, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(document));
                };
                const path = req.url.replace('/orgs/acme/api/v1', '');
                seen.push({ url: req.url, path, text, headers: req.headers });
                if (!req.url.startsWith('/orgs/acme/')) return reply(404, { error: 'not_found' });
                if (path === '/agents/enrollments') {
                    const body = JSON.parse(text);
                    world.key = body.jwks.keys[0];
                    world.request = body;
                    return reply(201, {
                        enrollment_code: ENROLLMENT_CODE,
                        user_code: 'BCDF-GHJK',
                        verification_uri: `${base}/orgs/acme/portal/agents/enroll`,
                        verification_uri_complete: `${base}/orgs/acme/portal/agents/enroll?code=BCDF-GHJK`,
                        key_fingerprint: world.wrongFingerprint ? 'aaaa-bbbb-cccc-dddd' : fingerprintOf(thumbprintOf(world.key)),
                        pre_ticked: 1,
                        expires_in: 900,
                        interval: 1,
                    });
                }
                if (path === '/agents/enrollments/token') {
                    if (JSON.parse(text).enrollment_code !== ENROLLMENT_CODE) return reply(400, { error: 'expired_token' });
                    if (++world.polls <= world.pollsBeforeAnswer) return reply(400, { error: 'authorization_pending' });
                    if (world.decision === 'deny') return reply(400, { error: 'access_denied' });
                    return reply(200, {
                        agent_id: 'agt_0123456789abcdef',
                        client_id: 'agt_0123456789abcdef',
                        issuer: `${base}/orgs/acme/api/v1`,
                        token_endpoint: `${base}/orgs/acme/api/v1/oauth/token`,
                        key_id: thumbprintOf(world.key),
                        capabilities: world.request.capabilities.map((capability) => capability.scope),
                        can_act_on_behalf_of_users: world.request.delegation === true && world.grantDelegation,
                        owner_user_id: '019a0000-0000-7000-8000-000000000001',
                        agent_url: `${base}/orgs/acme/portal/agents/agt_0123456789abcdef`,
                        sign_in_client_id: world.starterApp,
                    });
                }
                return reply(404, { error: 'not_found' });
            });
        });
        await new Promise((resolve) => lumo.listen(0, '127.0.0.1', resolve));
        base = `http://127.0.0.1:${lumo.address().port}`;
    });
    after(() => lumo.close());

    /** A project folder with a package.json and the given files. */
    function project(dependencies, files = {}, manifest = {}) {
        const directory = mkdtempSync(join(tmpdir(), 'lumoauth-init-'));
        writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: 'invoice-desk', private: true, dependencies, ...manifest }, null, 2));
        for (const [name, content] of Object.entries(files)) {
            mkdirSync(join(directory, name, '..'), { recursive: true });
            writeFileSync(join(directory, name), content);
        }
        return directory;
    }

    /** Run `lumoauth init` in `directory`. PATH is empty, so that no browser of this machine opens. Standard input is no terminal. */
    function run(directory, args = [], env = {}) {
        const child = spawn(process.execPath, [CLI, 'init', '--lumoauth-url', base, ...args], {
            cwd: directory,
            env: guardedEnv({ PATH: '/nonexistent', LUMOAUTH_URL: '', LUMOAUTH_ORG_ID: '', ...env }),
            stdio: ['pipe', 'pipe', 'pipe'],
        });
        child.stdin.end();
        let out = '';
        child.stdout.on('data', (chunk) => (out += chunk));
        child.stderr.on('data', (chunk) => (out += chunk));
        const exited = new Promise((resolve) => child.on('exit', resolve));
        const until = async (pattern) => {
            for (let i = 0; i < 200; i++) {
                const match = out.match(pattern);
                if (match) return match;
                await new Promise((resolve) => setTimeout(resolve, 50));
            }
            throw new Error(`no ${pattern} in:\n${out}`);
        };
        return { until, exited, output: () => out };
    }

    /** Every file of a folder with its content, for "nothing changed" checks. */
    function snapshot(directory, prefix = '') {
        const files = {};
        for (const entry of readdirSync(join(directory, prefix), { withFileTypes: true })) {
            const name = join(prefix, entry.name);
            if (entry.isDirectory()) Object.assign(files, snapshot(directory, name));
            else files[name] = `${(statSync(join(directory, name)).mode & 0o777).toString(8)} ${readFileSync(join(directory, name), 'utf8')}`;
        }
        return files;
    }

    const NEXT_WITH_LUMOAUTH = { next: '^16.5.3', react: '^19.3.1', ai: '^7.1.23', '@lumoauth/nextjs': '^3.1.0', '@lumoauth/agent': '^3.1.0', typescript: '^5.9.0' };

    test('it reads Next.js and the sign-in library from package.json, and asks before it writes', async () => {
        const cases = [
            [{ next: '16.5.3', '@clerk/nextjs': '^7.0.0' }, 'Sign-in library: Clerk (@clerk/nextjs)'],
            [{ next: '16.5.3', 'next-auth': '^4.24.0' }, 'Sign-in library: Auth.js (next-auth)'],
            [{ next: '16.5.3', '@auth/core': '^0.41.0' }, 'Sign-in library: Auth.js (@auth/core)'],
            [{ next: '16.5.3', '@auth0/nextjs-auth0': '^4.0.0' }, 'Sign-in library: Auth0 (@auth0/nextjs-auth0)'],
            [{ next: '16.5.3', '@supabase/ssr': '^0.12.0' }, 'Sign-in library: Supabase (@supabase/ssr)'],
            [{ next: '16.5.3', firebase: '^13.0.0' }, 'Sign-in library: Firebase (firebase)'],
            [{ next: '16.5.3', '@lumoauth/nextjs': '^3.0.0' }, 'Sign-in library: LumoAuth (@lumoauth/nextjs)'],
            [{ next: '16.5.3' }, 'Sign-in library: none found'],
            // Another library next to LumoAuth: the other one is the sign-in of the application.
            [{ next: '16.5.3', '@lumoauth/nextjs': '^3.0.0', '@clerk/nextjs': '^7.0.0' }, 'Sign-in library: Clerk (@clerk/nextjs)'],
        ];
        for (const [dependencies, line] of cases) {
            const directory = project(dependencies);
            const before = snapshot(directory);
            const result = run(directory, ['--org', 'acme']);
            assert.equal(await result.exited, 1, result.output());
            assert.ok(result.output().includes('Project: invoice-desk (Next.js 16.5.3)'), result.output());
            assert.ok(result.output().includes(line), `${line}\n${result.output()}`);
            // No terminal and no --yes: the plan is shown, and nothing is written or sent.
            assert.match(result.output(), /This command will:/);
            assert.match(result.output(), /asks before it writes.*Pass --yes/);
            assert.deepEqual(snapshot(directory), before);
        }
        assert.equal(seen.length, 0, 'no request before the answer');

        const plain = project({ express: '^5.0.0' });
        const result = run(plain, ['--org', 'acme']);
        await result.exited;
        assert.ok(result.output().includes('Project: invoice-desk (no Next.js found)'), result.output());
    });

    test('outside a project folder it stops', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'lumoauth-init-empty-'));
        const result = run(directory, ['--org', 'acme', '--yes']);
        assert.equal(await result.exited, 1);
        assert.match(result.output(), /there is no package\.json/);
        assert.deepEqual(readdirSync(directory), []);
    });

    test('a Next.js project with LumoAuth sign-in: the agent, the key, the environment file and the two files', async () => {
        reset();
        const directory = project(NEXT_WITH_LUMOAUTH, { '.gitignore': 'node_modules\n.next\n' });
        const result = run(directory, ['--org', 'acme', '--yes', '--no-browser']);
        assert.equal(await result.exited, 0, result.output());
        const output = result.output();

        // What the person sees: the address, the code and the fingerprint. Never the enrollment code.
        assert.ok(output.includes(`${base}/orgs/acme/portal/agents/enroll?code=BCDF-GHJK`), output);
        assert.ok(output.includes('Code: BCDF-GHJK'));
        assert.ok(output.includes(`Key fingerprint: ${fingerprintOf(thumbprintOf(world.key))}`));
        assert.ok(output.includes('Registered the agent agt_0123456789abcdef in acme.'));
        assert.equal(output.includes(ENROLLMENT_CODE), false);

        // The request: a public key only, the capability of the example tool, no credential.
        const start = seen.find((request) => request.path === '/agents/enrollments');
        assert.equal(start.headers.authorization, undefined);
        assert.equal(start.headers['x-api-key'], undefined);
        assert.deepEqual(Object.keys(world.key).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
        assert.equal(world.key.kid, thumbprintOf(world.key));
        assert.equal(world.request.name, 'invoice-desk');
        assert.equal(world.request.host, 'other');
        assert.deepEqual(world.request.capabilities, [{ scope: 'invoices:read', risk: 'read', label: 'invoices:read', checked: true }]);
        assert.equal(world.request.delegation, false);
        assert.equal(seen.filter((request) => request.path === '/agents/enrollments/token').length, 2, 'pending, then the agent');

        // The key: in .lumoauth/, for the owner only, and the key that LumoAuth holds.
        const host = new URL(base);
        const folder = join(directory, '.lumoauth', 'agents', `127.0.0.1_${host.port}`, 'acme');
        const pem = readFileSync(join(folder, 'default.key.pem'), 'utf8');
        assert.match(pem, /^-----BEGIN PRIVATE KEY-----/);
        assert.equal(statSync(join(folder, 'default.key.pem')).mode & 0o777, 0o600);
        assert.equal(statSync(join(folder, 'default.json')).mode & 0o777, 0o600);
        for (const part of [join(directory, '.lumoauth'), join(directory, '.lumoauth', 'agents'), folder]) {
            assert.equal(statSync(part).mode & 0o777, 0o700, part);
        }
        const stored = createPublicKey(createPrivateKey(pem)).export({ format: 'jwk' });
        assert.equal(thumbprintOf(stored), world.key.kid);
        const record = JSON.parse(readFileSync(join(folder, 'default.json'), 'utf8'));
        assert.deepEqual(
            { ...record, enrolled_at: 'time' },
            {
                version: 1,
                base_url: base,
                org_id: 'acme',
                custom_domain: null,
                profile: 'default',
                agent_id: 'agt_0123456789abcdef',
                client_id: 'agt_0123456789abcdef',
                issuer: `${base}/orgs/acme/api/v1`,
                token_endpoint: `${base}/orgs/acme/api/v1/oauth/token`,
                key_id: world.key.kid,
                key_alg: 'ES256',
                key_file: 'default.key.pem',
                capabilities: ['invoices:read'],
                can_act_on_behalf_of_users: false,
                owner_user_id: '019a0000-0000-7000-8000-000000000001',
                agent_url: `${base}/orgs/acme/portal/agents/agt_0123456789abcdef`,
                enrolled_at: 'time',
            },
        );
        assert.match(record.enrolled_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
        // No file of the project holds the private key or the enrollment code.
        const privateScalar = createPrivateKey(pem).export({ format: 'jwk' }).d;
        for (const [name, content] of Object.entries(snapshot(directory))) {
            if (name.endsWith('default.key.pem')) continue;
            assert.equal(content.includes(privateScalar) || content.includes('PRIVATE KEY') || content.includes(ENROLLMENT_CODE), false, name);
        }

        // .gitignore: the folder of the key and the environment file, after what was there.
        assert.equal(readFileSync(join(directory, '.gitignore'), 'utf8'), "node_modules\n.next\n\n# LumoAuth: the agent's key and local settings\n.lumoauth/\n.env.local\n");

        // The environment file of a Next.js project.
        const env = readFileSync(join(directory, '.env.local'), 'utf8');
        const lines = env.trim().split('\n');
        assert.equal(lines[0], '# LumoAuth: added by `npx lumoauth init`');
        const secret = /^LUMOAUTH_SECRET=([0-9a-f]{64})$/m.exec(env)?.[1];
        assert.ok(secret, env);
        assert.deepEqual(lines.slice(1), [
            `LUMOAUTH_URL=${base}`,
            'LUMOAUTH_ORG_ID=acme',
            'LUMOAUTH_HOME=.lumoauth',
            `NEXT_PUBLIC_LUMOAUTH_URL=${base}`,
            'NEXT_PUBLIC_LUMOAUTH_ORG_ID=acme',
            `NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=${STARTER_CLIENT}`,
            'NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI=http://localhost:3000/auth/callback',
            `LUMOAUTH_SECRET=${secret}`,
        ]);
        assert.equal(output.includes(secret), false, 'the cookie secret is not printed');

        // The two files of the project, for the AI SDK.
        const lib = readFileSync(join(directory, 'lib', 'lumoauth.ts'), 'utf8');
        assert.match(lib, /new LumoAgent\(\)/);
        assert.match(lib, /approvals: 'lumoauth'/);
        const tool = readFileSync(join(directory, 'lib', 'tools', 'list-invoices.ts'), 'utf8');
        assert.match(tool, /from '@lumoauth\/agent\/guard\/ai-sdk'/);
        assert.match(tool, /capability: 'invoices:read'/);

        // What to run next: every package is there. The callback of the Starter App is not mounted yet.
        assert.match(output, /Next:\n {2}1\. People sign in with the Starter App of acme\. It returns to http:\/\/localhost:3000\/auth\/callback, so mount the callback there:\n {5}app\/auth\/callback\/route\.ts\n/);
        assert.match(output, /export const GET = createRouteHandler\(\)\.callback;/);
        assert.match(output, /2\. Use the example tool of lib\/tools\/list-invoices\.ts/);
        assert.match(output, /3\. npm run dev, and open http:\/\/localhost:3000/);
        assert.equal(output.includes('npm install'), false);

        // A second run: no request, no question that matters, and no file changes.
        const first = snapshot(directory);
        seen.length = 0;
        const again = run(directory, ['--yes', '--no-browser']);
        assert.equal(await again.exited, 0, again.output());
        assert.deepEqual(seen, [], 'the organization and the agent come from the project');
        assert.deepEqual(snapshot(directory), first);
        assert.ok(again.output().includes('use the agent agt_0123456789abcdef that is stored in .lumoauth/ (no new agent)'), again.output());
        assert.ok(again.output().includes('Nothing to write: everything is in place.'));
        assert.ok(again.output().includes('Kept, because they exist: lib/lumoauth.ts, lib/tools/list-invoices.ts'));
        // The example tool was there before this run, so it is no next step any more.
        assert.equal(again.output().includes('Use the example tool'), false);
        assert.match(again.output(), /Next:\n {2}1\. People sign in with the Starter App/);

        // A third run after the person deleted the client ID line: it comes back, and the secret stays.
        writeFileSync(join(directory, '.env.local'), env.replace(/^NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=.*\n/m, ''));
        const third = run(directory, ['--yes', '--no-browser']);
        assert.equal(await third.exited, 0, third.output());
        const repaired = readFileSync(join(directory, '.env.local'), 'utf8');
        assert.match(repaired, new RegExp(`^NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=${STARTER_CLIENT}$`, 'm'));
        assert.equal(repaired.match(/^LUMOAUTH_SECRET=/gm).length, 1);
        assert.ok(repaired.includes(`LUMOAUTH_SECRET=${secret}`));
        assert.deepEqual(seen, []);
    });

    test('values and files of the project stay: nothing is overwritten', async () => {
        reset();
        const ownLib = '// my own file\nexport const agent = null;\n';
        const directory = project(
            NEXT_WITH_LUMOAUTH,
            {
                '.gitignore': '/.lumoauth\n.env*.local\n',
                '.env.local': 'DATABASE_URL="postgres://localhost/app"\nexport LUMOAUTH_ORG_ID=acme # my organization\nNEXT_PUBLIC_LUMOAUTH_CLIENT_ID=client_of_my_own\nLUMOAUTH_SECRET=\n',
                'src/app/page.tsx': 'export default function Page() { return null; }\n',
                'src/lib/lumoauth.ts': ownLib,
            },
        );
        const result = run(directory, ['--yes', '--no-browser']);
        assert.equal(await result.exited, 0, result.output());
        const output = result.output();
        // The organization came from the environment file.
        assert.ok(output.includes('organization acme'), output);

        assert.equal(readFileSync(join(directory, '.gitignore'), 'utf8'), '/.lumoauth\n.env*.local\n', 'both entries were there');
        const env = readFileSync(join(directory, '.env.local'), 'utf8');
        assert.ok(env.startsWith('DATABASE_URL="postgres://localhost/app"\nexport LUMOAUTH_ORG_ID=acme # my organization\nNEXT_PUBLIC_LUMOAUTH_CLIENT_ID=client_of_my_own\nLUMOAUTH_SECRET=\n'));
        assert.equal(env.match(/LUMOAUTH_ORG_ID=/g).length, 2, 'LUMOAUTH_ORG_ID and NEXT_PUBLIC_LUMOAUTH_ORG_ID, once each');
        assert.equal(env.match(/NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=/g).length, 1);
        assert.equal(env.match(/^LUMOAUTH_SECRET=/gm).length, 1, 'an empty value is a value of the person');
        // The project signs in with its own application: its client ID stays, and no callback address of the Starter App is added.
        assert.ok(output.includes('NEXT_PUBLIC_LUMOAUTH_CLIENT_ID of .env.local names an application of your own, so the sign-in entries stay as they are.'), output);
        assert.equal(env.includes('NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI'), false);
        assert.equal(env.includes(STARTER_CLIENT), false);
        assert.equal(/LUMOAUTH_SECRET/.test(output.split('Wrote:')[1] ?? ''), false, 'a secret of the person is neither changed nor printed');

        // The application code is in src/: the files go there, and the file that exists stays.
        assert.equal(readFileSync(join(directory, 'src', 'lib', 'lumoauth.ts'), 'utf8'), ownLib);
        assert.ok(existsSync(join(directory, 'src', 'lib', 'tools', 'list-invoices.ts')));
        assert.equal(existsSync(join(directory, 'lib')), false);
        assert.ok(output.includes('Kept, because they exist: src/lib/lumoauth.ts'), output);
    });

    test('without --org the browser names the organization, and the same tab goes on to the approval page', async () => {
        reset();
        const directory = project(NEXT_WITH_LUMOAUTH);
        const result = run(directory, ['--yes']);
        const [, port, state] = await result.until(/\/connect\?port=(\d+)&state=([\w-]+)/);
        assert.ok(result.output().includes('organization: you choose it in the browser'));
        const wrong = await fetch(`http://127.0.0.1:${port}/?org=acme&state=${'x'.repeat(32)}`, { redirect: 'manual' });
        assert.equal(wrong.status, 404, 'an answer with another state is dropped');
        assert.equal(seen.length, 0);
        const back = await fetch(`http://127.0.0.1:${port}/?org=acme&state=${state}`, { redirect: 'manual' });
        assert.equal(back.status, 302);
        assert.equal(back.headers.get('location'), `${base}/orgs/acme/portal/agents/enroll?code=BCDF-GHJK`);
        assert.equal(await result.exited, 0, result.output());
        assert.ok(result.output().includes('Registered the agent agt_0123456789abcdef in acme.'));
        assert.match(readFileSync(join(directory, '.env.local'), 'utf8'), /^LUMOAUTH_ORG_ID=acme$/m);
    });

    test('a capability is never sent as a read unless its action reads', async () => {
        reset();
        const directory = project({ next: '^16.5.3' });
        const asked = ['invoices:list', 'customers:delete', 'mail:send', 'jobs:run', 'billing:manage', 'invoices:*', '*:read', 'crm:contacts:readonly'];
        const result = run(directory, ['--org', 'acme', '--yes', '--no-browser', ...asked.flatMap((capability) => ['--capability', capability])]);
        assert.equal(await result.exited, 0, result.output());
        assert.deepEqual(
            world.request.capabilities.map((capability) => [capability.scope, capability.risk, capability.checked]),
            [
                ['invoices:list', 'read', true],
                ['customers:delete', 'destructive', false],
                ['mail:send', 'external', false],
                ['jobs:run', 'execute', false],
                ['billing:manage', 'admin', false],
                ['invoices:*', 'admin', false],
                ['*:read', 'admin', false],
                ['crm:contacts:readonly', 'write', false],
            ],
        );
    });

    test('an application with its own identity provider: no LumoAuth sign-in entries, and the steps for its users', async () => {
        reset();
        const directory = project({ next: '^16.5.3', '@clerk/nextjs': '^7.15.0' }, { 'pnpm-lock.yaml': '' });
        const result = run(directory, ['--org', 'acme', '--yes', '--no-browser', '--name', 'Invoice desk agent', '--capability', 'invoices:read', '--capability', 'refunds:create']);
        assert.equal(await result.exited, 0, result.output());
        const output = result.output();
        assert.equal(world.request.name, 'Invoice desk agent');
        // Only the capability that reads is ticked in advance: the person ticks the other one on the approval page.
        assert.deepEqual(world.request.capabilities, [
            { scope: 'invoices:read', risk: 'read', label: 'invoices:read', checked: true },
            { scope: 'refunds:create', risk: 'write', label: 'refunds:create', checked: false },
        ]);
        assert.match(output, /The approval page ticks only a capability that reads\. Tick each other one there yourself\./);
        assert.equal(world.request.delegation, true, 'the agent will act for the users of the application');
        const env = readFileSync(join(directory, '.env.local'), 'utf8');
        assert.deepEqual(env.trim().split('\n').slice(1), [`LUMOAUTH_URL=${base}`, 'LUMOAUTH_ORG_ID=acme', 'LUMOAUTH_HOME=.lumoauth']);
        // No TypeScript and no AI SDK in this project: JavaScript files, and a guarded function.
        assert.match(readFileSync(join(directory, 'lib', 'tools', 'list-invoices.js'), 'utf8'), /guarded\(/);
        assert.ok(existsSync(join(directory, 'lib', 'lumoauth.js')));
        assert.match(output, /1\. pnpm add @lumoauth\/agent @lumoauth\/nextjs\n/);
        assert.match(output, /2\. Register Clerk in the portal under "Users from your identity provider":/);
        assert.match(output, /agentTokenForUser/);
        assert.match(output, /pnpm dev/);
        assert.ok(output.includes('The agent holds: invoices:read, refunds:create.'));
    });

    test('a refusal on the page, another key and a wrong address write nothing', async () => {
        for (const [change, message] of [
            [() => (world.decision = 'deny'), /the agent was refused on the approval page\. Nothing was written/],
            [() => (world.wrongFingerprint = true), /did not register the key that this computer made/],
        ]) {
            reset();
            change();
            const directory = project(NEXT_WITH_LUMOAUTH);
            const before = snapshot(directory);
            const result = run(directory, ['--org', 'acme', '--yes', '--no-browser']);
            assert.equal(await result.exited, 1, result.output());
            assert.match(result.output(), message);
            assert.deepEqual(snapshot(directory), before);
        }

        reset();
        const directory = project(NEXT_WITH_LUMOAUTH);
        const before = snapshot(directory);
        for (const [args, message] of [
            [['--org', 'other', '--yes', '--no-browser'], /LumoAuth has no organization 'other'/],
            [['--org', 'Not A Slug', '--yes'], /is not the name of an organization/],
            [['--org', 'acme', '--yes', '--capability', 'invoices.read'], /is not written <resource>:<action>/],
            [['--yes', '--no-browser'], /name the organization: --org <slug>/],
            [['--org', 'acme', '--yes', '--lumoauth-url', 'http://lumoauth.example'], /must start with https:\/\//],
        ]) {
            const result = run(directory, args);
            assert.equal(await result.exited, 1, result.output());
            assert.match(result.output(), message);
            assert.deepEqual(snapshot(directory), before, args.join(' '));
        }
    });

    test('an organization without a Starter App: the sign-in entries that can be written, and a note', async () => {
        reset();
        world.starterApp = null;
        const directory = project(NEXT_WITH_LUMOAUTH);
        const result = run(directory, ['--org', 'acme', '--yes', '--no-browser']);
        assert.equal(await result.exited, 0, result.output());
        const env = readFileSync(join(directory, '.env.local'), 'utf8');
        assert.equal(env.includes('NEXT_PUBLIC_LUMOAUTH_CLIENT_ID'), false);
        assert.equal(env.includes('NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI'), false);
        assert.match(result.output(), /The organization has no active Starter App/);
    });

    test('@lumoauth/agent reads the stored agent, when its checkout is next to this repository', async (t) => {
        const agentDist = fileURLToPath(new URL('../../../../sdk-js/packages/agent/dist/index.mjs', import.meta.url));
        if (!existsSync(agentDist)) return t.skip('no built sdk-js checkout next to this repository');
        const { enrollmentPaths, readStoredEnrollment, LumoAgent } = await import(pathToFileURL(agentDist).href);
        if (typeof readStoredEnrollment !== 'function') return t.skip('this @lumoauth/agent has no enrollment by code');
        reset();
        const directory = project(NEXT_WITH_LUMOAUTH);
        const result = run(directory, ['--org', 'acme', '--yes', '--no-browser']);
        assert.equal(await result.exited, 0, result.output());
        const home = join(directory, '.lumoauth');
        const loaded = readStoredEnrollment(enrollmentPaths({ baseUrl: base, orgId: 'acme' }, { home }));
        assert.equal(loaded.record.agent_id, 'agt_0123456789abcdef');
        assert.equal(loaded.signer.keyId, world.key.kid);
        const agent = new LumoAgent({ baseUrl: base, orgId: 'acme', home });
        assert.equal(agent.clientId, 'agt_0123456789abcdef');
        assert.equal(agent.enrollment.agent_id, 'agt_0123456789abcdef');
    });
});
