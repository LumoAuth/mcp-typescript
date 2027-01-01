import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import {
    chmodSync,
    closeSync,
    existsSync,
    fsyncSync,
    mkdirSync,
    openSync,
    readFileSync,
    renameSync,
    statSync,
    unlinkSync,
    writeFileSync,
    writeSync,
} from 'node:fs';
import { hostname } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { DevError, openInBrowser, organizationThroughBrowser } from './dev';

/**
 * `lumoauth init`: give the project in this folder an agent in LumoAuth.
 *
 * 1. It reads `package.json`: is this a Next.js project, and which sign-in
 *    library does it use.
 * 2. It says what it will write, and asks.
 * 3. It registers an agent through enrollment by code. This process makes a
 *    P-256 key pair and sends the public key. A person approves the code on
 *    the portal page, and this process gets the agent's id. No credential of
 *    an administrator is on this computer at any time.
 * 4. It stores the private key in `.lumoauth/` of the project, in the form
 *    that `@lumoauth/agent` reads, and adds that folder to `.gitignore`.
 * 5. It adds the entries that are missing to the environment file, and
 *    creates `lib/lumoauth.ts` and one example tool when they do not exist.
 *
 * A second run changes nothing that is there: it finds the stored agent,
 * keeps every value of the environment file and keeps every file.
 */

export class InitError extends Error {}

/** The folder of the project that holds LumoAuth's files. It is added to `.gitignore`. */
export const KEY_FOLDER = '.lumoauth';
/** The redirect address of the organization's Starter App that a Next.js application uses. */
export const STARTER_APP_REDIRECT_URI = 'http://localhost:3000/auth/callback';
const DEFAULT_URL = 'https://app.lumoauth.dev';
const DEFAULT_CAPABILITY = 'invoices:read';
const ORG = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SCOPE = /^[a-z0-9_*-]+(?::[a-z0-9_*-]+)+$/;
const CLIENT_ID = /^[A-Za-z0-9_-]{1,128}$/;

export type SignInLibrary = 'clerk' | 'authjs' | 'auth0' | 'supabase' | 'firebase' | 'lumoauth' | 'none';

const SIGN_IN_NAMES: Record<SignInLibrary, string> = {
    clerk: 'Clerk',
    authjs: 'Auth.js',
    auth0: 'Auth0',
    supabase: 'Supabase',
    firebase: 'Firebase',
    lumoauth: 'LumoAuth',
    none: 'none found',
};

/**
 * The sign-in libraries by the packages that name them. The first library
 * with a package in the project wins, so a project that moves to LumoAuth and
 * still holds another library is read as that other library.
 */
const SIGN_IN_PACKAGES: ReadonlyArray<[SignInLibrary, (name: string) => boolean]> = [
    ['clerk', (name) => name.startsWith('@clerk/')],
    ['authjs', (name) => name === 'next-auth' || name.startsWith('@auth/')],
    ['auth0', (name) => name.startsWith('@auth0/') || name === 'auth0'],
    ['supabase', (name) => name.startsWith('@supabase/')],
    ['firebase', (name) => name === 'firebase' || name === 'firebase-admin'],
    ['lumoauth', (name) => name === '@lumoauth/nextjs' || name === '@lumoauth/react' || name === '@lumoauth/client'],
];

export interface ProjectFacts {
    /** The `name` of `package.json`, or the name of the folder. */
    name: string;
    /** The version range of `next` in `package.json`, or null when the project does not use Next.js. */
    next: string | null;
    signIn: SignInLibrary;
    /** The package that named the sign-in library. */
    signInPackage: string | null;
    /** Whether `ai` (the AI SDK) is a dependency. */
    aiSdk: boolean;
    typescript: boolean;
    /** `src` when the application code is in `src/`, else ``. */
    sourceRoot: '' | 'src';
    /** The packages of LumoAuth that the written files import and that are not in `package.json`. */
    missingPackages: string[];
    packageManager: 'npm' | 'pnpm' | 'yarn' | 'bun';
}

/** Read what `init` needs to know about the project in `directory`. */
export function detectProject(directory: string): ProjectFacts {
    const manifestPath = join(directory, 'package.json');
    if (!existsSync(manifestPath)) {
        throw new InitError(`there is no package.json in ${directory}. Run the command in the folder of your project`);
    }
    let manifest: Record<string, unknown>;
    try {
        const parsed: unknown = JSON.parse(readFileSync(manifestPath, 'utf8'));
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
        manifest = parsed as Record<string, unknown>;
    } catch {
        throw new InitError(`${manifestPath} cannot be read as JSON`);
    }
    const dependencies: Record<string, string> = {};
    for (const member of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
        const listed = manifest[member];
        if (typeof listed !== 'object' || listed === null) continue;
        for (const [name, range] of Object.entries(listed)) dependencies[name] = String(range);
    }
    const names = Object.keys(dependencies);
    let signIn: SignInLibrary = 'none';
    let signInPackage: string | null = null;
    for (const [library, matches] of SIGN_IN_PACKAGES) {
        const found = names.find(matches);
        if (found !== undefined) {
            signIn = library;
            signInPackage = found;
            break;
        }
    }
    const next = dependencies.next ?? null;
    const sourceRoot = ['app', 'pages', 'lib'].some((folder) => existsSync(join(directory, 'src', folder))) && !existsSync(join(directory, 'app')) ? 'src' : '';
    // @lumoauth/nextjs holds the sign-in routes, and the helper for an application with its own sign-in.
    const needed = ['@lumoauth/agent', ...(next !== null ? ['@lumoauth/nextjs'] : [])];
    return {
        name: typeof manifest.name === 'string' && manifest.name.trim() !== '' ? manifest.name.trim() : (directory.split(/[\\/]/).pop() ?? 'agent'),
        next,
        signIn,
        signInPackage,
        aiSdk: 'ai' in dependencies,
        typescript: 'typescript' in dependencies || existsSync(join(directory, 'tsconfig.json')),
        sourceRoot,
        missingPackages: needed.filter((name) => !(name in dependencies)),
        packageManager: existsSync(join(directory, 'pnpm-lock.yaml'))
            ? 'pnpm'
            : existsSync(join(directory, 'yarn.lock'))
              ? 'yarn'
              : existsSync(join(directory, 'bun.lock')) || existsSync(join(directory, 'bun.lockb'))
                ? 'bun'
                : 'npm',
    };
}

// ── The environment file ──────────────────────────────────────────────

/** The names that an environment file sets, with their values as written (quotes removed). */
export function readEnvFile(text: string): Map<string, string> {
    const values = new Map<string, string>();
    for (const line of text.split(/\r?\n/)) {
        const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
        if (!match) continue;
        let value = match[2].trim();
        const quoted = /^(["'])(.*)\1\s*(?:#.*)?$/.exec(value);
        if (quoted) value = quoted[2];
        else value = value.replace(/\s+#.*$/, '');
        values.set(match[1], value);
    }
    return values;
}

export interface EnvChange {
    /** The new text of the file, or null when nothing is added. */
    text: string | null;
    added: string[];
    /** Names that the file sets already to another value. The file's value stays. */
    kept: Array<{ name: string; wanted: string }>;
}

/** Add the entries that `existing` does not set. A name that is set, also to an empty value, is never changed. */
export function addEnvEntries(existing: string, entries: ReadonlyArray<readonly [string, string]>, secrets: ReadonlySet<string> = new Set()): EnvChange {
    const have = readEnvFile(existing);
    const added: string[] = [];
    const kept: EnvChange['kept'] = [];
    const lines: string[] = [];
    for (const [name, value] of entries) {
        if (have.has(name)) {
            // A secret of the file is the right one: the new value was made for this run only.
            if (have.get(name) !== value && !secrets.has(name)) kept.push({ name, wanted: value });
            continue;
        }
        added.push(name);
        lines.push(`${name}=${value}`);
    }
    if (lines.length === 0) return { text: null, added, kept };
    const start = existing === '' || existing.endsWith('\n') ? existing : `${existing}\n`;
    const gap = start === '' || start.endsWith('\n\n') ? '' : '\n';
    return { text: `${start}${gap}# LumoAuth: added by \`npx lumoauth init\`\n${lines.join('\n')}\n`, added, kept };
}

/** Whether a `.gitignore` text already names `entry` (a folder or a file at the top of the project). */
export function gitignoreCovers(text: string, entry: string): boolean {
    const bare = entry.replace(/\/$/, '');
    const accepted = new Set([bare, `${bare}/`, `/${bare}`, `/${bare}/`, `${bare}/*`, `${bare}/**`]);
    if (bare === '.env.local') for (const pattern of ['.env*.local', '.env*', '.env.*', '*.local', '.env.*.local']) accepted.add(pattern);
    return text.split(/\r?\n/).some((line) => accepted.has(line.trim()));
}

// ── The key and the stored enrollment (the format of @lumoauth/agent) ──

const b64url = (value: Buffer | string): string => Buffer.from(value).toString('base64url');

export interface EnrollmentKey {
    privateKeyPem: string;
    publicJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; kid: string };
    /** RFC 7638 thumbprint of the public key. */
    thumbprint: string;
}

/** A new P-256 key pair. The private key is a PKCS#8 PEM text and never leaves this process except into its file. */
export function newEnrollmentKey(): EnrollmentKey {
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = pair.publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const thumbprint = b64url(createHash('sha256').update(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`).digest());
    return {
        privateKeyPem: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
        publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, kid: thumbprint },
        thumbprint,
    };
}

/** The fingerprint that a person compares with the page: the first 16 characters of the thumbprint, in four groups. */
export const keyFingerprint = (thumbprint: string): string => (thumbprint.slice(0, 16).match(/.{1,4}/g) ?? []).join('-');

/** `<home>/agents/<host[_port]>/<organization>/default.json` and `default.key.pem`, as `@lumoauth/agent` names them. */
export function enrollmentFiles(home: string, lumoauthUrl: string, org: string): { directory: string; json: string; key: string } {
    const url = new URL(lumoauthUrl);
    const deployment = url.port ? `${url.hostname.toLowerCase()}_${url.port}` : url.hostname.toLowerCase();
    const directory = join(home, 'agents', deployment, org);
    return { directory, json: join(directory, 'default.json'), key: join(directory, 'default.key.pem') };
}

/** Write a file that only its owner reads: an exclusive temporary file with mode 0600, then a rename. */
function writePrivateFile(path: string, content: string): void {
    const directory = dirname(path);
    const temporary = join(directory, `.${randomBytes(8).toString('hex')}.tmp`);
    const fd = openSync(temporary, 'wx', 0o600);
    try {
        try {
            writeSync(fd, content);
            fsyncSync(fd);
        } finally {
            closeSync(fd);
        }
        renameSync(temporary, path);
        chmodSync(path, 0o600);
    } catch (error) {
        try {
            unlinkSync(temporary);
        } catch {
            // Nothing to remove.
        }
        throw error;
    }
}

function makePrivateDirectories(home: string, directory: string): void {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    // `mode` applies to new folders only: a folder of an earlier run keeps its mode, so set it.
    for (let folder = directory; folder.startsWith(home); folder = dirname(folder)) {
        chmodSync(folder, 0o700);
        if (folder === home) break;
    }
}

interface StoredAgent {
    agentId: string;
    signInClientId: string | null;
    capabilities: string[];
    actsForUsers: boolean;
    agentUrl: string | null;
}

interface ProjectRecord {
    version: 1;
    base_url: string;
    org_id: string;
    /** The client ID of the organization's Starter App. A public value. */
    sign_in_client_id: string | null;
}

function readJson(path: string): Record<string, unknown> | null {
    try {
        const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
        return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    } catch {
        return null;
    }
}

function readProjectRecord(home: string): ProjectRecord | null {
    const record = readJson(join(home, 'project.json'));
    if (!record || record.version !== 1 || typeof record.base_url !== 'string' || typeof record.org_id !== 'string' || !ORG.test(record.org_id)) return null;
    const clientId = typeof record.sign_in_client_id === 'string' && CLIENT_ID.test(record.sign_in_client_id) ? record.sign_in_client_id : null;
    return { version: 1, base_url: record.base_url, org_id: record.org_id, sign_in_client_id: clientId };
}

/** The agent of an earlier run for this organization, or null. A stored agent that cannot be used is an error, never a reason to enroll again. */
function readStoredAgent(home: string, lumoauthUrl: string, org: string): StoredAgent | null {
    const files = enrollmentFiles(home, lumoauthUrl, org);
    if (!existsSync(files.json)) return null;
    const record = readJson(files.json);
    if (!record || record.version !== 1 || typeof record.agent_id !== 'string' || record.agent_id === '' || !existsSync(files.key)) {
        throw new InitError(
            `the agent that is stored in ${files.directory} cannot be read. Delete that folder and run the command again to register a new agent`,
        );
    }
    if (process.platform !== 'win32' && (statSync(files.key).mode & 0o077) !== 0) {
        throw new InitError(`the group or others can read the key file ${files.key}. Run: chmod 600 ${files.key}`);
    }
    const project = readProjectRecord(home);
    return {
        agentId: record.agent_id,
        signInClientId: project && project.org_id === org && project.base_url === lumoauthUrl ? project.sign_in_client_id : null,
        capabilities: Array.isArray(record.capabilities) ? record.capabilities.filter((value): value is string => typeof value === 'string') : [],
        actsForUsers: record.can_act_on_behalf_of_users === true,
        agentUrl: typeof record.agent_url === 'string' ? record.agent_url : null,
    };
}

// ── Enrollment by code ────────────────────────────────────────────────

async function answerOf(response: Response): Promise<Record<string, unknown>> {
    try {
        const body: unknown = await response.json();
        return body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
    } catch {
        return {};
    }
}

async function post(url: string, body: unknown): Promise<Response> {
    try {
        return await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(body),
            redirect: 'error',
        });
    } catch (error) {
        const cause = (error as { cause?: Error }).cause;
        throw new InitError(`cannot reach LumoAuth at ${new URL(url).origin}: ${cause?.message ?? (error as Error).message}`);
    }
}

interface StartedEnrollment {
    /** A secret of the flow: it is sent to the poll endpoint and nowhere else. */
    enrollmentCode: string;
    userCode: string;
    approvalUrl: string;
    intervalMs: number;
    expiresAt: number;
}

interface EnrollmentRequest {
    lumoauthUrl: string;
    org: string;
    name: string;
    capabilities: string[];
    actForUsers: boolean;
    key: EnrollmentKey;
}

const RISK_OF_ACTION: Record<string, 'read' | 'execute' | 'external' | 'destructive' | 'admin'> = {
    read: 'read', list: 'read', get: 'read', view: 'read', search: 'read',
    run: 'execute', execute: 'execute',
    send: 'external', publish: 'external',
    delete: 'destructive', remove: 'destructive', destroy: 'destructive', purge: 'destructive', erase: 'destructive',
    admin: 'admin', manage: 'admin',
};

/**
 * How much a capability can do, for the approval page: the risk that LumoAuth
 * shows next to it. The last part of `<resource>:<action>` decides. A
 * capability with `*` covers every action, so it is `admin`. An action that
 * this list does not know is `write`, never `read`.
 */
export function riskOf(scope: string): 'read' | 'write' | 'execute' | 'external' | 'destructive' | 'admin' {
    const parts = scope.split(':');
    if (parts.includes('*')) return 'admin';
    return RISK_OF_ACTION[parts[parts.length - 1]] ?? 'write';
}

async function startEnrollment(request: EnrollmentRequest): Promise<StartedEnrollment> {
    const api = `${request.lumoauthUrl}/orgs/${encodeURIComponent(request.org)}/api/v1`;
    const response = await post(`${api}/agents/enrollments`, {
        name: request.name.slice(0, 100),
        host: 'other',
        host_label: hostname().slice(0, 100),
        jwks: { keys: [{ ...request.key.publicJwk, use: 'sig', alg: 'ES256' }] },
        // Only a capability that reads is ticked in advance. The person ticks every other one on purpose.
        capabilities: request.capabilities.map((scope) => {
            const risk = riskOf(scope);
            return { scope, risk, label: scope, checked: risk === 'read' };
        }),
        delegation: request.actForUsers,
    });
    const body = await answerOf(response);
    if (!response.ok) {
        if (response.status === 404) throw new InitError(`LumoAuth has no organization '${request.org}' at ${request.lumoauthUrl}`);
        if (response.status === 429) throw new InitError('LumoAuth took too many enrollment requests from this address. Wait a few minutes and run the command again');
        throw new InitError(`the agent was not registered: ${String(body.error_description ?? body.message ?? body.error ?? `HTTP ${response.status}`)}`);
    }
    const approvalUrl = String(body.verification_uri_complete ?? body.verification_uri ?? '');
    // A person approves there: only an address of this LumoAuth will do.
    if (!URL.canParse(approvalUrl) || new URL(approvalUrl).origin !== new URL(request.lumoauthUrl).origin) {
        throw new InitError('LumoAuth answered without an approval address on its own host. Nothing was registered');
    }
    if (typeof body.enrollment_code !== 'string' || body.enrollment_code === '' || typeof body.user_code !== 'string' || body.user_code === '') {
        throw new InitError('the answer of LumoAuth to the enrollment request is not complete');
    }
    // The page shows the fingerprint of the key that LumoAuth stored. Another key must never be approved.
    if (body.key_fingerprint !== keyFingerprint(request.key.thumbprint)) {
        throw new InitError('LumoAuth did not register the key that this computer made. The enrollment was stopped');
    }
    return {
        enrollmentCode: body.enrollment_code,
        userCode: body.user_code,
        approvalUrl,
        intervalMs: Math.max(1, Number(body.interval) || 5) * 1000,
        expiresAt: Date.now() + (Number(body.expires_in) || 900) * 1000,
    };
}

async function waitForAgent(request: EnrollmentRequest, started: StartedEnrollment): Promise<Record<string, unknown>> {
    const url = `${request.lumoauthUrl}/orgs/${encodeURIComponent(request.org)}/api/v1/agents/enrollments/token`;
    let wait = started.intervalMs;
    while (Date.now() + wait < started.expiresAt) {
        await new Promise((done) => setTimeout(done, wait));
        let response: Response;
        try {
            response = await post(url, { enrollment_code: started.enrollmentCode });
        } catch {
            // A failed connection changes nothing at LumoAuth: ask again.
            continue;
        }
        const body = await answerOf(response);
        if (response.ok) return body;
        if (body.error === 'authorization_pending') continue;
        if (body.error === 'slow_down' || response.status === 429) {
            wait += 5000;
            continue;
        }
        if (body.error === 'access_denied') throw new InitError('the agent was refused on the approval page. Nothing was written');
        if (body.error === 'expired_token') break;
        throw new InitError(`the agent was not registered: ${String(body.error_description ?? body.error ?? `HTTP ${response.status}`)}`);
    }
    throw new InitError('nobody approved the agent before the code expired. Nothing was written. Run the command again');
}

/** Check the delivered agent and store it with its key. Returns what the rest of the command needs. */
function storeAgent(home: string, request: EnrollmentRequest, result: Record<string, unknown>): StoredAgent {
    const text = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null);
    const agentId = text(result.agent_id);
    const issuer = text(result.issuer);
    const tokenEndpoint = text(result.token_endpoint);
    if (!agentId || !issuer || !tokenEndpoint) throw new InitError('the answer of LumoAuth names no agent. Nothing was written');
    if (result.key_id !== request.key.thumbprint) {
        throw new InitError('LumoAuth named another key than the one that this computer made. Nothing was written');
    }
    const capabilities = Array.isArray(result.capabilities) ? result.capabilities.filter((value): value is string => typeof value === 'string') : [];
    const signInClientId = typeof result.sign_in_client_id === 'string' && CLIENT_ID.test(result.sign_in_client_id) ? result.sign_in_client_id : null;
    const files = enrollmentFiles(home, request.lumoauthUrl, request.org);
    makePrivateDirectories(home, files.directory);
    // The key first: a JSON file without its key would stop the next run.
    writePrivateFile(files.key, request.key.privateKeyPem);
    writePrivateFile(
        files.json,
        `${JSON.stringify(
            {
                version: 1,
                base_url: request.lumoauthUrl,
                org_id: request.org,
                custom_domain: null,
                profile: 'default',
                agent_id: agentId,
                client_id: text(result.client_id) ?? agentId,
                issuer,
                token_endpoint: tokenEndpoint,
                key_id: request.key.thumbprint,
                key_alg: 'ES256',
                key_file: 'default.key.pem',
                capabilities,
                can_act_on_behalf_of_users: result.can_act_on_behalf_of_users === true,
                owner_user_id: text(result.owner_user_id),
                agent_url: text(result.agent_url),
                enrolled_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
            },
            null,
            2,
        )}\n`,
    );
    const project: ProjectRecord = { version: 1, base_url: request.lumoauthUrl, org_id: request.org, sign_in_client_id: signInClientId };
    writePrivateFile(join(home, 'project.json'), `${JSON.stringify(project, null, 2)}\n`);
    return {
        agentId,
        signInClientId,
        capabilities,
        actsForUsers: result.can_act_on_behalf_of_users === true,
        agentUrl: text(result.agent_url),
    };
}

// ── The files of the project ──────────────────────────────────────────

/** `lib/lumoauth.ts`: the agent and its Guard. The same text is valid JavaScript. */
export const LIB_FILE = `// Made by \`npx lumoauth init\`. The agent of this project and its Guard.
import { LumoAgent } from '@lumoauth/agent';
import { Guard } from '@lumoauth/agent/guard';

// The agent signs in with the key that \`npx lumoauth init\` stored in .lumoauth/.
// LUMOAUTH_URL, LUMOAUTH_ORG_ID and LUMOAUTH_HOME of the environment file say where.
export const agent = new LumoAgent();

// The Guard checks each tool call against what LumoAuth grants this agent:
// - a call that is granted runs;
// - a call that deletes or administers and is not granted is blocked;
// - every other call that is not granted asks a person: the owner of the
//   agent answers in LumoAuth, in the web inbox.
// receipts: the Guard reports each decision to LumoAuth, without arguments and results.
export const guard = new Guard({
    agent,
    approvals: 'lumoauth',
    blockUngranted: ['destructive', 'admin'],
    receipts: true,
});
`;

/** The example tool for a project with the AI SDK. */
export const AI_SDK_TOOL_FILE = `// Made by \`npx lumoauth init\`. One tool that the Guard checks before it runs.
import { jsonSchema, tool } from 'ai';
import { guardTools } from '@lumoauth/agent/guard/ai-sdk';
import { guard } from '../lumoauth';

export const tools = guardTools(
    {
        list_invoices: tool({
            description: 'List the invoices of a customer.',
            inputSchema: jsonSchema({
                type: 'object',
                properties: { customer: { type: 'string' } },
                required: ['customer'],
            }),
            // Replace this with your own data.
            execute: async ({ customer }) => [{ id: 'inv_1001', customer, amount: 120, currency: 'USD' }],
        }),
    },
    {
        guard,
        // The capability that the agent needs for the tool, and how much the tool can do.
        labels: { list_invoices: { capability: 'invoices:read', risk: 'read' } },
    },
);
`;

/** The example tool for a project without the AI SDK: a guarded function. */
export const PLAIN_TOOL_FILE = `// Made by \`npx lumoauth init\`. One function that the Guard checks before it runs.
import { guarded } from '@lumoauth/agent/guard';
import { guard } from '../lumoauth';

export const listInvoices = guarded(
    'list_invoices',
    // Replace this with your own data.
    async ({ customer }) => [{ id: 'inv_1001', customer, amount: 120, currency: 'USD' }],
    {
        guard,
        description: 'List the invoices of a customer.',
        // The capability that the agent needs for the tool, and how much the tool can do.
        label: { capability: 'invoices:read', risk: 'read' },
    },
);
`;

// ── The command ───────────────────────────────────────────────────────

export interface InitDependencies {
    /** Print one line for the person. */
    log?: (line: string) => void;
    /** Ask a yes-or-no question. Default: the terminal. */
    confirm?: (question: string) => Promise<boolean>;
    env?: NodeJS.ProcessEnv;
    cwd?: string;
}

function confirmInTerminal(question: string): Promise<boolean> {
    if (!process.stdin.isTTY) {
        return Promise.reject(new InitError('this command asks before it writes, and there is no terminal to ask in. Pass --yes to write without the question'));
    }
    const reader = createInterface({ input: process.stdin, output: process.stdout });
    return new Promise((answer) => {
        reader.question(`${question} [Y/n] `, (typed) => {
            reader.close();
            answer(/^(|y|yes)$/i.test(typed.trim()));
        });
    });
}

/** The first value that is set. An empty variable counts as unset. */
function firstSet(...candidates: Array<string | undefined>): string | undefined {
    return candidates.find((value) => typeof value === 'string' && value.trim() !== '')?.trim();
}

function lumoauthAddress(value: string): string {
    if (!URL.canParse(value)) throw new InitError(`the LumoAuth address '${value}' is not a URL`);
    const url = new URL(value);
    const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
        throw new InitError('the LumoAuth address must start with https://');
    }
    return url.origin;
}

const INSTALL: Record<ProjectFacts['packageManager'], string> = { npm: 'npm install', pnpm: 'pnpm add', yarn: 'yarn add', bun: 'bun add' };
const RUN_DEV: Record<ProjectFacts['packageManager'], string> = { npm: 'npm run dev', pnpm: 'pnpm dev', yarn: 'yarn dev', bun: 'bun dev' };

/** `npx lumoauth init [options]`. */
export async function init(args: string[], dependencies: InitDependencies = {}): Promise<void> {
    const { values } = parseArgs({
        args,
        options: {
            org: { type: 'string' },
            'lumoauth-url': { type: 'string' },
            name: { type: 'string' },
            capability: { type: 'string', multiple: true },
            'act-for-users': { type: 'boolean' },
            dir: { type: 'string' },
            yes: { type: 'boolean', short: 'y' },
            'no-browser': { type: 'boolean' },
        },
        allowPositionals: false,
    });
    const log = dependencies.log ?? ((line: string) => console.log(line));
    const env = dependencies.env ?? process.env;
    const directory = resolve(dependencies.cwd ?? process.cwd(), values.dir ?? '.');
    const home = join(directory, KEY_FOLDER);
    const show = (path: string): string => relative(directory, path) || '.';

    const project = detectProject(directory);
    const envName = project.next !== null ? '.env.local' : '.env';
    const envPath = join(directory, envName);
    const envText = existsSync(envPath) ? readFileSync(envPath, 'utf8') : '';
    const envValues = readEnvFile(envText);
    const earlier = readProjectRecord(home);

    const lumoauthUrl = lumoauthAddress(
        firstSet(values['lumoauth-url'], env.LUMOAUTH_URL, envValues.get('LUMOAUTH_URL'), earlier?.base_url) ?? DEFAULT_URL,
    );
    let org = firstSet(values.org, env.LUMOAUTH_ORG_ID, envValues.get('LUMOAUTH_ORG_ID'), earlier?.base_url === lumoauthUrl ? earlier.org_id : undefined);
    if (org !== undefined && !ORG.test(org)) {
        throw new InitError(`'${org}' is not the name of an organization. Use the part after /orgs/ in the address of the portal`);
    }
    const capabilities = values.capability && values.capability.length > 0 ? [...new Set(values.capability)] : [DEFAULT_CAPABILITY];
    for (const scope of capabilities) {
        if (!SCOPE.test(scope)) throw new InitError(`the capability '${scope}' is not written <resource>:<action>, for example invoices:read`);
    }
    // An application with its own identity provider gets tokens for its users through the agent,
    // so the enrollment asks for that too. The person can untick it on the page.
    const ownSignIn = project.signIn !== 'lumoauth' && project.signIn !== 'none';
    const actForUsers = values['act-for-users'] === true || ownSignIn;
    const lumoauthSignIn = project.next !== null && !ownSignIn;

    const sourceFolder = project.sourceRoot === '' ? directory : join(directory, project.sourceRoot);
    const extension = project.typescript ? 'ts' : 'js';
    const libPath = join(sourceFolder, 'lib', `lumoauth.${extension}`);
    const toolPath = join(sourceFolder, 'lib', 'tools', `list-invoices.${extension}`);
    const stored = org !== undefined ? readStoredAgent(home, lumoauthUrl, org) : null;
    const gitignorePath = join(directory, '.gitignore');
    const gitignoreText = existsSync(gitignorePath) ? readFileSync(gitignorePath, 'utf8') : '';
    const ignore = [`${KEY_FOLDER}/`, ...(project.next !== null ? ['.env.local'] : [])].filter((entry) => !gitignoreCovers(gitignoreText, entry));

    log(`Project: ${project.name}${project.next !== null ? ` (Next.js ${project.next})` : ' (no Next.js found)'}`);
    log(`Sign-in library: ${SIGN_IN_NAMES[project.signIn]}${project.signInPackage ? ` (${project.signInPackage})` : ''}`);
    log(`LumoAuth: ${lumoauthUrl}${org !== undefined ? `, organization ${org}` : ', organization: you choose it in the browser'}`);
    log('');
    log('This command will:');
    if (stored) {
        log(`  - use the agent ${stored.agentId} that is stored in ${KEY_FOLDER}/ (no new agent)`);
    } else {
        log(`  - register the agent "${values.name ?? project.name}" in LumoAuth. You approve it once in the browser.`);
        log(`    It asks for: ${capabilities.join(', ')}${actForUsers ? ', and to act for your users' : ''}`);
        if (capabilities.some((scope) => riskOf(scope) !== 'read')) {
            log('    The approval page ticks only a capability that reads. Tick each other one there yourself.');
        }
        log(`  - store the agent's private key in ${KEY_FOLDER}/, readable by you only`);
    }
    if (ignore.length > 0) log(`  - add ${ignore.join(' and ')} to .gitignore`);
    log(`  - add the LumoAuth entries that are missing to ${envName}. Values that are set stay.`);
    for (const path of [libPath, toolPath]) {
        log(existsSync(path) ? `  - keep ${show(path)}, which exists` : `  - create ${show(path)}`);
    }
    log('');
    if (!values.yes) {
        const confirm = dependencies.confirm ?? confirmInTerminal;
        if (!(await confirm('Continue?'))) {
            log('Nothing was written.');
            return;
        }
    }

    // 1. The agent.
    let agent: StoredAgent;
    if (stored) {
        agent = stored;
    } else {
        const key = newEnrollmentKey();
        const request = (chosen: string): EnrollmentRequest => ({
            lumoauthUrl,
            org: chosen,
            name: values.name ?? project.name,
            capabilities,
            actForUsers,
            key,
        });
        const openBrowser = !values['no-browser'];
        let started: StartedEnrollment;
        if (org === undefined) {
            if (!openBrowser) {
                throw new InitError('without a browser on this computer, name the organization: --org <slug>, the part after /orgs/ in the address of the portal');
            }
            try {
                ({ org, value: started } = await organizationThroughBrowser(lumoauthUrl, log, async (chosen) => {
                    // An agent of an earlier run for the organization that the person chose is used again.
                    if (readStoredAgent(home, lumoauthUrl, chosen)) {
                        throw new InitError(`an agent for ${chosen} is stored in ${KEY_FOLDER}/ already. Run the command again with --org ${chosen}`);
                    }
                    const enrollment = await startEnrollment(request(chosen));
                    return { location: enrollment.approvalUrl, value: enrollment };
                }));
            } catch (error) {
                if (error instanceof DevError) throw new InitError(error.message);
                throw error;
            }
            log(`Approve the agent on the page that opened. Organization: ${org}`);
        } else {
            started = await startEnrollment(request(org));
            log('Approve the agent in your browser:');
            log(`  ${started.approvalUrl}`);
            if (openBrowser) openInBrowser(started.approvalUrl);
        }
        log(`  Code: ${started.userCode}`);
        log(`  Key fingerprint: ${keyFingerprint(key.thumbprint)}`);
        log('Approve only when the page shows the same fingerprint.');
        log('Waiting for the approval...');
        const result = await waitForAgent(request(org), started);
        agent = storeAgent(home, request(org), result);
        log(`Registered the agent ${agent.agentId} in ${org}.`);
    }
    const organization = org as string;
    const files = enrollmentFiles(home, lumoauthUrl, organization);

    // 2. .gitignore.
    const written: string[] = [];
    if (!stored) written.push(`${show(files.key)}  (the agent's private key, mode 0600)`);
    if (ignore.length > 0) {
        const start = gitignoreText === '' || gitignoreText.endsWith('\n') ? gitignoreText : `${gitignoreText}\n`;
        writeFileSync(gitignorePath, `${start}\n# LumoAuth: the agent's key and local settings\n${ignore.join('\n')}\n`);
        written.push(`.gitignore  (added ${ignore.join(', ')})`);
    }

    // 3. The environment file.
    const entries: Array<[string, string]> = [
        ['LUMOAUTH_URL', lumoauthUrl],
        ['LUMOAUTH_ORG_ID', organization],
        ['LUMOAUTH_HOME', KEY_FOLDER],
    ];
    const secrets = new Set<string>();
    const notes: string[] = [];
    let starterAppSignIn = false;
    if (lumoauthSignIn) {
        entries.push(['NEXT_PUBLIC_LUMOAUTH_URL', lumoauthUrl], ['NEXT_PUBLIC_LUMOAUTH_ORG_ID', organization]);
        const ownClient = firstSet(envValues.get('NEXT_PUBLIC_LUMOAUTH_CLIENT_ID'));
        if (ownClient !== undefined && ownClient !== agent.signInClientId) {
            // The project signs in with an application of its own: its client ID and its callback address stay.
            notes.push(`NEXT_PUBLIC_LUMOAUTH_CLIENT_ID of ${envName} names an application of your own, so the sign-in entries stay as they are.`);
        } else if (agent.signInClientId !== null) {
            starterAppSignIn = true;
            entries.push(['NEXT_PUBLIC_LUMOAUTH_CLIENT_ID', agent.signInClientId], ['NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI', STARTER_APP_REDIRECT_URI]);
        } else {
            notes.push(
                `The organization has no active Starter App, so ${envName} got no NEXT_PUBLIC_LUMOAUTH_CLIENT_ID. ` +
                    'Set it to the client ID of one of your applications (portal: Applications), and register its callback address there.',
            );
        }
        // The secret that seals the session cookie of @lumoauth/nextjs. Made here, sent nowhere.
        entries.push(['LUMOAUTH_SECRET', randomBytes(32).toString('hex')]);
        secrets.add('LUMOAUTH_SECRET');
    }
    const change = addEnvEntries(envText, entries, secrets);
    if (change.text !== null) {
        writeFileSync(envPath, change.text, { mode: 0o600 });
        written.push(`${envName}  (added ${change.added.join(', ')})`);
    }

    // 4. The two files of the project.
    const keptFiles: string[] = [];
    for (const [path, content] of [
        [libPath, LIB_FILE],
        [toolPath, project.aiSdk ? AI_SDK_TOOL_FILE : PLAIN_TOOL_FILE],
    ] as const) {
        if (existsSync(path)) {
            keptFiles.push(show(path));
            continue;
        }
        mkdirSync(dirname(path), { recursive: true });
        // `wx`: never over a file that appeared meanwhile.
        writeFileSync(path, content, { flag: 'wx' });
        written.push(show(path));
    }

    log('');
    if (written.length > 0) {
        log('Wrote:');
        for (const line of written) log(`  ${line}`);
    } else {
        log('Nothing to write: everything is in place.');
    }
    if (keptFiles.length > 0) log(`Kept, because they exist: ${keptFiles.join(', ')}`);
    for (const { name, wanted } of change.kept) {
        log(`Kept ${name} of ${envName} as it is. This run would have written ${wanted}.`);
    }
    for (const note of notes) log(note);

    log('');
    log('Next:');
    let step = 1;
    if (project.missingPackages.length > 0) log(`  ${step++}. ${INSTALL[project.packageManager]} ${project.missingPackages.join(' ')}`);
    if (starterAppSignIn) {
        const callbackFolder = join(sourceFolder, 'app', 'auth', 'callback');
        if (!['route.ts', 'route.js', 'route.tsx', 'route.mjs'].some((file) => existsSync(join(callbackFolder, file)))) {
            if (project.signIn === 'none') log(`  ${step++}. Add the sign-in routes of @lumoauth/nextjs: see "Quick start" in the README of the package.`);
            log(`  ${step++}. People sign in with the Starter App of ${organization}. It returns to ${STARTER_APP_REDIRECT_URI}, so mount the callback there:`);
            log(`     ${show(join(callbackFolder, `route.${extension}`))}`);
            log("       import { createRouteHandler } from '@lumoauth/nextjs/server';");
            log('       export const GET = createRouteHandler().callback;');
        }
    }
    if (ownSignIn) {
        log(`  ${step++}. Register ${SIGN_IN_NAMES[project.signIn]} in the portal under "Users from your identity provider":`);
        log(`     ${lumoauthUrl}/orgs/${organization}/portal`);
        log(`  ${step++}. Get the agent's token for the signed-in user in your server code:`);
        if (project.next !== null) {
            log("     import { agentTokenForUser } from '@lumoauth/nextjs/server';");
            log('     const token = await agentTokenForUser(() => /* the JWT of the user from your sign-in library */);');
        } else {
            log('     const token = await agent.tokenForUser({ subjectToken: /* the JWT of the user from your sign-in library */ });');
        }
        if (!agent.actsForUsers) {
            log('     The agent may not act for users yet. Switch it on on the page of the agent:');
            if (agent.agentUrl) log(`     ${agent.agentUrl}`);
        }
    }
    // The example tool is a next step only when this run made it. A project that had the file uses it already.
    if (written.includes(show(toolPath))) {
        log(`  ${step++}. Use the example tool of ${show(toolPath)} in your agent, and label your own tools in the same way.`);
    }
    if (project.next !== null) log(`  ${step++}. ${RUN_DEV[project.packageManager]}${starterAppSignIn ? ', and open http://localhost:3000' : ''}`);
    log(`The agent holds: ${agent.capabilities.length > 0 ? agent.capabilities.join(', ') : 'no capability'}. Change this on the page of the agent:`);
    log(`  ${agent.agentUrl ?? `${lumoauthUrl}/orgs/${organization}/portal/agents`}`);
}
