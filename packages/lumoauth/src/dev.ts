import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

/**
 * The sign-in and the registration behind `lumoauth dev`.
 *
 * 1. The browser opens LumoAuth's `/connect` page. The person signs in or
 *    signs up there, and the page sends the browser to a loopback port of
 *    this process with the organization's slug. Nothing secret travels here.
 * 2. This process starts a device sign-in (RFC 8628) for that organization
 *    and sends the same browser tab on to the approval page.
 * 3. With the approved token, which can only register servers on localhost,
 *    LumoAuth registers the server and returns its key.
 *
 * The key is kept in `~/.lumoauth/dev.json`, readable by the user only, so
 * the next start needs no browser.
 */

const CLIENT_ID = 'lumoauth-dev';
const SCOPE = 'openid profile email admin:mcp-local:write';
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const SIGN_IN_TIMEOUT_MS = 20 * 60_000;

export class DevError extends Error {}

export interface LocalServer {
    org: string;
    serverId: string;
    serverKey: string;
}

export interface RegisterOptions {
    lumoauthUrl: string;
    resource: string;
    name: string;
    presets?: string[];
    org?: string;
    openBrowser: boolean;
    log: (line: string) => void;
}

const stateFile = () => join(process.env.LUMOAUTH_DEV_HOME ?? join(homedir(), '.lumoauth'), 'dev.json');
const stateKey = (lumoauthUrl: string, resource: string) => `${lumoauthUrl} ${resource}`;

function readState(): Record<string, LocalServer> {
    try {
        const parsed: unknown = JSON.parse(readFileSync(stateFile(), 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, LocalServer>) : {};
    } catch {
        return {};
    }
}

/** The server of an earlier start on the same address, when `org` does not name another one. */
export function storedServer(lumoauthUrl: string, resource: string, org?: string): LocalServer | undefined {
    const stored = readState()[stateKey(lumoauthUrl, resource)];
    if (typeof stored?.org !== 'string' || typeof stored.serverId !== 'string' || typeof stored.serverKey !== 'string') return undefined;
    return org !== undefined && org !== stored.org ? undefined : stored;
}

function writeState(change: (state: Record<string, LocalServer>) => void): void {
    const file = stateFile();
    const state = readState();
    change(state);
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    // `mode` applies to a new file only.
    chmodSync(file, 0o600);
}

export function openInBrowser(url: string): void {
    const [command, args] =
        process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]] : ['xdg-open', [url]];
    try {
        const child = spawn(command as string, args as string[], { stdio: 'ignore', detached: true });
        child.on('error', () => undefined);
        child.unref();
    } catch {
        // The address is printed as well.
    }
}

async function json(response: Response): Promise<Record<string, unknown>> {
    try {
        const body: unknown = await response.json();
        return body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
    } catch {
        return {};
    }
}

async function call(url: string, init: RequestInit): Promise<Response> {
    try {
        return await fetch(url, { ...init, redirect: 'error' });
    } catch (error) {
        const cause = (error as { cause?: Error }).cause;
        throw new DevError(`cannot reach LumoAuth at ${new URL(url).origin}: ${cause?.message ?? (error as Error).message}`);
    }
}

const form = (values: Record<string, string>): RequestInit => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(values).toString(),
});

interface DeviceSignIn {
    deviceCode: string;
    verificationUrl: string;
    userCode: string;
    intervalMs: number;
    expiresAt: number;
}

async function startDeviceSignIn(lumoauthUrl: string, org: string): Promise<DeviceSignIn> {
    const response = await call(`${lumoauthUrl}/orgs/${encodeURIComponent(org)}/api/v1/oauth/device_authorization`, form({ client_id: CLIENT_ID, scope: SCOPE }));
    const body = await json(response);
    if (!response.ok) {
        if (response.status === 404) throw new DevError(`LumoAuth has no organization '${org}' at ${lumoauthUrl}`);
        throw new DevError(`the sign-in could not start: ${String(body.error_description ?? body.error ?? `HTTP ${response.status}`)}`);
    }
    const verificationUrl = String(body.verification_uri_complete ?? body.verification_uri ?? '');
    // The browser is sent there: only LumoAuth's own address will do.
    if (!URL.canParse(verificationUrl) || !/^https?:$/.test(new URL(verificationUrl).protocol)) {
        throw new DevError('LumoAuth answered without an address for the approval');
    }
    return {
        deviceCode: String(body.device_code ?? ''),
        verificationUrl,
        userCode: String(body.user_code ?? ''),
        intervalMs: Math.max(1, Number(body.interval) || 5) * 1000,
        expiresAt: Date.now() + (Number(body.expires_in) || 600) * 1000,
    };
}

async function waitForApproval(lumoauthUrl: string, org: string, signIn: DeviceSignIn): Promise<string> {
    let wait = signIn.intervalMs;
    while (Date.now() < signIn.expiresAt) {
        await new Promise((resolve) => setTimeout(resolve, wait));
        const response = await call(
            `${lumoauthUrl}/orgs/${encodeURIComponent(org)}/api/v1/oauth/token`,
            form({ grant_type: DEVICE_GRANT, device_code: signIn.deviceCode, client_id: CLIENT_ID }),
        );
        const body = await json(response);
        if (response.ok && typeof body.access_token === 'string') return body.access_token;
        if (body.error === 'authorization_pending') continue;
        if (body.error === 'slow_down') {
            wait += 5000;
            continue;
        }
        if (body.error === 'access_denied') throw new DevError('the sign-in was refused in the browser');
        if (body.error === 'expired_token') break;
        throw new DevError(`the sign-in failed: ${String(body.error_description ?? body.error ?? `HTTP ${response.status}`)}`);
    }
    throw new DevError('nobody approved the sign-in in time. Run the command again');
}

/**
 * Ask `/connect` which organization the person works in, then hand the same
 * browser tab over to the page that `start` names for that organization.
 *
 * The browser comes back to a loopback port of this process with the
 * organization's slug and the `state` of this call. Nothing secret travels
 * there. `start` runs once, for the organization of the answer.
 */
export async function organizationThroughBrowser<T>(
    lumoauthUrl: string,
    log: (line: string) => void,
    start: (org: string) => Promise<{ location: string; value: T }>,
): Promise<{ org: string; value: T }> {
    const state = randomBytes(24).toString('base64url');
    return new Promise((resolve, reject) => {
        const server = createServer((req, res) => {
            const url = new URL(req.url ?? '/', 'http://127.0.0.1');
            const org = url.searchParams.get('org') ?? '';
            if (url.pathname !== '/' || url.searchParams.get('state') !== state || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(org)) {
                res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
                return;
            }
            const finish = (settle: () => void) => {
                clearTimeout(timer);
                server.close();
                settle();
            };
            start(org).then(
                ({ location, value }) => {
                    res.writeHead(302, { Location: location, 'Cache-Control': 'no-store', Connection: 'close' }).end();
                    finish(() => resolve({ org, value }));
                },
                (error: Error) => {
                    res.writeHead(502, { 'Content-Type': 'text/plain', Connection: 'close' }).end(`lumoauth: ${error.message}`);
                    finish(() => reject(error));
                },
            );
        });
        const timer = setTimeout(() => {
            server.close();
            reject(new DevError('nobody signed in within 20 minutes. Run the command again'));
        }, SIGN_IN_TIMEOUT_MS);
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            const port = typeof address === 'object' && address ? address.port : 0;
            const url = `${lumoauthUrl}/connect?port=${port}&state=${state}`;
            log('Sign in or create a free account in your browser:');
            log(`  ${url}`);
            openInBrowser(url);
        });
    });
}

async function signInThroughBrowser(options: RegisterOptions): Promise<{ org: string; signIn: DeviceSignIn }> {
    const { org, value } = await organizationThroughBrowser(options.lumoauthUrl, options.log, async (chosen) => {
        const signIn = await startDeviceSignIn(options.lumoauthUrl, chosen);
        return { location: signIn.verificationUrl, value: signIn };
    });
    return { org, signIn: value };
}

/** Sign in, register the local server or get a new key for it, and remember the key. */
export async function registerLocalServer(options: RegisterOptions): Promise<LocalServer> {
    let org = options.org;
    let signIn: DeviceSignIn;
    if (org === undefined) {
        if (!options.openBrowser) {
            throw new DevError('without a browser on this machine, name the organization: --org <slug>, the part after /orgs/ in the address of the portal');
        }
        ({ org, signIn } = await signInThroughBrowser(options));
    } else {
        signIn = await startDeviceSignIn(options.lumoauthUrl, org);
        options.log('Approve this computer in your browser:');
        options.log(`  ${signIn.verificationUrl}`);
        if (options.openBrowser) openInBrowser(signIn.verificationUrl);
    }
    options.log(`  Code: ${signIn.userCode}`);
    const token = await waitForApproval(options.lumoauthUrl, org, signIn);

    const response = await call(`${options.lumoauthUrl}/orgs/${encodeURIComponent(org)}/api/v1/admin/mcp/local-servers`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ resource_uri: options.resource, name: options.name, ...(options.presets ? { tool_policy_presets: options.presets } : {}) }),
    });
    const body = await json(response);
    const data = (body.data ?? {}) as Record<string, unknown>;
    if (!response.ok || typeof body.server_key !== 'string' || typeof data.server_id !== 'string') {
        throw new DevError(`the MCP server was not registered: ${String(body.message ?? body.error ?? `HTTP ${response.status}`)}`);
    }
    const server: LocalServer = { org, serverId: data.server_id, serverKey: body.server_key };
    writeState((state) => {
        state[stateKey(options.lumoauthUrl, options.resource)] = server;
    });
    options.log(data.created ? `Registered '${String(data.name)}' in ${org}.` : `Connected to '${String(data.name)}' in ${org}.`);
    return server;
}
