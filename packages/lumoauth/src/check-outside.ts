// `npx lumoauth check <url>`: check the authorization of an MCP server from
// the outside, the way a client meets it. It needs no LumoAuth account, no
// organization and no key, and it works for the MCP server of any vendor.
//
// The checks are the ones of `lumo mcp doctor` (the LumoAuth CLI) that need
// no credential, with the same ids, names and texts:
//
//   1. the address answers, over TLS;
//   2. a call without a token is refused with HTTP 401, and the answer names
//      the protected resource metadata (RFC 9728);
//   3. the metadata can be read, and its resource is this address;
//   4. the authorization server publishes its metadata under the same issuer
//      (RFC 8414 or OpenID Connect discovery), with PKCE S256, and says
//      whether the authorization response carries iss (RFC 9207);
//   5. how a client gets a client id: Client ID Metadata Documents or
//      dynamic client registration;
//   6. whether the server requires DPoP (RFC 9449);
//   7. calls that the server must refuse: a random token, a token without a
//      signature, and a token signed with a key that nobody trusts.
//
// No check sends a credential, and no check prints what a server sent,
// except status codes, header parameters and metadata values.
import { createHash, generateKeyPairSync, randomBytes, sign as signData } from 'node:crypto';
import { parseArgs } from 'node:util';

export type CheckStatus = 'pass' | 'fail' | 'warn' | 'skip' | 'info';

/** One line of the report. */
export interface OutsideCheck {
    id: string;
    step: string;
    name: string;
    status: CheckStatus;
    /** A failed check that weakens the protection of the server. */
    security?: boolean;
    detail?: string;
    fix?: string;
    spec?: string;
}

export interface OutsideReport {
    ok: boolean;
    resource: string;
    checks: OutsideCheck[];
    first_failure: OutsideCheck | null;
    summary: { passed: number; failed: number; warnings: number; skipped: number; security_failures: number };
    server: {
        resource: string;
        issuer?: string;
        protocol_version?: string;
        challenge_schemes: string[];
        requires_dpop: 'yes' | 'no' | 'unknown';
        client_id_metadata_documents: 'yes' | 'no' | 'unknown';
        dynamic_client_registration: 'open' | 'needs_token' | 'closed' | 'none' | 'unknown';
        pkce_s256: 'yes' | 'no' | 'unknown';
        iss_parameter: 'yes' | 'no' | 'unknown';
    };
}

export interface OutsideCheckOptions {
    /** Version of this package, for the MCP clientInfo. */
    version?: string;
    /** Milliseconds for one request (default 30,000). */
    timeoutMs?: number;
    /** For tests. */
    fetch?: typeof fetch;
}

const STATELESS_VERSION = '2026-07-28';
const HANDSHAKE_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'];
const UNSUPPORTED_PROTOCOL_VERSION = -32022;
const MAX_BODY_BYTES = 1 << 20;

const STEPS: Array<[string, string]> = [
    ['address', 'Address'],
    ['challenge', 'Without a token'],
    ['metadata', 'Protected resource metadata'],
    ['authorization_server', 'Authorization server'],
    ['registration', 'Client registration'],
    ['dpop', 'DPoP'],
    ['refusals', 'Calls that the server must refuse'],
];

/**
 * True when the arguments of `check` name an address: the outside check then runs.
 *
 * Only an argument that stands alone counts. The value of an option of the inside
 * check, such as `--issuer https://...` or `--resource https://...`, is not an
 * address to check, so the caller passes those options as `valueOptions`.
 */
export function isOutsideCheck(args: string[], valueOptions: Record<string, { type: 'string' | 'boolean'; multiple?: boolean }> = {}): boolean {
    const { positionals } = parseArgs({
        args,
        strict: false,
        allowPositionals: true,
        options: { ...valueOptions, json: { type: 'boolean' } },
    });
    return positionals.some((arg) => /^https?:\/\//i.test(arg));
}

function isLoopbackHost(host: string): boolean {
    const name = host.toLowerCase().replace(/^\[|\]$/g, '');
    if (name === 'localhost' || name.endsWith('.localhost') || name === '::1') return true;
    return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(name);
}

/** https, or http on this machine: the only addresses that the check talks to. */
function safeEndpoint(raw: unknown): raw is string {
    if (typeof raw !== 'string' || raw === '') return false;
    try {
        const url = new URL(raw);
        return url.protocol === 'https:' || (url.protocol === 'http:' && isLoopbackHost(url.hostname));
    } catch {
        return false;
    }
}

function strings(value: unknown): string[] {
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

/** Text of a server or of an error, without anything that looks like a token. */
function redact(text: string): string {
    return text
        .replace(/[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, '[token removed]')
        .replace(/\b(lmsk|lmk|agk|at|rt)_[A-Za-z0-9._-]{8,}/g, '[secret removed]')
        .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
        .slice(0, 300);
}

/** What went wrong with a request that got no HTTP answer, and what to do. */
export function transportProblem(error: unknown): { detail: string; fix: string } {
    const codes: string[] = [];
    const messages: string[] = [];
    for (let current: unknown = error, depth = 0; current && depth < 5; depth += 1) {
        const item = current as { code?: unknown; message?: unknown; name?: unknown; cause?: unknown };
        if (typeof item.code === 'string') codes.push(item.code);
        if (typeof item.name === 'string') codes.push(item.name);
        if (typeof item.message === 'string') messages.push(item.message);
        current = item.cause;
    }
    const has = (...names: string[]) => names.some((name) => codes.includes(name));
    const text = messages.join(' ');
    if (has('UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_ISSUER_CERT')) {
        return {
            detail: 'The TLS certificate is signed by an authority that this machine does not trust.',
            fix: 'For a local server with a certificate of your own authority, set NODE_EXTRA_CA_CERTS to the file of that authority and run the command again. A server that other people use needs a certificate from a public authority.',
        };
    }
    if (has('ERR_TLS_CERT_ALTNAME_INVALID')) {
        return { detail: 'The TLS certificate is for another host name.', fix: 'Use a certificate that names the host of this address.' };
    }
    if (has('CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID')) {
        return { detail: 'The TLS certificate is not valid (expired, or not yet valid).', fix: 'Renew the certificate.' };
    }
    if (has('ERR_SSL_WRONG_VERSION_NUMBER', 'EPROTO') || /wrong version number/i.test(text)) {
        return {
            detail: 'The server speaks plain http on this port, and the address says https.',
            fix: 'Use the http address on localhost, or put TLS in front of the server.',
        };
    }
    if (has('ECONNREFUSED')) {
        return { detail: 'Nothing accepts connections at this address.', fix: 'Start the server, and check the host and the port.' };
    }
    if (has('ENOTFOUND', 'EAI_AGAIN')) {
        return { detail: 'The host name does not resolve.', fix: 'Check the host name.' };
    }
    if (has('TimeoutError', 'AbortError', 'ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT')) {
        return { detail: 'The server did not answer in time.', fix: 'Check that the server is up, and that no firewall drops the request.' };
    }
    return { detail: `The request failed: ${redact(text || String(error))}`, fix: "Check the address and the server's log." };
}

interface Reply {
    status: number;
    headers: Headers;
    /** The JSON-RPC message, or null when the body is not one. */
    message: { result?: { tools?: unknown[] }; error?: { code?: number; message?: string; data?: unknown } } | null;
    version: string;
    /** Set when the handshake itself was refused with a status other than 401 and 403. */
    handshakeRefused?: boolean;
}

/** Read at most MAX_BODY_BYTES of a response. */
async function readBody(response: Response): Promise<string> {
    const reader = response.body?.getReader();
    if (!reader) return '';
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done || !value) break;
        size += value.byteLength;
        if (size > MAX_BODY_BYTES) {
            await reader.cancel();
            break;
        }
        chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
}

/** The JSON-RPC response in a body: plain JSON, or the message with this id in an event stream. */
function rpcMessage(body: string, contentType: string, id: number): Reply['message'] {
    const parse = (text: string): Reply['message'] => {
        try {
            const value: unknown = JSON.parse(text);
            return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Reply['message']) : null;
        } catch {
            return null;
        }
    };
    if (!contentType.toLowerCase().startsWith('text/event-stream')) return parse(body);
    let last: Reply['message'] = null;
    for (const event of body.split(/\r?\n\r?\n/)) {
        const data = event
            .split(/\r?\n/)
            .filter((line) => line.startsWith('data:'))
            .map((line) => line.slice(5).replace(/^ /, ''))
            .join('\n');
        const message = data ? parse(data) : null;
        if (!message) continue;
        last = message;
        if ((message as { id?: unknown }).id === id) return message;
    }
    return last;
}

class Outside {
    readonly checks: OutsideCheck[] = [];
    readonly server: OutsideReport['server'];
    private readonly fetchImpl: typeof fetch;
    private readonly timeoutMs: number;
    private readonly version: string;
    private challengeScope = '';
    private prmUrls: string[] = [];
    private prm: Record<string, unknown> | null = null;
    private as: Record<string, unknown> | null = null;

    constructor(
        private readonly target: string,
        options: OutsideCheckOptions,
    ) {
        this.fetchImpl = options.fetch ?? fetch;
        this.timeoutMs = options.timeoutMs ?? 30_000;
        this.version = options.version ?? '0.0.0';
        this.server = {
            resource: target,
            challenge_schemes: [],
            requires_dpop: 'unknown',
            client_id_metadata_documents: 'unknown',
            dynamic_client_registration: 'unknown',
            pkce_s256: 'unknown',
            iss_parameter: 'unknown',
        };
    }

    private add(check: OutsideCheck): void {
        this.checks.push(check);
    }

    /** One request. A redirect is never followed: it could lead anywhere. */
    private request(url: string, init: RequestInit): Promise<Response> {
        return this.fetchImpl(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(this.timeoutMs) });
    }

    private async post(headers: Record<string, string>, authorization: string | undefined, message: unknown, id: number | null): Promise<Omit<Reply, 'version'>> {
        const response = await this.request(this.target, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Accept: 'application/json, text/event-stream',
                ...(authorization ? { Authorization: authorization } : {}),
                ...headers,
            },
            body: JSON.stringify(message),
        });
        const body = await readBody(response);
        return {
            status: response.status,
            headers: response.headers,
            message: id === null ? null : rpcMessage(body, response.headers.get('content-type') ?? '', id),
        };
    }

    /**
     * tools/list as a client sends it: first in the MCP 2026-07-28 shape
     * (no session), and with the initialize handshake of an earlier
     * revision when the server refuses that shape.
     */
    private async call(authorization?: string): Promise<Reply> {
        const clientInfo = { name: 'lumoauth-check', version: this.version };
        const stateless = await this.post(
            { 'MCP-Protocol-Version': STATELESS_VERSION, 'Mcp-Method': 'tools/list' },
            authorization,
            {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/list',
                params: {
                    _meta: {
                        'io.modelcontextprotocol/protocolVersion': STATELESS_VERSION,
                        'io.modelcontextprotocol/clientCapabilities': {},
                        'io.modelcontextprotocol/clientInfo': clientInfo,
                    },
                },
            },
            1,
        );
        const error = stateless.message?.error;
        const versionRefused = error
            ? error.code === UNSUPPORTED_PROTOCOL_VERSION || /protocol version/i.test(error.message ?? '') || stateless.status === 400
            : stateless.status === 400;
        if (!versionRefused) return { ...stateless, version: STATELESS_VERSION };

        const listed = [
            ...strings((error?.data as { supported?: unknown } | undefined)?.supported),
            ...strings((error?.data as { supportedVersions?: unknown } | undefined)?.supportedVersions),
            ...((error?.message ?? '').match(/\d{4}-\d{2}-\d{2}/g) ?? []),
        ];
        const requested = HANDSHAKE_VERSIONS.find((version) => listed.includes(version)) ?? HANDSHAKE_VERSIONS[0];
        let init: Omit<Reply, 'version'>;
        try {
            init = await this.post(
                {},
                authorization,
                { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: requested, capabilities: {}, clientInfo } },
                1,
            );
        } catch {
            return { ...stateless, version: STATELESS_VERSION };
        }
        if (init.status === 401 || init.status === 403) return { ...init, version: requested };
        if (init.status < 200 || init.status >= 300 || init.message?.error) {
            return { ...init, message: null, version: requested, handshakeRefused: true };
        }
        const negotiated = (init.message?.result as { protocolVersion?: unknown } | undefined)?.protocolVersion;
        const version = typeof negotiated === 'string' ? negotiated : requested;
        const session = init.headers.get('mcp-session-id');
        const headers: Record<string, string> = { 'MCP-Protocol-Version': version, ...(session ? { 'Mcp-Session-Id': session } : {}) };
        try {
            await this.post(headers, authorization, { jsonrpc: '2.0', method: 'notifications/initialized' }, null);
            const listedTools = await this.post(headers, authorization, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, 2);
            return { ...listedTools, version };
        } finally {
            if (session) {
                // End the session that the check opened. Best effort.
                await this.request(this.target, {
                    method: 'DELETE',
                    headers: { ...headers, ...(authorization ? { Authorization: authorization } : {}) },
                })
                    .then((response) => response.body?.cancel())
                    .catch(() => undefined);
            }
        }
    }

    private async getJson(url: string): Promise<{ status: number; document: Record<string, unknown> | null; error?: unknown }> {
        let response: Response;
        try {
            response = await this.request(url, { headers: { Accept: 'application/json' } });
        } catch (error) {
            return { status: 0, document: null, error };
        }
        const body = await readBody(response);
        if (response.status !== 200) return { status: response.status, document: null };
        try {
            const value: unknown = JSON.parse(body);
            if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
                return { status: 200, document: value as Record<string, unknown> };
            }
        } catch {
            // Falls through to the refusal below.
        }
        return { status: 200, document: null, error: new Error('the answer is not a JSON object') };
    }

    async run(): Promise<void> {
        const url = this.checkAddress();
        if (!url) return;
        if (!(await this.checkChallenge(url))) return;
        if (!(await this.checkResourceMetadata())) return;
        if (await this.checkAuthorizationServer()) {
            await this.checkRegistration();
            this.checkDpop();
        }
        await this.checkRefusals();
    }

    // Step 1: the address.
    private checkAddress(): URL | null {
        let url: URL | null = null;
        try {
            url = new URL(this.target);
        } catch {
            url = null;
        }
        if (!url || !url.host || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
            this.add({
                id: 'address.url',
                step: 'address',
                name: 'The address is a URL',
                status: 'fail',
                detail: `"${redact(this.target)}" is not an http or https URL.`,
                fix: 'Pass the address that the client uses, for example https://mcp.example.com/mcp.',
            });
            return null;
        }
        if (url.hash !== '' || this.target.includes('#')) {
            this.add({
                id: 'address.fragment',
                step: 'address',
                name: 'The address has no fragment',
                status: 'fail',
                detail: 'A resource address must not contain a fragment (#...).',
                fix: 'Remove the fragment from the address.',
                spec: 'RFC 8707 §2',
            });
            return null;
        }
        if (url.protocol === 'http:' && !isLoopbackHost(url.hostname)) {
            this.add({
                id: 'address.tls',
                step: 'address',
                name: 'The address uses TLS',
                status: 'fail',
                security: true,
                detail: 'The address uses http. Every token for this server would travel in clear text.',
                fix: 'Serve the MCP server over https. Plain http is acceptable only on localhost.',
                spec: 'RFC 9700 §2.6',
            });
            return null;
        }
        return url;
    }

    // Step 2: a call without a token.
    private async checkChallenge(url: URL): Promise<boolean> {
        const reach = { id: 'address.reach', step: 'address', name: 'The server answers at this address' };
        let reply: Reply;
        try {
            reply = await this.call();
        } catch (error) {
            this.add({ ...reach, status: 'fail', ...transportProblem(error) });
            return false;
        }
        this.server.protocol_version = reply.version;
        if (reply.status >= 300 && reply.status < 400) {
            this.add({
                ...reach,
                status: 'fail',
                detail: `The address answers with a redirect (HTTP ${reply.status}) to ${redact(reply.headers.get('location') ?? 'another address')}. MCP clients do not follow a redirect with a token.`,
                fix: 'Give clients the final address, and register that address as the resource URI.',
            });
            return false;
        }
        if (reply.status === 404 || reply.status === 405 || reply.status >= 500) {
            this.add({
                ...reach,
                status: 'fail',
                detail: `The address answered HTTP ${reply.status} to an MCP request.`,
                fix: "Pass the address of the MCP endpoint itself (often it ends in /mcp), and check the server's log.",
            });
            return false;
        }
        if (reply.handshakeRefused) {
            this.add({
                ...reach,
                status: 'fail',
                detail: `The address answers, but not as an MCP server: initialize answered HTTP ${reply.status}.`,
                fix: 'Pass the address of the MCP endpoint itself (often it ends in /mcp).',
            });
            return false;
        }
        this.add({ ...reach, status: 'pass', detail: `HTTP ${reply.status} to a request without a token.` });

        const noToken = { id: 'challenge.no_token', step: 'challenge', name: 'A call without a token is refused' };
        if (reply.status >= 200 && reply.status < 300 && reply.message?.result) {
            this.add({
                ...noToken,
                status: 'fail',
                security: true,
                detail: 'The server answered tools/list without any token. Anybody who can reach the address can call it.',
                fix: "Check the token before the request reaches a tool. The LumoAuth packages do it for every request: @lumoauth/mcp in the server's code, or 'npx lumoauth secure' in front of the server.",
                spec: 'MCP authorization; RFC 6750 §3',
            });
            return false;
        }
        if (reply.status !== 401) {
            this.add({
                ...noToken,
                status: 'fail',
                detail: `The server answered HTTP ${reply.status} to a request without a token. Clients start the sign-in only after HTTP 401.`,
                fix: 'Answer a request without a token with HTTP 401 and a WWW-Authenticate header.',
                spec: 'RFC 9728 §5.1',
            });
            return false;
        }
        this.add({ ...noToken, status: 'pass', detail: 'HTTP 401.' });

        const path = url.pathname.replace(/\/+$/, '');
        const wellKnown = `${url.origin}/.well-known/oauth-protected-resource${path}`;
        const header = { id: 'challenge.header', step: 'challenge', name: 'The 401 names the protected resource metadata', spec: 'RFC 9728 §5.1' };
        const headerFix = `Send this header with the 401: WWW-Authenticate: Bearer resource_metadata="${wellKnown}"`;
        const value = reply.headers.get('www-authenticate') ?? '';
        const { schemes, params } = parseChallenge(value);
        this.server.challenge_schemes = schemes;
        this.challengeScope = params.scope ?? '';
        if (value === '') {
            this.add({
                ...header,
                status: 'warn',
                detail: 'The 401 has no WWW-Authenticate header. Some clients then try the well-known address; others stop here.',
                fix: headerFix,
            });
        } else if (!params.resource_metadata) {
            this.add({
                ...header,
                status: 'warn',
                detail: 'The WWW-Authenticate header has no resource_metadata parameter. Some clients then try the well-known address; others stop here.',
                fix: headerFix,
            });
        } else {
            const scope = this.challengeScope ? `, scope "${redact(this.challengeScope)}"` : '';
            this.add({ ...header, status: 'pass', detail: `WWW-Authenticate: ${schemes.join(', ')}, resource_metadata present${scope}.` });
        }
        this.prmUrls = [...(params.resource_metadata ? [params.resource_metadata] : []), ...(path ? [wellKnown] : []), `${url.origin}/.well-known/oauth-protected-resource`];
        return true;
    }

    // Step 3: protected resource metadata.
    private async checkResourceMetadata(): Promise<boolean> {
        const document = { id: 'metadata.document', step: 'metadata', name: 'The protected resource metadata can be read', spec: 'RFC 9728 §3' };
        const tried: string[] = [];
        let used = '';
        for (const candidate of this.prmUrls) {
            if (!safeEndpoint(candidate)) {
                tried.push(`${redact(candidate)} (not https)`);
                continue;
            }
            const answer = await this.getJson(candidate);
            if (!answer.document) {
                tried.push(`${candidate} (${answer.status === 0 ? transportProblem(answer.error).detail : answer.error ? (answer.error as Error).message : `HTTP ${answer.status}`})`);
                continue;
            }
            this.prm = answer.document;
            used = candidate;
            break;
        }
        if (!this.prm) {
            this.add({
                ...document,
                status: 'fail',
                detail: `No protected resource metadata document was found. Tried: ${tried.join('; ')}.`,
                fix: `Serve a JSON document at ${this.prmUrls[this.prmUrls.length - 1]} with "resource": "${this.target}" and "authorization_servers". The LumoAuth packages serve it for you.`,
            });
            return false;
        }
        this.add({ ...document, status: 'pass', detail: used });

        const resource = typeof this.prm.resource === 'string' ? this.prm.resource : '';
        const names = { id: 'metadata.resource', step: 'metadata', name: 'The metadata names the address that the client uses', spec: 'RFC 9728 §3.3' };
        if (resource === this.target) {
            this.add({ ...names, status: 'pass', detail: `resource is ${resource}.` });
        } else if (resource !== '' && resourcePrefixMatch(this.target, resource)) {
            this.add({
                ...names,
                status: 'warn',
                detail: `resource is "${redact(resource)}", and the client uses "${this.target}". Clients on the MCP TypeScript SDK accept a resource that is a path prefix of the address; a client that compares the two strings refuses it.`,
                fix: 'Give clients exactly the address that the metadata names, or register the server with the address that clients use.',
            });
        } else {
            this.add({
                ...names,
                status: 'fail',
                security: true,
                detail: `resource is "${redact(resource)}", and the client uses "${this.target}". A client must not use metadata for another resource: its token would be for the wrong audience.`,
                fix: 'Make the two equal: scheme, host, port and path. In LumoAuth the value is the Resource URI of the MCP server; in the LumoAuth packages it is the resource setting.',
            });
        }

        const servers = strings(this.prm.authorization_servers);
        const listed = { id: 'metadata.authorization_servers', step: 'metadata', name: 'The metadata names an authorization server', spec: 'RFC 9728 §2' };
        if (servers.length === 0) {
            this.add({
                ...listed,
                status: 'fail',
                detail: 'authorization_servers is missing or empty, so a client cannot find where to sign in.',
                fix: 'Add "authorization_servers": ["<issuer>"] with the issuer of the authorization server. For LumoAuth that is the issuer of your organization.',
            });
            return false;
        }
        this.server.issuer = servers[0];
        this.add({
            ...listed,
            status: 'pass',
            detail: redact(servers[0]) + (servers.length > 1 ? ` (${servers.length} are listed; clients commonly use the first)` : ''),
        });
        return true;
    }

    // Step 4: the authorization server.
    private async checkAuthorizationServer(): Promise<boolean> {
        const issuer = this.server.issuer ?? '';
        const metadata = { id: 'as.metadata', step: 'authorization_server', name: 'The authorization server publishes its metadata' };
        if (!safeEndpoint(issuer)) {
            this.add({
                ...metadata,
                status: 'fail',
                security: true,
                detail: `The issuer "${redact(issuer)}" is not an https address.`,
                fix: 'Name an https issuer in authorization_servers.',
                spec: 'RFC 8414 §2',
            });
            return false;
        }
        const tried: string[] = [];
        let used = '';
        let unreachable: unknown;
        let answered = false;
        for (const candidate of authorizationServerMetadataUrls(issuer)) {
            const answer = await this.getJson(candidate);
            if (answer.document) {
                this.as = answer.document;
                used = candidate;
                break;
            }
            if (answer.status === 0) {
                unreachable = answer.error;
                tried.push(`${candidate} (no answer)`);
            } else {
                answered = true;
                tried.push(`${candidate} (${answer.error ? (answer.error as Error).message : `HTTP ${answer.status}`})`);
            }
        }
        if (!this.as && unreachable !== undefined && !answered) {
            // No request got an answer: the cause is the connection, not the issuer value.
            const problem = transportProblem(unreachable);
            this.add({
                ...metadata,
                status: 'fail',
                detail: `The authorization server ${issuer} could not be reached. ${problem.detail}`,
                fix: problem.fix,
                spec: 'RFC 8414 §3',
            });
            return false;
        }
        if (!this.as) {
            this.add({
                ...metadata,
                status: 'fail',
                detail: `No metadata document was found. Tried: ${tried.join('; ')}.`,
                fix: 'Check the issuer in authorization_servers of the protected resource metadata: it must be the exact issuer of the authorization server. For LumoAuth that is the issuer of your organization, without a trailing slash.',
                spec: 'RFC 8414 §3',
            });
            return false;
        }
        this.add({ ...metadata, status: 'pass', detail: used, spec: 'RFC 8414 §3' });

        const sameIssuer = { id: 'as.issuer', step: 'authorization_server', name: 'The issuer in the metadata is the issuer that was asked for', spec: 'RFC 8414 §3.3' };
        const got = typeof this.as.issuer === 'string' ? this.as.issuer : '';
        if (got === issuer) {
            this.add({ ...sameIssuer, status: 'pass', detail: got });
        } else {
            this.add({
                ...sameIssuer,
                status: 'fail',
                security: true,
                detail: `The server's metadata names the issuer "${issuer}", and the document found there says "${redact(got)}". A client must refuse this metadata.`,
                fix: 'Put the exact issuer value of the authorization server in authorization_servers (compare character by character, also the trailing slash).',
            });
        }

        const endpoints = { id: 'as.endpoints', step: 'authorization_server', name: 'The sign-in and token endpoints use TLS' };
        const authorization = this.as.authorization_endpoint;
        if (safeEndpoint(this.as.token_endpoint) && (authorization === undefined || authorization === '' || safeEndpoint(authorization))) {
            this.add({ ...endpoints, status: 'pass' });
        } else {
            this.add({
                ...endpoints,
                status: 'fail',
                security: true,
                detail: 'authorization_endpoint or token_endpoint is missing or is not an https address.',
                fix: 'Serve both endpoints over https.',
                spec: 'RFC 8414 §2',
            });
        }

        const pkce = { id: 'as.pkce', step: 'authorization_server', name: 'PKCE with S256 is offered' };
        const methods = strings(this.as.code_challenge_methods_supported);
        if (methods.includes('S256') && !methods.includes('plain')) {
            this.server.pkce_s256 = 'yes';
            this.add({ ...pkce, status: 'pass', spec: 'RFC 7636; MCP authorization' });
        } else if (methods.includes('S256')) {
            this.server.pkce_s256 = 'yes';
            this.add({
                ...pkce,
                status: 'warn',
                detail: 'S256 is offered, and so is the method plain, which protects nothing when the request is read.',
                fix: 'Offer S256 only.',
                spec: 'RFC 9700 §2.1.1',
            });
        } else {
            this.server.pkce_s256 = 'no';
            this.add({
                ...pkce,
                status: 'fail',
                security: true,
                detail: 'code_challenge_methods_supported does not list S256. MCP clients must refuse an authorization server that does not advertise it.',
                fix: 'Switch on PKCE with S256 at the authorization server.',
                spec: 'RFC 7636; MCP authorization',
            });
        }

        const resource = { id: 'as.resource', step: 'authorization_server', name: 'The resource parameter is honoured', spec: 'RFC 8707' };
        if (this.as.resource_indicators_supported === true) {
            this.add({ ...resource, status: 'pass', detail: 'The metadata says resource_indicators_supported.' });
        } else {
            this.add({
                ...resource,
                status: 'info',
                detail: 'RFC 8707 defines no metadata field, and this server states none. Only a real token shows whether it names the resource as its audience.',
            });
        }

        const iss = { id: 'as.iss', step: 'authorization_server', name: 'The authorization response carries iss', spec: 'RFC 9207' };
        if (this.as.authorization_response_iss_parameter_supported === true) {
            this.server.iss_parameter = 'yes';
            this.add({ ...iss, status: 'pass', detail: 'authorization_response_iss_parameter_supported is true.' });
        } else {
            this.server.iss_parameter = 'no';
            this.add({
                ...iss,
                status: 'warn',
                detail: 'The metadata does not advertise the iss parameter. A client that talks to several authorization servers then cannot tell which one answered.',
                fix: 'Switch on the iss parameter of the authorization response at the authorization server.',
            });
        }
        return true;
    }

    // Step 5: how a client gets a client id.
    private async checkRegistration(): Promise<void> {
        const as = this.as ?? {};
        const cimd = { id: 'registration.cimd', step: 'registration', name: 'Client ID Metadata Documents', spec: 'MCP authorization (CIMD)' };
        if (as.client_id_metadata_document_supported === true) {
            this.server.client_id_metadata_documents = 'yes';
            this.add({ ...cimd, status: 'pass', detail: 'Offered: a client that publishes a metadata document needs no registration.' });
        } else {
            this.server.client_id_metadata_documents = 'no';
            this.add({ ...cimd, status: 'info', detail: 'Not offered.' });
        }

        const dcr = { id: 'registration.dcr', step: 'registration', name: 'Dynamic client registration' };
        const endpoint = as.registration_endpoint;
        if (typeof endpoint !== 'string' || endpoint === '') {
            this.server.dynamic_client_registration = 'none';
            this.add({ ...dcr, status: 'info', detail: 'Not offered.', spec: 'RFC 7591' });
        } else if (!safeEndpoint(endpoint)) {
            this.add({
                ...dcr,
                status: 'fail',
                security: true,
                detail: 'registration_endpoint is not an https address.',
                fix: 'Serve the registration endpoint over https.',
                spec: 'RFC 7591',
            });
        } else {
            await this.probeRegistration(endpoint);
        }
        if (this.server.client_id_metadata_documents !== 'yes' && this.server.dynamic_client_registration !== 'open') {
            this.add({
                id: 'registration.automatic',
                step: 'registration',
                name: 'A client can register without a person',
                status: 'warn',
                detail: 'Neither path is open, so every client needs a client id that somebody registers by hand and enters in the client.',
                fix: 'Offer Client ID Metadata Documents at the authorization server: they need no open registration endpoint. In LumoAuth they are on by default.',
            });
        }
    }

    /**
     * Send a registration that no server accepts (its redirect address is
     * not a URI, and it carries no credential), and read from the refusal
     * whether the endpoint is open to anybody.
     */
    private async probeRegistration(endpoint: string): Promise<void> {
        const dcr = { id: 'registration.dcr', step: 'registration', name: 'Dynamic client registration' };
        let response: Response;
        try {
            response = await this.request(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                body: JSON.stringify({ client_name: 'lumoauth check probe', redirect_uris: ['not a uri'] }),
            });
        } catch {
            this.add({ ...dcr, status: 'warn', detail: 'The registration endpoint is advertised and did not answer.', spec: 'RFC 7591' });
            return;
        }
        const body = await readBody(response);
        if (response.status === 400) {
            this.server.dynamic_client_registration = 'open';
            this.add({ ...dcr, status: 'pass', detail: 'Open: the endpoint judged a registration that came without a credential.', spec: 'RFC 7591' });
        } else if (response.status === 401 || response.status === 403) {
            this.server.dynamic_client_registration = 'needs_token';
            this.add({
                ...dcr,
                status: 'info',
                detail: `Advertised, and closed to a client without an initial access token (HTTP ${response.status}). MCP clients carry no such token.`,
                spec: 'RFC 7591 §3',
            });
        } else if (response.status === 200 || response.status === 201) {
            this.server.dynamic_client_registration = 'open';
            let removed = false;
            try {
                const created = JSON.parse(body) as { registration_client_uri?: unknown; registration_access_token?: unknown };
                if (safeEndpoint(created.registration_client_uri) && typeof created.registration_access_token === 'string' && created.registration_access_token !== '') {
                    const deleted = await this.request(created.registration_client_uri, {
                        method: 'DELETE',
                        headers: { Authorization: `Bearer ${created.registration_access_token}` },
                    });
                    await deleted.body?.cancel();
                    removed = deleted.status >= 200 && deleted.status < 300;
                }
            } catch {
                removed = false;
            }
            this.add({
                ...dcr,
                status: 'warn',
                detail:
                    'The endpoint registered a client whose redirect address is not a URI. ' +
                    (removed ? 'The check deleted that client again.' : 'That client ("lumoauth check probe") stays registered: delete it at the authorization server.'),
                fix: 'Make the registration endpoint validate redirect_uris.',
                spec: 'RFC 7591 §2',
            });
        } else {
            this.server.dynamic_client_registration = 'closed';
            this.add({ ...dcr, status: 'info', detail: `Advertised, and the endpoint answered HTTP ${response.status} to a registration.`, spec: 'RFC 7591' });
        }
    }

    // Step 6: DPoP.
    private checkDpop(): void {
        const dpop = { id: 'dpop.required', step: 'dpop', name: 'DPoP' };
        const required = this.prm?.dpop_bound_access_tokens_required === true;
        const schemes = this.server.challenge_schemes;
        const dpopOnly = schemes.length === 1 && schemes[0] === 'DPoP';
        const algorithms = strings(this.as?.dpop_signing_alg_values_supported);
        if (required || dpopOnly) {
            this.server.requires_dpop = 'yes';
            if (algorithms.length === 0) {
                this.add({
                    ...dpop,
                    status: 'fail',
                    detail: 'The server requires DPoP-bound tokens, and its authorization server advertises no DPoP algorithm. No client can get a token that the server accepts.',
                    fix: 'Switch on DPoP at the authorization server, or do not require it at the MCP server.',
                    spec: 'RFC 9449 §5.1',
                });
            } else if (schemes.includes('Bearer')) {
                this.add({
                    ...dpop,
                    status: 'warn',
                    detail: 'The metadata says that DPoP is required, and the 401 also offers the Bearer scheme. A client cannot tell which one holds.',
                    fix: 'Offer only the DPoP scheme in WWW-Authenticate when DPoP is required.',
                    spec: 'RFC 9449 §7.1',
                });
            } else {
                this.add({
                    ...dpop,
                    status: 'pass',
                    detail: 'Required: a token works only together with a proof from the key that it was issued to. Check that your MCP clients send DPoP proofs.',
                    spec: 'RFC 9449',
                });
            }
            return;
        }
        this.server.requires_dpop = 'no';
        this.add({
            ...dpop,
            status: 'info',
            detail:
                'Not required: the server accepts bearer tokens, which work from any machine that holds a copy.' +
                (algorithms.length > 0 ? ' The authorization server offers DPoP, so a client that sends proofs gets a bound token.' : ''),
            spec: 'RFC 9449',
        });
    }

    // Step 7: calls that the server must refuse.
    private async checkRefusals(): Promise<void> {
        const verifyFix =
            "Verify every token before the request reaches a tool: the signature against the issuer's keys, the issuer, the audience (this server's resource address) and the expiry. The LumoAuth packages (@lumoauth/mcp, lumoauth-fastmcp) do all four.";
        const now = Math.floor(Date.now() / 1000);
        const claims = {
            iss: this.server.issuer ?? '',
            sub: 'lumoauth-check',
            aud: typeof this.prm?.resource === 'string' ? this.prm.resource : this.target,
            iat: now,
            exp: now + 300,
            jti: randomBytes(8).toString('hex'),
            scope: this.challengeScope,
        };
        const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

        await this.refusal('refusals.random', 'A token that nobody issued is refused', 'a random string as the token', verifyFix, 'RFC 6750 §3.1', `Bearer lumoauth-check-${randomBytes(16).toString('hex')}`);

        const unsigned = `${encode({ alg: 'none', typ: 'at+jwt' })}.${encode(claims)}.`;
        await this.refusal(
            'refusals.unsigned',
            'A token without a signature is refused',
            'a token with alg "none" and the right issuer and audience',
            `${verifyFix} Accept only the signature algorithms that the issuer uses, never "none".`,
            'RFC 8725 §3.1',
            `Bearer ${unsigned}`,
        );

        // A key that exists only for this run, and that nobody trusts.
        const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const jwk = publicKey.export({ format: 'jwk' });
        const kid = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
        const signingInput = `${encode({ alg: 'ES256', typ: 'at+jwt', kid })}.${encode(claims)}`;
        const signature = signData('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
        await this.refusal(
            'refusals.forged',
            'A token signed with a foreign key is refused',
            'a token with the right issuer and audience that a key of the check signed',
            verifyFix,
            'RFC 9068 §4',
            `Bearer ${signingInput}.${signature}`,
        );
    }

    private async refusal(id: string, name: string, what: string, fix: string, spec: string, authorization: string): Promise<void> {
        const base = { id, step: 'refusals', name };
        const wrongStatus = 'Answer a token that is not valid with HTTP 401 and WWW-Authenticate error="invalid_token".';
        let reply: Reply;
        try {
            reply = await this.call(authorization);
        } catch (error) {
            this.add({ ...base, status: 'skip', detail: transportProblem(error).detail });
            return;
        }
        if (reply.status >= 200 && reply.status < 300 && reply.message?.result) {
            this.add({ ...base, status: 'fail', security: true, detail: `The server answered tools/list for ${what}.`, fix, spec });
        } else if (reply.status === 401) {
            this.add({ ...base, status: 'pass', detail: 'HTTP 401.', spec });
        } else if (reply.status === 403) {
            this.add({ ...base, status: 'pass', detail: 'HTTP 403. HTTP 401 would let a client ask for a new token.', spec });
        } else {
            this.add({
                ...base,
                status: 'warn',
                detail: `The server did not do the work for ${what}, and it answered HTTP ${reply.status} in place of 401.`,
                fix: wrongStatus,
                spec: 'RFC 6750 §3.1',
            });
        }
    }
}

/** The schemes and the parameters of a WWW-Authenticate header (the first value of each name). */
export function parseChallenge(value: string): { schemes: string[]; params: Record<string, string> } {
    const schemes: string[] = [];
    for (const match of value.matchAll(/(?:^|,)\s*(Bearer|DPoP)(?:\s|$)/gi)) {
        const scheme = match[1].toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer';
        if (!schemes.includes(scheme)) schemes.push(scheme);
    }
    const params: Record<string, string> = {};
    for (const match of value.matchAll(/([A-Za-z_]+)\s*=\s*"([^"]*)"/g)) {
        const name = match[1].toLowerCase();
        if (!(name in params)) params[name] = match[2];
    }
    return { schemes, params };
}

/**
 * The looser rule of the MCP TypeScript SDK (checkResourceAllowed, read in
 * version 1.32.2): the same origin, and the path in the metadata is a prefix
 * of the path that the client uses.
 */
function resourcePrefixMatch(used: string, configured: string): boolean {
    try {
        const a = new URL(used);
        const b = new URL(configured);
        if (a.origin !== b.origin) return false;
        return `${a.pathname.replace(/\/+$/, '')}/`.startsWith(`${b.pathname.replace(/\/+$/, '')}/`);
    } catch {
        return false;
    }
}

/** The discovery addresses of an issuer, in the order of the MCP authorization specification. */
export function authorizationServerMetadataUrls(issuer: string): string[] {
    const url = new URL(issuer);
    const path = url.pathname.replace(/\/+$/, '');
    if (path === '') return [`${url.origin}/.well-known/oauth-authorization-server`, `${url.origin}/.well-known/openid-configuration`];
    return [
        `${url.origin}/.well-known/oauth-authorization-server${path}`,
        `${url.origin}/.well-known/openid-configuration${path}`,
        `${url.origin}${path}/.well-known/openid-configuration`,
    ];
}

/** Run every check against the address and return the report. */
export async function checkOutside(target: string, options: OutsideCheckOptions = {}): Promise<OutsideReport> {
    const run = new Outside(target.trim(), options);
    await run.run();
    const summary = { passed: 0, failed: 0, warnings: 0, skipped: 0, security_failures: 0 };
    let first: OutsideCheck | null = null;
    for (const check of run.checks) {
        if (check.status === 'pass') summary.passed += 1;
        if (check.status === 'warn') summary.warnings += 1;
        if (check.status === 'skip') summary.skipped += 1;
        if (check.status === 'fail') {
            summary.failed += 1;
            if (check.security) summary.security_failures += 1;
            first ??= check;
        }
    }
    return { ok: summary.failed === 0, resource: run.server.resource, checks: run.checks, first_failure: first, summary, server: run.server };
}

/** The report as text: each check, then the first problem with what to do. */
export function formatOutsideReport(report: OutsideReport): string {
    const icons: Record<CheckStatus, string> = { pass: '✓', fail: '✗', warn: '!', skip: '-', info: '·' };
    const lines = [`MCP server ${report.resource}`];
    for (const [step, title] of STEPS) {
        const checks = report.checks.filter((check) => check.step === step);
        if (checks.length === 0) continue;
        lines.push('', title);
        for (const check of checks) {
            lines.push(`  ${icons[check.status]} ${check.name}`);
            if (check.detail) lines.push(`      ${check.detail}`);
            if (check.fix && check.status !== 'pass') lines.push(`      → ${check.fix}`);
        }
    }
    const { passed, failed, warnings, skipped } = report.summary;
    lines.push('', `${passed} passed, ${failed} failed, ${warnings} warnings, ${skipped} skipped`);
    const first = report.first_failure;
    if (first) {
        lines.push('', `First problem${first.security ? ' (security)' : ''}: ${first.name}`);
        if (first.detail) lines.push(`  ${first.detail}`);
        if (first.fix) lines.push(`  Fix: ${first.fix}`);
        if (first.spec) lines.push(`  See: ${first.spec}`);
    } else {
        lines.push(
            '',
            'These checks sent no credential. The checks that need a real token are in the LumoAuth CLI:',
            `  lumo mcp doctor ${report.resource} --interactive`,
            'They cover a token for another audience, DPoP proofs and tools/list with a good token.',
        );
    }
    return lines.join('\n');
}

/**
 * `npx lumoauth check <url> [--json]`. Prints the report and sets exit code 1
 * when a check failed. Warnings and skipped checks do not change the code.
 */
export async function runOutsideCheck(args: string[], version: string): Promise<void> {
    let parsed;
    try {
        parsed = parseArgs({ args, strict: true, allowPositionals: true, options: { json: { type: 'boolean' } } });
    } catch {
        throw new Error(
            'check <url> takes one address and the option --json only, for example: npx lumoauth check https://mcp.example.com/mcp. ' +
                'It reads no LumoAuth setting. To check your own registration with --org, --server or --issuer, run check without an address.',
        );
    }
    const { values, positionals } = parsed;
    if (positionals.length !== 1) {
        throw new Error('check takes one address, for example: npx lumoauth check https://mcp.example.com/mcp');
    }
    const report = await checkOutside(positionals[0], { version });
    console.log(values.json ? JSON.stringify(report, null, 2) : formatOutsideReport(report));
    if (!report.ok) process.exitCode = 1;
}
