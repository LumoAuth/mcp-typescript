import { LumoAuthConfigError, LumoAuthNetworkError } from '@lumoauth/shared';

/**
 * An MCP server's registration, as LumoAuth publishes it.
 *
 * LumoAuth serves each registered server's protected resource metadata
 * (RFC 9728) at `{issuer}/.well-known/oauth-protected-resource/mcp/{serverId}`.
 * That public document holds everything a resource server needs from the
 * registration: the Resource URI (the token audience), the advertised scopes
 * and whether only DPoP-bound tokens are accepted.
 */
export interface Registration {
    /** The registered Resource URI: the `aud` of tokens for this server. */
    resource: string;
    /** The scopes LumoAuth advertises for the server (its basic scopes). */
    scopesSupported: string[];
    /** The registration's *Require DPoP* switch. */
    requireDpop: boolean;
    /** DPoP proof algorithms the authorization server accepts. */
    dpopAlgs: string[];
    resourceName?: string;
    resourceDocumentation?: string;
    /**
     * `true` when the registration asks for a server key
     * (`LUMOAUTH_MCP_SERVER_KEY`). A server without one then refuses every
     * `tools/call`: without the key it cannot ask LumoAuth for a grant.
     */
    serverKeyRequired?: boolean;
}

/** The proof algorithms LumoAuth accepts (`McpServer::DPOP_PROOF_ALGS`). */
export const DEFAULT_DPOP_ALGS = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'EdDSA'];

function strings(value: unknown): string[] {
    return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && v !== '') : [];
}

/** Read a protected resource metadata document. */
export function registrationFromMetadata(document: unknown): Registration {
    if (typeof document !== 'object' || document === null || Array.isArray(document)) {
        throw new LumoAuthConfigError('The MCP server metadata is not a JSON object.');
    }
    const doc = document as Record<string, unknown>;
    if (typeof doc.resource !== 'string' || doc.resource === '') {
        throw new LumoAuthConfigError("The MCP server metadata has no 'resource'.");
    }
    const algs = strings(doc.dpop_signing_alg_values_supported);
    return {
        resource: doc.resource,
        scopesSupported: strings(doc.scopes_supported),
        requireDpop: doc.dpop_bound_access_tokens_required === true,
        dpopAlgs: algs.length > 0 ? algs : [...DEFAULT_DPOP_ALGS],
        resourceName: typeof doc.resource_name === 'string' && doc.resource_name ? doc.resource_name : undefined,
        resourceDocumentation:
            typeof doc.resource_documentation === 'string' && doc.resource_documentation ? doc.resource_documentation : undefined,
        serverKeyRequired: doc.lumoauth_server_key_required === true,
    };
}

/** URL of LumoAuth's hosted metadata document for one MCP server. */
export function registrationUrl(issuer: string, serverId: string): string {
    return `${issuer.replace(/\/+$/, '')}/.well-known/oauth-protected-resource/mcp/${encodeURIComponent(serverId)}`;
}

/** What a read of the hosted registration document gave. */
export type RegistrationRead =
    | { state: 'ok'; registration: Registration }
    /** HTTP 404: LumoAuth has no active MCP server with this id. */
    | { state: 'gone' }
    /** HTTP 400: the server is registered as Public, so LumoAuth issues no tokens for it. */
    | { state: 'public' };

/**
 * Read the registration of `serverId`. Throws {@link LumoAuthNetworkError}
 * when LumoAuth cannot be reached and {@link LumoAuthConfigError} for an
 * answer that is not one of {@link RegistrationRead}.
 *
 * @param timeoutMs Give up after this time. Default: no limit.
 */
export async function readRegistration(
    issuer: string,
    serverId: string,
    fetchFn: typeof globalThis.fetch = globalThis.fetch,
    timeoutMs?: number,
): Promise<RegistrationRead> {
    const url = registrationUrl(issuer, serverId);
    let response: Response;
    try {
        response = await fetchFn(url, {
            headers: { Accept: 'application/json' },
            ...(timeoutMs === undefined ? {} : { signal: AbortSignal.timeout(timeoutMs) }),
        });
    } catch (error) {
        throw new LumoAuthNetworkError(`Cannot reach LumoAuth at ${url}: ${(error as Error).message}`, error);
    }
    if (response.status === 404) return { state: 'gone' };
    if (response.status === 400) return { state: 'public' };
    if (!response.ok) {
        throw new LumoAuthConfigError(`LumoAuth answered HTTP ${response.status} for ${url}.`);
    }
    return { state: 'ok', registration: registrationFromMetadata(await response.json()) };
}

/** Fetch and read the registration of `serverId`. */
export async function fetchRegistration(
    issuer: string,
    serverId: string,
    fetchFn: typeof globalThis.fetch = globalThis.fetch,
): Promise<Registration> {
    const read = await readRegistration(issuer, serverId, fetchFn);
    if (read.state === 'gone') {
        throw new LumoAuthConfigError(
            `LumoAuth has no active MCP server '${serverId}' at ${issuer}. Check LUMOAUTH_MCP_SERVER_ID and ` +
                "LUMOAUTH_ORG_ID: the server id is shown on the server's page under AI Agents > MCP servers.",
        );
    }
    if (read.state === 'public') {
        throw new LumoAuthConfigError(
            `MCP server '${serverId}' is registered as Public, so LumoAuth issues no tokens for it. ` +
                "Switch its authorization mode to 'OAuth 2.1 protected'.",
        );
    }
    return read.registration;
}
