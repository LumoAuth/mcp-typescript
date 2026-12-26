/**
 * @lumoauth/mcp — LumoAuth authentication and authorization for MCP servers
 * built with the official TypeScript SDK (v1 `@modelcontextprotocol/sdk` and
 * v2 `@modelcontextprotocol/server`).
 *
 * ```ts
 * import { lumoAuth } from '@lumoauth/mcp';
 *
 * const auth = lumoAuth();                  // LUMOAUTH_ORG_ID + LUMOAUTH_MCP_SERVER_ID
 * app.use(auth.router());                   // RFC 9728 discovery
 * app.post('/mcp', auth.protect(), mcp);    // 401 challenge, Bearer + DPoP, req.auth
 * ```
 */

import { LumoMcpAuth, type LumoMcpAuthOptions } from './auth';

/** Create the LumoAuth integration for one MCP server. */
export function lumoAuth(options: LumoMcpAuthOptions = {}): LumoMcpAuth {
    return new LumoMcpAuth(options);
}

export {
    LumoMcpAuth,
    DEFAULT_LUMOAUTH_URL,
    headerValue,
    parseTraceparent,
    type LumoMcpAuthOptions,
    type AuthenticateOptions,
    type LumoAuthInfo,
    type ProtectOptions,
    type LumoCaller,
    type ResolvedConfig,
    type IncomingRequestLike,
    type HeadersLike,
} from './auth';
export { LumoAuthChallenge, type SimpleResponse } from './challenge';
export {
    JitTokenError,
    verifyJitToken,
    type JitTokenErrorCode,
    type VerifiedJitToken,
    type VerifyJitTokenOptions,
} from './jit';
export { challengeResponse, discoveryFetchResponse, fetchGate } from './fetch';
export { printable } from './printable';
export {
    discoveryMiddleware,
    protectMiddleware,
    writeChallenge,
    type NodeMiddleware,
    type NodeRequestLike,
    type NodeResponseLike,
    type NextFunction,
} from './node';
export {
    DEFAULT_DPOP_ALGS,
    fetchRegistration,
    readRegistration,
    registrationFromMetadata,
    registrationUrl,
    type Registration,
    type RegistrationRead,
} from './registration';
export {
    PINNED_TOOL_MEMBERS,
    TOOL_HASH_FORM,
    ToolDefinitionError,
    canonicalToolDefinition,
    toolDefinitionHash,
} from './tool-hash';
export {
    MAX_GRANTABLE_TOOL_NAME_BYTES,
    ToolInventory,
    toolNameGrantRefusal,
    toolNameGrantRefusalCode,
    type PinState,
    type ToolNameRefusalCode,
} from './inventory';
export { ServerKey } from './server-key';
export {
    LumoRuntime,
    RuntimeCallError,
    RuntimeEvents,
    parseRuntimeConfig,
    type CheckLevel,
    type Logger,
    type LogLevel,
    type PolicyAnswer,
    type PolicyQuestion,
    type RefusalEvent,
    type RefusalReason,
    type RuntimeConfig,
    type RuntimeEvent,
    type RuntimeToolConfig,
    type ToolEffect,
    type ToolOutcome,
    type ToolOutcomeEvent,
    type ToolTier,
} from './runtime';
export {
    APPROVAL_NOT_CONFIRMED_MESSAGE,
    INACTIVE_TOKEN_MESSAGE,
    KEY_REQUIRED_MESSAGE,
    NOT_CONFIGURED_MESSAGE,
    UNCHECKED_BODY_MESSAGE,
    UNREACHABLE_MESSAGE,
    authorizeToolCall,
    checkToolRules,
    filterToolList,
    keyMissing,
    policyAllowedNames,
    policyMode,
    redeemGrant,
    reportToolOutcome,
    requestCheckLevel,
    toolCallsNeedingCare,
    toolEffect,
    type AmountSource,
    type PolicyMode,
    type ToolCall,
    type ToolCallDecision,
    type ToolList,
    type ToolRefusal,
    type ToolRules,
} from './decision';
export { CallDigestError, callAmount, callDigest, canonicalCall, decimalAmount, type CallAmount } from './call-digest';
export { newTraceparent, requestTraceparent } from './trace';
export { VERSION } from './version';
export {
    matchingAudiences,
    normalizeResource,
    originOf,
    protectedResourceMetadataUrl,
    sameResource,
} from './resource';
export { capabilityCovered, missingScopes, normalizeCapability, scopeCovered } from './scopes';
export {
    InsufficientAuthorizationDetailsError,
    MCP_AUTHORIZE_SCOPE,
    ServerToken,
    ToolAccessDeniedError,
    ToolPolicy,
    VaultClient,
    authorizationDetailCovered,
    checkToolAccess,
    ensureJit,
    getAuthInfo,
    getCaller,
    guardHandler,
    lumoScopeChallenge,
    missingAuthorizationDetails,
    normalizeAuthorizationDetails,
    resolveVaultUserId,
    secureServerTools,
    type AuthorizationDetail,
    type GuardOptions,
    type SecureToolsOptions,
    type DelegatedCallPolicy,
    type ToolPolicyAnswer,
    type ToolPolicyOptions,
    type ToolAccessContext,
    type VaultToken,
    type VaultTokenOptions,
} from './tools';
