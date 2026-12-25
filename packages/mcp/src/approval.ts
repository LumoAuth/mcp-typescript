import type { LumoMcpAuth } from './auth';
import type { AuthorizationDetail } from './details';

/**
 * The approval that a verified caller holds: the just-in-time grant of the
 * `X-LumoAuth-Jit-Token` header.
 *
 * Only that token counts for an approval rule (`jit`, `ensureJit()`, the
 * rule `ask` of LumoAuth). LumoAuth issues it for one approved request, and
 * the package confirms it with LumoAuth for each call (see `redeemGrant` in
 * ./decision). `authorization_details` that the access token itself carries
 * are a standing consent from sign-in: LumoAuth cannot bind them to a call
 * or count their uses, so they satisfy no approval rule. They stay readable
 * in `caller.authorizationDetails`.
 *
 * The JIT token is a credential, so it is kept beside the caller in this
 * module and not on the caller object, which tool handlers receive and may
 * log. The access token is not kept here: it is never sent to `jit/redeem`.
 */
export interface ApprovalSource {
    /** The integration that verified the caller. */
    auth: LumoMcpAuth;
    /** The verified token of the `X-LumoAuth-Jit-Token` header, when one was sent and accepted. */
    jitToken?: string;
    /** The `authorization_details` of that token. Empty without one. */
    jitDetails: AuthorizationDetail[];
}

const sources = new WeakMap<object, ApprovalSource>();

export function rememberApprovalSource(caller: object, source: ApprovalSource): void {
    sources.set(caller, source);
}

export function approvalSourceOf(caller: object): ApprovalSource | undefined {
    return sources.get(caller);
}

/**
 * The approvals that count for an approval rule: the entries of the
 * caller's JIT token. Empty for a caller without one, and for a caller
 * object that did not come from `authenticate()`.
 */
export function approvalsOf(caller: object): AuthorizationDetail[] {
    const source = sources.get(caller);
    return source?.jitToken ? source.jitDetails : [];
}
