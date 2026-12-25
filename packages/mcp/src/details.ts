/**
 * RFC 9396 `authorization_details`: the shape of an approval (JIT) and the
 * rule that says whether a granted entry covers a required one.
 */

/** RFC 9396 Rich Authorization Requests entry. */
export interface AuthorizationDetail {
    type: string;
    actions?: string[];
    locations?: string[];
    identifier?: string;
    [key: string]: unknown;
}

export function normalizeAuthorizationDetails(
    spec: string | AuthorizationDetail | AuthorizationDetail[],
): AuthorizationDetail[] {
    if (typeof spec === 'string') {
        return [{ type: spec.trim() }];
    }
    const list = Array.isArray(spec) ? spec : [spec];
    return list
        .filter((item): item is AuthorizationDetail => typeof item === 'object' && item !== null && typeof item.type === 'string')
        .map((item) => {
            const clean: AuthorizationDetail = { type: item.type.trim() };
            if (Array.isArray(item.actions) && item.actions.length > 0) {
                clean.actions = item.actions.map((a) => String(a).trim()).filter(Boolean);
            }
            if (Array.isArray(item.locations) && item.locations.length > 0) {
                clean.locations = item.locations.map((l) => String(l).trim()).filter(Boolean);
            }
            if (typeof item.identifier === 'string' && item.identifier.trim()) {
                clean.identifier = item.identifier.trim();
            }
            return clean;
        });
}

/** `true` when at least one entry in `granted` covers `required`. */
export function authorizationDetailCovered(
    required: AuthorizationDetail,
    granted: readonly AuthorizationDetail[],
): boolean {
    return granted.some((entry) => {
        if (!entry || typeof entry.type !== 'string') return false;
        if (entry.type !== required.type && entry.type !== '*') return false;
        if (Array.isArray(required.actions) && required.actions.length > 0) {
            if (!Array.isArray(entry.actions)) return false;
            const actionsSet = new Set(entry.actions.map(String));
            if (!actionsSet.has('*') && !required.actions.every((a) => actionsSet.has(a))) return false;
        }
        if (Array.isArray(required.locations) && required.locations.length > 0) {
            if (!Array.isArray(entry.locations)) return false;
            const locSet = new Set(entry.locations.map(String));
            if (!locSet.has('*') && !required.locations.every((l) => locSet.has(l))) return false;
        }
        if (typeof required.identifier === 'string' && required.identifier) {
            if (entry.identifier !== required.identifier && entry.identifier !== '*') return false;
        }
        return true;
    });
}

/** Return the entries of `required` that `granted` does not cover. */
export function missingAuthorizationDetails(
    required: readonly AuthorizationDetail[],
    granted: readonly AuthorizationDetail[],
): AuthorizationDetail[] {
    return required.filter((req) => !authorizationDetailCovered(req, granted));
}
