import { hashSessionToken } from './password.js';
/** Extract the Cookie header from either Fetch Headers or node:http IncomingHttpHeaders. */
export function readHeader(headers, name) {
    if (typeof headers.get === 'function') {
        return headers.get(name) ?? undefined;
    }
    const record = headers;
    const raw = record[name.toLowerCase()] ?? record[name];
    if (Array.isArray(raw))
        return raw.join('; ');
    return typeof raw === 'string' ? raw : undefined;
}
/** Parse a specific cookie value from a Cookie header string. */
export function parseCookie(cookieHeader, name) {
    if (!cookieHeader)
        return undefined;
    for (const part of cookieHeader.split(';')) {
        const eq = part.indexOf('=');
        if (eq === -1)
            continue;
        const key = part.slice(0, eq).trim();
        if (key !== name)
            continue;
        const val = part.slice(eq + 1).trim();
        try {
            return decodeURIComponent(val);
        }
        catch {
            return val;
        }
    }
    return undefined;
}
/** Build a hardened Set-Cookie header value (`HttpOnly; SameSite=Lax; [Secure]`). */
export function buildSessionCookie(cookieName, token, maxAgeSeconds, secure) {
    const parts = [
        `${cookieName}=${encodeURIComponent(token)}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
        `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    ];
    if (secure)
        parts.push('Secure');
    return parts.join('; ');
}
export function shouldSetSecureCookie(mode, protocol, headers) {
    if (mode === 'true')
        return true;
    if (mode === 'false')
        return false;
    const xfProto = readHeader(headers, 'x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
    return protocol === 'https:' || xfProto === 'https';
}
export function buildPrincipalForUser(user) {
    if (user.role === 'admin') {
        return { kind: 'owner' };
    }
    const principal = {
        kind: 'dsh-user',
        userId: user.id,
        username: user.username,
        role: 'user',
    };
    return principal;
}
/**
 * Resolve the authenticated user directly from request cookies against SQLite.
 * Returns undefined if missing, expired, invalid, or user disabled.
 */
export function authenticateRequestUser(request, repo, cookieName, sessionKey) {
    const cookieHeader = readHeader(request.headers, 'cookie');
    const rawToken = parseCookie(cookieHeader, cookieName);
    if (!rawToken || rawToken.length < 16)
        return undefined;
    const tokenHash = hashSessionToken(rawToken, sessionKey);
    const found = repo.getActiveSessionWithUser(tokenHash);
    if (!found)
        return undefined;
    return { tokenHash, user: found.user };
}
/**
 * Create the DSH `connection.authentication` provider backed by SQLite sessions
 * and the live `ActiveSessionRegistry`.
 */
export function createMultiuserAuthProvider(options) {
    const { repo, connection, registry, cookieName, sessionKey } = options;
    return {
        authenticate(request) {
            const auth = authenticateRequestUser(request, repo, cookieName, sessionKey);
            if (!auth)
                return undefined;
            const existing = registry.getByTokenHash(auth.tokenHash);
            if (existing)
                return existing.peer;
            const peer = connection.createPeer({
                principal: buildPrincipalForUser(auth.user),
                interactions: 'answer',
            });
            registry.register(auth.tokenHash, auth.user.id, peer);
            return peer;
        },
    };
}
//# sourceMappingURL=provider.js.map