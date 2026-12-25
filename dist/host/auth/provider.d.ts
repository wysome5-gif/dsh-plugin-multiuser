import type { CookieSecureMode, PublicUser } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshAuthenticationProvider, DshConnectionService, DshPrincipal, DshTrustRequest } from '../types/dsh-ambient.js';
import type { ActiveSessionRegistry } from './session-registry.js';
/** Extract the Cookie header from either Fetch Headers or node:http IncomingHttpHeaders. */
export declare function readHeader(headers: Headers | Readonly<Record<string, string | readonly string[] | undefined>>, name: string): string | undefined;
/** Parse a specific cookie value from a Cookie header string. */
export declare function parseCookie(cookieHeader: string | undefined, name: string): string | undefined;
/** Build a hardened Set-Cookie header value (`HttpOnly; SameSite=Lax; [Secure]`). */
export declare function buildSessionCookie(cookieName: string, token: string, maxAgeSeconds: number, secure: boolean): string;
export declare function shouldSetSecureCookie(mode: CookieSecureMode, protocol: string | undefined, headers: Headers | Readonly<Record<string, string | readonly string[] | undefined>>): boolean;
export declare function buildPrincipalForUser(user: PublicUser): DshPrincipal;
/**
 * Resolve the authenticated user directly from request cookies against SQLite.
 * Returns undefined if missing, expired, invalid, or user disabled.
 */
export declare function authenticateRequestUser(request: DshTrustRequest, repo: MultiuserRepository, cookieName: string, sessionKey?: string): {
    tokenHash: string;
    user: PublicUser;
} | undefined;
/**
 * Create the DSH `connection.authentication` provider backed by SQLite sessions
 * and the live `ActiveSessionRegistry`.
 */
export declare function createMultiuserAuthProvider(options: {
    repo: MultiuserRepository;
    connection: DshConnectionService;
    registry: ActiveSessionRegistry;
    cookieName: string;
    sessionKey?: string;
}): DshAuthenticationProvider;
