import type {
  CookieSecureMode,
  MultiuserPrincipal,
  PublicUser,
} from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type {
  DshAuthenticationProvider,
  DshConnectionService,
  DshPeerScope,
  DshPrincipal,
  DshTrustRequest,
} from '../types/dsh-ambient.js';
import { hashSessionToken } from './password.js';
import type { ActiveSessionRegistry } from './session-registry.js';

/** Extract the Cookie header from either Fetch Headers or node:http IncomingHttpHeaders. */
export function readHeader(
  headers: Headers | Readonly<Record<string, string | readonly string[] | undefined>>,
  name: string,
): string | undefined {
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(name) ?? undefined;
  }
  const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
  const raw = record[name.toLowerCase()] ?? record[name];
  if (Array.isArray(raw)) return raw.join('; ');
  return typeof raw === 'string' ? raw : undefined;
}

/** Parse a specific cookie value from a Cookie header string. */
export function parseCookie(cookieHeader: string | undefined, name: string): string | undefined {
  if (!cookieHeader) return undefined;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    if (key !== name) continue;
    const val = part.slice(eq + 1).trim();
    try {
      return decodeURIComponent(val);
    } catch {
      return val;
    }
  }
  return undefined;
}

/** Build a hardened Set-Cookie header value (`HttpOnly; SameSite=Lax; [Secure]`). */
export function buildSessionCookie(
  cookieName: string,
  token: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${cookieName}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

export function shouldSetSecureCookie(
  mode: CookieSecureMode,
  protocol: string | undefined,
  headers: Headers | Readonly<Record<string, string | readonly string[] | undefined>>,
): boolean {
  if (mode === 'true') return true;
  if (mode === 'false') return false;
  const xfProto = readHeader(headers, 'x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
  return protocol === 'https:' || xfProto === 'https';
}

export function buildPrincipalForUser(user: PublicUser): DshPrincipal {
  if (user.role === 'admin') {
    return { kind: 'owner' };
  }
  const principal: MultiuserPrincipal = {
    kind: 'dsh-user',
    userId: user.id,
    username: user.username,
    role: 'user',
  };
  return principal as unknown as DshPrincipal;
}

/**
 * Resolve the authenticated user directly from request cookies against SQLite.
 * Returns undefined if missing, expired, invalid, or user disabled.
 */
export function authenticateRequestUser(
  request: DshTrustRequest,
  repo: MultiuserRepository,
  cookieName: string,
  sessionKey?: string,
): { tokenHash: string; user: PublicUser } | undefined {
  const cookieHeader = readHeader(request.headers, 'cookie');
  const rawToken = parseCookie(cookieHeader, cookieName);
  if (!rawToken || rawToken.length < 16) return undefined;
  const tokenHash = hashSessionToken(rawToken, sessionKey);
  const found = repo.getActiveSessionWithUser(tokenHash);
  if (!found) return undefined;
  return { tokenHash, user: found.user };
}

/**
 * Create the DSH `connection.authentication` provider backed by SQLite sessions
 * and the live `ActiveSessionRegistry`.
 */
export function createMultiuserAuthProvider(options: {
  repo: MultiuserRepository;
  connection: DshConnectionService;
  registry: ActiveSessionRegistry;
  cookieName: string;
  sessionKey?: string;
}): DshAuthenticationProvider {
  const { repo, connection, registry, cookieName, sessionKey } = options;
  return {
    authenticate(request: DshTrustRequest): DshPeerScope | undefined {
      const auth = authenticateRequestUser(request, repo, cookieName, sessionKey);
      if (!auth) return undefined;

      const existing = registry.getByTokenHash(auth.tokenHash);
      if (existing) return existing.peer;

      const peer = connection.createPeer({
        principal: buildPrincipalForUser(auth.user),
        interactions: 'answer',
      });
      registry.register(auth.tokenHash, auth.user.id, peer);
      return peer;
    },
  };
}
