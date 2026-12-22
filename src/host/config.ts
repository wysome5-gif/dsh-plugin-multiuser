import os from 'node:os';
import path from 'node:path';
import type {
  CookieSecureMode,
  MultiuserPluginConfig,
  ResolvedMultiuserConfig,
  SandboxNetworkMode,
  SandboxRuntime,
} from '../shared/types.js';

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  const norm = value.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(norm)) return true;
  if (['0', 'false', 'no', 'off'].includes(norm)) return false;
  return fallback;
}

function parsePositiveInt(value: string | number | undefined, fallback: number, min = 1): number {
  const n = typeof value === 'number' ? value : value ? Number.parseInt(value, 10) : NaN;
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.floor(n);
}

function parseRuntime(value: string | undefined, fallback: SandboxRuntime): SandboxRuntime {
  if (value === 'podman' || value === 'docker') return value;
  return fallback;
}

function parseNetworkMode(value: string | undefined, fallback: SandboxNetworkMode): SandboxNetworkMode {
  if (value === 'none' || value === 'restricted-proxy') return value;
  return fallback;
}

function parseCookieSecure(value: string | undefined, fallback: CookieSecureMode): CookieSecureMode {
  if (value === 'auto' || value === 'true' || value === 'false') return value;
  return fallback;
}

export const DEFAULT_PUBLIC_PATHS: readonly string[] = Object.freeze([
  '/auth/login',
  '/auth/logout',
  '/auth/me',
  '/auth/password',
  '/auth/assets/',
  '/favicon.ico',
]);

export function resolveConfig(
  input: MultiuserPluginConfig = {},
  env: NodeJS.ProcessEnv = process.env,
): ResolvedMultiuserConfig {
  const dshHome = env.DSH_HOME?.trim() || path.join(os.homedir(), '.dsh');
  const defaultBaseDir = path.join(dshHome, 'multiuser');

  const dbPath = path.resolve(
    input.dbPath ?? env.DSH_AUTH_DB_PATH ?? path.join(defaultBaseDir, 'auth.db'),
  );
  const workspacesDir = path.resolve(
    input.workspacesDir ?? env.DSH_SANDBOX_WORKSPACES_DIR ?? path.join(defaultBaseDir, 'workspaces'),
  );
  const cookieName = (input.cookieName ?? env.DSH_AUTH_COOKIE_NAME ?? 'dsh_session').trim();
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(cookieName)) {
    throw new Error(`multiuser: invalid cookieName "${cookieName}"`);
  }

  const sandboxNetworkMode = parseNetworkMode(
    input.sandboxNetworkMode ?? env.DSH_SANDBOX_NETWORK_MODE,
    'none',
  );
  const sandboxProxyUrl = (input.sandboxProxyUrl ?? env.DSH_SANDBOX_PROXY_URL)?.trim() || undefined;
  if (sandboxNetworkMode === 'restricted-proxy' && !sandboxProxyUrl) {
    throw new Error('multiuser: sandboxProxyUrl is required when sandboxNetworkMode is "restricted-proxy"');
  }
  if (sandboxProxyUrl) {
    const parsed = new URL(sandboxProxyUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`multiuser: invalid sandboxProxyUrl protocol "${parsed.protocol}"`);
    }
  }

  const daemonPath = (input.sandboxDaemonPath ?? env.DSH_SANDBOX_DAEMON_PATH ?? '/opt/dsh-daemon/daemon.js').trim();
  if (!path.isAbsolute(daemonPath)) {
    throw new Error(`multiuser: sandboxDaemonPath must be absolute, got "${daemonPath}"`);
  }

  const publicPaths = Array.from(new Set([...DEFAULT_PUBLIC_PATHS, ...(input.publicPaths ?? [])]));

  return {
    dbPath,
    workspacesDir,
    initAdminUser: input.initAdminUser ?? env.DSH_INIT_ADMIN_USER,
    initAdminPass: input.initAdminPass ?? env.DSH_INIT_ADMIN_PASS,
    cookieName,
    cookieSecure: parseCookieSecure(input.cookieSecure ?? env.DSH_AUTH_COOKIE_SECURE, 'auto'),
    sessionTtlHours: parsePositiveInt(input.sessionTtlHours ?? env.DSH_AUTH_SESSION_TTL_HOURS, 168),
    failClosed: input.failClosed ?? true,
    rateLimitWindowMs: parsePositiveInt(input.rateLimitWindowMs, 5 * 60 * 1000, 1000),
    rateLimitMaxAttempts: parsePositiveInt(input.rateLimitMaxAttempts, 5, 1),
    rateLimitLockMs: parsePositiveInt(input.rateLimitLockMs, 15 * 60 * 1000, 1000),
    sandboxEnabled: input.sandboxEnabled ?? parseBool(env.DSH_SANDBOX_ENABLED, true),
    sandboxRuntime: parseRuntime(input.sandboxRuntime ?? env.DSH_SANDBOX_RUNTIME, 'podman'),
    sandboxImage: (input.sandboxImage ?? env.DSH_SANDBOX_IMAGE ?? 'dsh-user-sandbox:latest').trim(),
    sandboxIdleTimeoutMin: parsePositiveInt(
      input.sandboxIdleTimeoutMin ?? env.DSH_SANDBOX_IDLE_TIMEOUT_MIN,
      30,
      1,
    ),
    sandboxNetworkMode,
    sandboxProxyUrl,
    sandboxDaemonPath: daemonPath,
    maxUploadBytes: parsePositiveInt(input.maxUploadBytes ?? env.DSH_MAX_UPLOAD_BYTES, 20 * 1024 * 1024, 1024),
    dangerousPlugins: Object.freeze(input.dangerousPlugins ?? []),
    publicPaths: Object.freeze(publicPaths),
  };
}
