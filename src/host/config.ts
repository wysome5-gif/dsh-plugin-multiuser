import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  CookieSecureMode,
  MultiuserPluginConfig,
  ResolvedMultiuserConfig,
  SandboxNetworkMode,
  SandboxProviderPreference,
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

function parseProviderPreference(
  value: string | undefined,
  fallback: SandboxProviderPreference,
): SandboxProviderPreference {
  if (!value) return fallback;
  const norm = value.trim().toLowerCase();
  if (
    norm === 'auto' ||
    norm === 'bwrap' ||
    norm === 'landlock' ||
    norm === 'docker' ||
    norm === 'podman' ||
    norm === 'unsafe-local'
  ) {
    return norm;
  }
  return fallback;
}

function clampInt(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.floor(value)));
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
  '/setup',
  '/api/setup/status',
  '/api/setup/init',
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
  const dataDir = path.resolve(
    input.dataDir ?? env.DSH_MULTIUSER_DATA_DIR ?? path.join(dshHome, 'multiuser'),
  );
  const secretsDir = path.join(dataDir, 'secrets');
  const sessionKeyPath = path.join(secretsDir, 'session.key');
  const usersDir = path.join(dataDir, 'users');

  const explicitDbPath = input.dbPath ?? env.DSH_AUTH_DB_PATH;
  let dbPath: string;
  if (explicitDbPath !== undefined && explicitDbPath.trim() !== '') {
    dbPath = explicitDbPath.trim() === ':memory:' ? ':memory:' : path.resolve(explicitDbPath.trim());
  } else {
    const legacyDbPath = path.join(dataDir, 'auth.db');
    const newDbPath = path.join(dataDir, 'db', 'auth.db');
    dbPath = fs.existsSync(legacyDbPath) && !fs.existsSync(newDbPath) ? legacyDbPath : newDbPath;
  }

  const explicitWsInput = input.workspacesDir ?? env.DSH_SANDBOX_WORKSPACES_DIR;
  const explicitWorkspacesDir = Boolean(explicitWsInput && explicitWsInput.trim() !== '');
  const workspacesDir = path.resolve(
    explicitWorkspacesDir ? explicitWsInput!.trim() : usersDir,
  );

  const sessionKey = (input.sessionKey ?? env.DSH_SESSION_KEY ?? env.DSH_AUTH_SESSION_KEY)?.trim() || undefined;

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

  const sandboxMemoryLimitBytes =
    input.sandboxMemoryLimitBytes !== undefined
      ? parsePositiveInt(input.sandboxMemoryLimitBytes, 1024 * 1024 * 1024, 64 * 1024 * 1024)
      : env.DSH_SANDBOX_MEMORY_LIMIT_BYTES
        ? parsePositiveInt(env.DSH_SANDBOX_MEMORY_LIMIT_BYTES, 1024 * 1024 * 1024, 64 * 1024 * 1024)
        : env.DSH_SANDBOX_MEMORY_LIMIT_MB
          ? parsePositiveInt(env.DSH_SANDBOX_MEMORY_LIMIT_MB, 1024, 64) * 1024 * 1024
          : 1024 * 1024 * 1024;

  const sandboxMaxOutputBytes = clampInt(
    parsePositiveInt(
      input.sandboxMaxOutputBytes ?? env.DSH_SANDBOX_MAX_OUTPUT_BYTES,
      512 * 1024,
      1024,
    ),
    1024,
    4 * 1024 * 1024,
  );

  const landlockLauncherPath =
    (input.landlockLauncherPath ?? env.DSH_LANDLOCK_LAUNCHER)?.trim() || undefined;

  return {
    dataDir,
    secretsDir,
    sessionKeyPath,
    sessionKey,
    usersDir,
    explicitWorkspacesDir,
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
    sandboxProvider: parseProviderPreference(
      input.sandboxProvider ?? env.DSH_SANDBOX_PROVIDER,
      'auto',
    ),
    allowUnsafeLocalExec:
      input.allowUnsafeLocalExec ??
      parseBool(env.ALLOW_UNSAFE_LOCAL_EXEC ?? env.DSH_ALLOW_UNSAFE_LOCAL_EXEC, false),
    sandboxAllowNetwork:
      input.sandboxAllowNetwork ?? parseBool(env.DSH_SANDBOX_ALLOW_NETWORK, false),
    sandboxMemoryLimitBytes,
    sandboxMaxProcs: parsePositiveInt(input.sandboxMaxProcs ?? env.DSH_SANDBOX_MAX_PROCS, 64, 8),
    sandboxCpuLimitSec: parsePositiveInt(input.sandboxCpuLimitSec ?? env.DSH_SANDBOX_CPU_LIMIT_SEC, 30, 1),
    sandboxTimeoutMs: parsePositiveInt(input.sandboxTimeoutMs ?? env.DSH_SANDBOX_TIMEOUT_MS, 30_000, 500),
    sandboxMaxOutputBytes,
    landlockLauncherPath,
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
