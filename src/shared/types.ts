/**
 * Shared types for dsh-plugin-multiuser (Host + Client).
 */

export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'disabled';
export type AuditResult = 'allow' | 'deny' | 'error';
export type SandboxRuntime = 'podman' | 'docker';
export type SandboxProviderName = 'bwrap' | 'landlock' | 'docker' | 'podman' | 'unsafe-local';
export type SandboxProviderPreference = 'auto' | SandboxProviderName;
export type SandboxNetworkMode = 'none' | 'restricted-proxy';
export type CookieSecureMode = 'auto' | 'true' | 'false';

/** Non-owner DSH principal attached to authenticated regular users. */
export interface MultiuserPrincipal {
  readonly kind: 'dsh-user';
  readonly userId: string;
  readonly username: string;
  readonly role: 'user';
}

/** Public user profile (never exposes passwordHash). */
export interface PublicUser {
  readonly id: string;
  readonly username: string;
  readonly role: UserRole;
  readonly status: UserStatus;
  readonly workspacePath: string;
  readonly dailyTokenLimit: number;
  readonly mustChangePassword: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface UserDirectories {
  readonly userRoot: string;
  readonly workspaceDir: string;
  readonly uploadsDir: string;
  readonly venvDir: string;
  readonly tmpDir: string;
}

export interface ModelGrant {
  readonly id: number;
  readonly userId: string;
  readonly providerId: string;
  readonly modelId: string;
  readonly isDefault: boolean;
}

export interface PluginGrant {
  readonly id: number;
  readonly userId: string;
  readonly pluginId: string;
  readonly allowedTools: '*' | string[];
}

export interface DailyUsageRecord {
  readonly userId: string;
  readonly username?: string;
  readonly usageDate: string;
  readonly promptTokens: number;
  readonly completionTokens: number;
  readonly totalTokens: number;
}

export interface AuditLogRecord {
  readonly id: number;
  readonly timestamp: number;
  readonly userId: string | null;
  readonly action: string;
  readonly target: string | null;
  readonly result: AuditResult;
  readonly meta: Record<string, unknown> | null;
}

/** UI flags projected into the browser page via webserver/index-inject. */
export interface MultiuserUiFlags {
  readonly showPluginManager: boolean;
  readonly showPluginMarket: boolean;
  readonly showModelSettings: boolean;
  readonly showCredentialsSettings: boolean;
  readonly showAdminPanel: boolean;
  readonly showExecHostSelector: boolean;
  readonly sandboxEnabled: boolean;
}

/** Snapshot injected as `globalThis.__DSH_MULTIUSER__`. */
export interface MultiuserSnapshot {
  readonly userId: string;
  readonly username: string;
  readonly role: UserRole;
  readonly mustChangePassword: boolean;
  readonly dailyTokenLimit: number;
  readonly uiFlags: MultiuserUiFlags;
}

/** 3-layer plugin authorization architecture. */
export type PluginLayer = 'system_core' | 'admin_only' | 'business';

/** Business capability groups for regular-user plugin authorization. */
export type BusinessPluginGroup =
  | 'basic_chat'
  | 'sandbox_exec'
  | 'network_web'
  | 'third_party_mcp'
  | 'unclassified';

/** Honest 4-tier plugin risk rating (unknown plugins MUST be `unverified`, never `safe`). */
export type PluginRiskLevel = 'safe' | 'network' | 'unverified' | 'forbidden';

export interface InstalledPluginInfo {
  readonly id: string;
  readonly name: string;
  readonly moduleName?: string;
  readonly description: string;
  readonly enabled?: boolean;
  readonly layer: PluginLayer;
  readonly group?: BusinessPluginGroup;
  readonly riskLevel: PluginRiskLevel;
  readonly riskReason?: string;
  readonly capabilities: readonly string[];
  readonly tools: readonly string[];
  /** Whether admins are permitted to grant this plugin to regular users. */
  readonly grantable: boolean;
  /** Whether this plugin is part of the recommended base set for regular users. */
  readonly recommended?: boolean;
}

export interface CatalogModelInfo {
  readonly providerId: string;
  readonly modelId: string;
  readonly displayName?: string;
}

export interface MultiuserPluginConfig {
  /** Unified plugin data root directory (default: env DSH_MULTIUSER_DATA_DIR or $DSH_HOME/multiuser). */
  dataDir?: string;
  /** Optional explicit session signing/HMAC key override (default: env DSH_SESSION_KEY or <dataDir>/secrets/session.key). */
  sessionKey?: string;
  /** Path to SQLite database file (default: env DSH_AUTH_DB_PATH or <dataDir>/db/auth.db). */
  dbPath?: string;
  /** Root directory containing per-user workspace mounts. */
  workspacesDir?: string;
  /** Initial admin username if users table is empty. */
  initAdminUser?: string;
  /** Initial admin password if users table is empty. */
  initAdminPass?: string;
  /** Cookie name for session token. */
  cookieName?: string;
  /** Cookie Secure flag policy. */
  cookieSecure?: CookieSecureMode;
  /** Session lifetime in hours. */
  sessionTtlHours?: number;
  /** Fail-closed startup self-check; abort boot if critical hooks cannot register. */
  failClosed?: boolean;
  /** Sliding window length for login rate limiting (ms). */
  rateLimitWindowMs?: number;
  /** Max failed login attempts per window before lock. */
  rateLimitMaxAttempts?: number;
  /** Account/IP lock duration after exceeding max attempts (ms). */
  rateLimitLockMs?: number;
  /** Enable per-user sandbox execution. When false, disables bash/fs for regular users. */
  sandboxEnabled?: boolean;
  /** Sandbox provider preference: 'auto' (bwrap -> landlock -> fail-closed), or explicit provider. */
  sandboxProvider?: SandboxProviderPreference;
  /** Dev-only opt-in to allow bare host execution when no sandbox is available (ALLOW_UNSAFE_LOCAL_EXEC). */
  allowUnsafeLocalExec?: boolean;
  /** Allow network access inside sandbox by default (false = isolated via --unshare-net). */
  sandboxAllowNetwork?: boolean;
  /** Hard memory limit in bytes for prlimit wrapper (default 1 GiB). */
  sandboxMemoryLimitBytes?: number;
  /** Max process count limit for prlimit wrapper (default 64). */
  sandboxMaxProcs?: number;
  /** Hard CPU time limit in seconds for prlimit wrapper (default 30s). */
  sandboxCpuLimitSec?: number;
  /** Hard wall-clock command timeout in ms (default 30_000ms). */
  sandboxTimeoutMs?: number;
  /** Max stdout/stderr bytes captured per stream before truncation (default 512 KiB). */
  sandboxMaxOutputBytes?: number;
  /** Optional explicit path to a landlock-run launcher binary. */
  landlockLauncherPath?: string;
  /** Legacy container runtime binary (used only when sandboxProvider is 'docker' or 'podman'). */
  sandboxRuntime?: SandboxRuntime;
  /** Container image for per-user sandboxes. */
  sandboxImage?: string;
  /** Idle timeout before auto-stopping a user container (minutes). */
  sandboxIdleTimeoutMin?: number;
  /** Network mode: 'none' (default isolated) or 'restricted-proxy'. */
  sandboxNetworkMode?: SandboxNetworkMode;
  /** Proxy URL required when sandboxNetworkMode === 'restricted-proxy'. */
  sandboxProxyUrl?: string;
  /** Path to dsh daemon entry inside the sandbox image. */
  sandboxDaemonPath?: string;
  /** Max file upload size in bytes for /files/upload. */
  maxUploadBytes?: number;
  /** Hard-coded optional list of high-risk plugins explicitly marked unsafe for regular users. */
  dangerousPlugins?: string[];
  /** Custom password-free login paths allowed without session cookie. */
  publicPaths?: string[];
}

export interface ResolvedMultiuserConfig {
  readonly dataDir: string;
  readonly secretsDir: string;
  readonly sessionKeyPath: string;
  readonly sessionKey?: string;
  readonly usersDir: string;
  readonly explicitWorkspacesDir: boolean;
  readonly dbPath: string;
  readonly workspacesDir: string;
  readonly initAdminUser?: string;
  readonly initAdminPass?: string;
  readonly cookieName: string;
  readonly cookieSecure: CookieSecureMode;
  readonly sessionTtlHours: number;
  readonly failClosed: boolean;
  readonly rateLimitWindowMs: number;
  readonly rateLimitMaxAttempts: number;
  readonly rateLimitLockMs: number;
  readonly sandboxEnabled: boolean;
  readonly sandboxProvider: SandboxProviderPreference;
  readonly allowUnsafeLocalExec: boolean;
  readonly sandboxAllowNetwork: boolean;
  readonly sandboxMemoryLimitBytes: number;
  readonly sandboxMaxProcs: number;
  readonly sandboxCpuLimitSec: number;
  readonly sandboxTimeoutMs: number;
  readonly sandboxMaxOutputBytes: number;
  readonly landlockLauncherPath?: string;
  readonly sandboxRuntime: SandboxRuntime;
  readonly sandboxImage: string;
  readonly sandboxIdleTimeoutMin: number;
  readonly sandboxNetworkMode: SandboxNetworkMode;
  readonly sandboxProxyUrl?: string;
  readonly sandboxDaemonPath: string;
  readonly maxUploadBytes: number;
  readonly dangerousPlugins: readonly string[];
  readonly publicPaths: readonly string[];
}

export function buildUiFlags(role: UserRole, sandboxEnabled: boolean): MultiuserUiFlags {
  if (role === 'admin') {
    return {
      showPluginManager: true,
      showPluginMarket: true,
      showModelSettings: true,
      showCredentialsSettings: true,
      showAdminPanel: true,
      showExecHostSelector: true,
      sandboxEnabled,
    };
  }
  return {
    showPluginManager: false,
    showPluginMarket: false,
    showModelSettings: false,
    showCredentialsSettings: false,
    showAdminPanel: false,
    showExecHostSelector: false,
    sandboxEnabled,
  };
}
