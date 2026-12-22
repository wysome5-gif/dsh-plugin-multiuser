/**
 * Shared types for dsh-plugin-multiuser (Host + Client).
 */

export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'disabled';
export type AuditResult = 'allow' | 'deny' | 'error';
export type SandboxRuntime = 'podman' | 'docker';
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

export type PluginCategory = 'base' | 'sandbox' | 'extension' | 'dangerous' | 'system-internal';
export type PluginRiskLevel = 'safe' | 'sandbox' | 'http' | 'dangerous-local' | 'blocked';

export interface InstalledPluginInfo {
  readonly id: string;
  readonly name: string;
  readonly moduleName?: string;
  readonly description?: string;
  readonly enabled?: boolean;
  readonly category: PluginCategory;
  readonly riskLevel: PluginRiskLevel;
  readonly riskReason?: string;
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
  /** Path to SQLite database file (default: env DSH_AUTH_DB_PATH or $DSH_HOME/multiuser/auth.db). */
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
  /** Enable per-user container sandbox (Phase 2). When false, Phase 1 disables bash/fs for regular users. */
  sandboxEnabled?: boolean;
  /** Container runtime binary: podman (recommended rootless) or docker. */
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
