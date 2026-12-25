import fs from 'node:fs';
import path from 'node:path';
import type { SandboxProviderName, UserDirectories } from '../../shared/types.js';
import { ensureUserDirectories, validateUserId } from '../storage/paths.js';

export interface SandboxExecuteOptions {
  /** Authenticated user ID (strictly validated before touching filesystem). */
  readonly userId: string;
  /** Shell command executed via `/bin/sh -c`. Provide either `command` or `argv`. */
  readonly command?: string;
  /** Direct argv array (preferred when invoking structured tools). */
  readonly argv?: readonly string[];
  /** Working directory (sandbox-relative, `/workspace/...` for mounted providers, or host workspace path). */
  readonly cwd?: string;
  /** Wall-clock timeout in ms (defaults to configured `sandboxTimeoutMs`, usually 30_000). */
  readonly timeoutMs?: number;
  /** Allow outbound network access for this command (default: false / isolated). */
  readonly allowNetwork?: boolean;
  /** Optional stdin content written to the child process before closing stdin. */
  readonly stdin?: string;
  /** Optional cancellation signal. */
  readonly signal?: AbortSignal;
  /** Per-stream output byte cap (defaults to configured `sandboxMaxOutputBytes`). */
  readonly maxOutputBytes?: number;
  /** Force lazy creation of `users/<userId>/venv` before execution. */
  readonly ensurePythonVenv?: boolean;
  /** Optional non-sensitive extra env vars (filtered against `SENSITIVE_ENV_KEY_RE`). */
  readonly extraEnv?: Readonly<Record<string, string>>;
}

export interface SandboxExecuteResult {
  readonly exitCode: number;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly aborted: boolean;
  readonly truncatedStdout: boolean;
  readonly truncatedStderr: boolean;
  readonly provider: SandboxProviderName;
}

/**
 * Pluggable multi-user sandbox execution provider interface.
 *
 * Security boundary note: regular members (`role: 'user'`) are strictly forbidden
 * from installing third-party plugins or modifying shared host MCP configurations,
 * because host-loaded plugins and MCP servers execute outside this subprocess sandbox.
 */
export interface SandboxProvider {
  readonly name: SandboxProviderName;
  /**
   * Mount point of the user's workspace inside the sandbox namespace (e.g. `'/workspace'`
   * for `bwrap`/`docker`/`podman`). `undefined` for host-path providers (`landlock`/`unsafe-local`).
   */
  readonly workspaceMountPath?: string;
  /** Functional availability probe for this host. */
  isAvailable(): Promise<boolean>;
  /** Execute one command strictly inside this user's isolated sandbox. */
  execute(options: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}

/** Regex blocking any secret-like environment variable key from entering the sandbox. */
export const SENSITIVE_ENV_KEY_RE =
  /(KEY|SECRET|TOKEN|PASS|PWD|AUTH|COOKIE|CREDENTIAL|DATABASE|DB_|DSN|PRIVATE|SESSION)/i;

/**
 * Filter optional caller-supplied environment overrides to guarantee host
 * credentials, API keys, DB strings, and session keys can never leak in.
 */
export function filterExtraEnv(
  extraEnv: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  if (!extraEnv) return {};
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(extraEnv)) {
    if (!/^[A-Z_][A-Z0-9_]*$/i.test(key)) continue;
    if (SENSITIVE_ENV_KEY_RE.test(key)) continue;
    if (typeof value !== 'string' || value.includes('\0')) continue;
    clean[key] = value;
  }
  return clean;
}

/** Build a clear Fail-Closed error message guiding the operator on how to install a sandbox. */
export function buildFailClosedMessage(details?: string): string {
  const base =
    'sandbox: 当前宿主机未检测到可用的隔离沙箱（bwrap / landlock），已按 Fail-Closed 策略拒绝执行命令。' +
    '请先安装 Bubblewrap：Debian/Ubuntu 执行 `sudo apt install bubblewrap`，RHEL/Fedora 执行 `sudo dnf install bubblewrap`；' +
    '或确认内核启用了 Landlock。' +
    '（仅限本地开发调试可显式设置环境变量 ALLOW_UNSAFE_LOCAL_EXEC=true 放行。）';
  return details ? `${base} [${details}]` : base;
}

export class SandboxUnavailableError extends Error {
  readonly code = 'SANDBOX_UNAVAILABLE';

  constructor(details?: string, message?: string) {
    super(message ?? buildFailClosedMessage(details));
    this.name = 'SandboxUnavailableError';
  }
}

/** Validate and extract the argv to run inside the sandbox. */
export function resolveExecutionArgv(options: Pick<SandboxExecuteOptions, 'command' | 'argv'>): string[] {
  if (Array.isArray(options.argv) && options.argv.length > 0) {
    return options.argv.map((a) => String(a));
  }
  if (typeof options.command === 'string' && options.command.trim().length > 0) {
    return ['/bin/sh', '-c', options.command];
  }
  throw new Error('sandbox: either command or non-empty argv is required');
}

/**
 * Resolve per-user sandbox directories consistently for both:
 * - Standard unified layout: `<usersDir>/<userId>/{workspace,workspace/uploads,venv,tmp}`
 * - Legacy explicit workspaces layout: `workspaceDir = <workspacesDir>/<userId>`,
 *   `venvDir` & `tmpDir` under `<usersDir>/<userId>/{venv,tmp}` (keeping workspace layout backwards-compatible).
 */
export function resolveUserSandboxDirs(
  options: {
    readonly usersDir: string;
    readonly workspacesDir?: string;
    readonly explicitWorkspacesDir?: boolean;
    readonly createVenv?: boolean;
  },
  userId: string,
): UserDirectories {
  const safeId = validateUserId(userId);
  if (!options.explicitWorkspacesDir || !options.workspacesDir) {
    return ensureUserDirectories(options.usersDir, safeId, { createVenv: options.createVenv });
  }

  const baseDirs = ensureUserDirectories(options.usersDir, safeId, { createVenv: options.createVenv });
  const wsRoot = path.resolve(options.workspacesDir);
  const workspaceDir = path.resolve(wsRoot, safeId);
  if (workspaceDir !== wsRoot && !workspaceDir.startsWith(wsRoot + path.sep)) {
    throw new Error(`multiuser: workspace path escape detected for "${safeId}"`);
  }
  const uploadsDir = path.join(workspaceDir, 'uploads');
  fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(workspaceDir, 0o700);
    fs.chmodSync(uploadsDir, 0o700);
  } catch {
    // Non-fatal on filesystems without POSIX chmod
  }
  return {
    userRoot: baseDirs.userRoot,
    workspaceDir,
    uploadsDir,
    venvDir: baseDirs.venvDir,
    tmpDir: baseDirs.tmpDir,
  };
}
