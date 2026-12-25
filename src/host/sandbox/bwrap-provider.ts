import { spawnSync } from 'node:child_process';
import path from 'node:path';
import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import { validateUserId } from '../storage/paths.js';
import {
  DEFAULT_RESOURCE_LIMITS,
  detectPrlimit,
  spawnWithLimits,
  wrapWithPrlimit,
  type ResourceLimits,
} from './process-runner.js';
import {
  filterExtraEnv,
  resolveExecutionArgv,
  resolveUserSandboxDirs,
  type SandboxExecuteOptions,
  type SandboxExecuteResult,
  type SandboxProvider,
} from './provider.js';
import { commandNeedsPythonVenv, ensureUserPythonVenv } from './venv.js';

export const BWRAP_WORKSPACE_MOUNT = '/workspace';
export const BWRAP_VENV_MOUNT = '/venv';

export interface BuildBwrapArgsInput {
  readonly workspaceDir: string;
  readonly venvDir: string;
  readonly cwd?: string;
  readonly allowNetwork?: boolean;
  readonly extraEnv?: Readonly<Record<string, string>>;
  readonly argv: readonly string[];
}

/**
 * Normalize a cwd path into the `/workspace` mount namespace of `bwrap`.
 * Rejects escapes outside `/workspace`.
 */
export function resolveBwrapCwd(rawCwd: string | undefined, hostWorkspaceDir: string): string {
  if (!rawCwd || !rawCwd.trim()) return BWRAP_WORKSPACE_MOUNT;
  const trimmed = rawCwd.trim();
  if (trimmed.includes('\0')) {
    throw new Error('sandbox: invalid cwd containing NUL byte');
  }
  const hostWs = path.resolve(hostWorkspaceDir);
  if (trimmed === hostWs) return BWRAP_WORKSPACE_MOUNT;
  if (trimmed.startsWith(hostWs + path.sep)) {
    const rel = trimmed.slice(hostWs.length + 1).split(path.sep).join('/');
    const norm = path.posix.normalize(`${BWRAP_WORKSPACE_MOUNT}/${rel}`);
    if (norm !== BWRAP_WORKSPACE_MOUNT && !norm.startsWith(`${BWRAP_WORKSPACE_MOUNT}/`)) {
      throw new Error(`sandbox: access denied outside /workspace (${rawCwd})`);
    }
    return norm;
  }
  const candidate = trimmed.startsWith('/')
    ? path.posix.normalize(trimmed)
    : path.posix.normalize(`${BWRAP_WORKSPACE_MOUNT}/${trimmed}`);
  if (candidate !== BWRAP_WORKSPACE_MOUNT && !candidate.startsWith(`${BWRAP_WORKSPACE_MOUNT}/`)) {
    throw new Error(`sandbox: access denied outside /workspace (${rawCwd})`);
  }
  return candidate;
}

/**
 * Build hardened Bubblewrap (`bwrap`) argv for multi-user isolation.
 * - System mounts are strictly read-only.
 * - Only this user's `workspace` (`/workspace`) and `venv` (`/venv`) are writable.
 * - Other users' directories and host project code/secrets are completely invisible.
 * - Network is isolated (`--unshare-net`) by default.
 * - `--clearenv` wipes all host env vars, injecting only a minimal strict whitelist.
 */
export function buildBwrapArgs(input: BuildBwrapArgsInput): string[] {
  const sandboxCwd = resolveBwrapCwd(input.cwd, input.workspaceDir);
  const args: string[] = [
    // 1. Read-only system runtime mounts
    '--ro-bind', '/usr', '/usr',
    '--ro-bind', '/bin', '/bin',
    '--ro-bind', '/lib', '/lib',
    '--ro-bind-try', '/lib64', '/lib64',
    '--ro-bind-try', '/etc/ssl', '/etc/ssl',
    '--ro-bind-try', '/etc/ca-certificates', '/etc/ca-certificates',
    '--ro-bind-try', '/etc/alternatives', '/etc/alternatives',
    '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache',
    // 2. Per-user writable mounts ONLY (other users & host project completely invisible)
    '--bind', path.resolve(input.workspaceDir), BWRAP_WORKSPACE_MOUNT,
    '--bind', path.resolve(input.venvDir), BWRAP_VENV_MOUNT,
    '--chdir', sandboxCwd,
    // 3. Ephemeral tmp & isolated namespaces
    '--tmpfs', '/tmp',
    '--proc', '/proc',
    '--dev', '/dev',
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
    '--die-with-parent',
  ];

  // 4. Network isolation (default: completely disconnected, blocks host 127.0.0.1 too)
  if (input.allowNetwork === true) {
    args.push('--ro-bind-try', '/etc/resolv.conf', '/etc/resolv.conf');
    args.push('--ro-bind-try', '/etc/hosts', '/etc/hosts');
  } else {
    args.push('--unshare-net');
  }

  // 5. Environment scrubbing: wipe everything and inject strict whitelist ONLY
  args.push(
    '--clearenv',
    '--setenv', 'PATH', '/venv/bin:/usr/bin:/bin',
    '--setenv', 'HOME', BWRAP_WORKSPACE_MOUNT,
    '--setenv', 'VIRTUAL_ENV', BWRAP_VENV_MOUNT,
    '--setenv', 'LANG', 'C.UTF-8',
    '--setenv', 'PYTHONUNBUFFERED', '1',
  );

  const safeExtra = filterExtraEnv(input.extraEnv);
  for (const [k, v] of Object.entries(safeExtra)) {
    args.push('--setenv', k, v);
  }

  args.push('--', ...input.argv);
  return args;
}

export interface BwrapSandboxProviderOptions {
  readonly usersDir: string;
  readonly workspacesDir?: string;
  readonly explicitWorkspacesDir?: boolean;
  readonly bwrapBin?: string;
  readonly defaultAllowNetwork?: boolean;
  readonly defaultTimeoutMs?: number;
  readonly defaultMaxOutputBytes?: number;
  readonly resourceLimits?: ResourceLimits;
  readonly platformOverride?: NodeJS.Platform;
  readonly probeOverride?: () => boolean;
  readonly prlimitProbeOverride?: () => boolean;
  readonly ensureVenvFn?: (usersRootDir: string, userId: string, venvDirOverride?: string) => Promise<unknown>;
}

/**
 * Primary Linux-native sandbox provider powered by Bubblewrap (`bwrap`).
 * Provides mount, PID, IPC, UTS, and default network namespace isolation
 * without requiring Docker or root privileges.
 */
export class BwrapSandboxProvider implements SandboxProvider {
  readonly name = 'bwrap' as const;
  readonly workspaceMountPath = BWRAP_WORKSPACE_MOUNT;

  private readonly bwrapBin: string;
  private readonly defaultAllowNetwork: boolean;
  private readonly defaultTimeoutMs: number;
  private readonly defaultMaxOutputBytes: number;
  private readonly resourceLimits: ResourceLimits;
  private cachedAvailable: boolean | undefined;

  constructor(private readonly options: BwrapSandboxProviderOptions) {
    this.bwrapBin = options.bwrapBin ?? 'bwrap';
    this.defaultAllowNetwork = options.defaultAllowNetwork ?? false;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 30_000;
    this.defaultMaxOutputBytes = options.defaultMaxOutputBytes ?? 512 * 1024;
    this.resourceLimits = options.resourceLimits ?? DEFAULT_RESOURCE_LIMITS;
  }

  static fromConfig(config: ResolvedMultiuserConfig): BwrapSandboxProvider {
    return new BwrapSandboxProvider({
      usersDir: config.usersDir,
      workspacesDir: config.workspacesDir,
      explicitWorkspacesDir: config.explicitWorkspacesDir,
      defaultAllowNetwork: config.sandboxAllowNetwork,
      defaultTimeoutMs: config.sandboxTimeoutMs,
      defaultMaxOutputBytes: config.sandboxMaxOutputBytes,
      resourceLimits: {
        memoryLimitBytes: config.sandboxMemoryLimitBytes,
        maxProcs: config.sandboxMaxProcs,
        cpuLimitSec: config.sandboxCpuLimitSec,
      },
    });
  }

  async isAvailable(): Promise<boolean> {
    if (this.options.probeOverride) {
      return this.options.probeOverride();
    }
    if (this.cachedAvailable !== undefined) {
      return this.cachedAvailable;
    }
    const platform = this.options.platformOverride ?? process.platform;
    if (platform !== 'linux') {
      this.cachedAvailable = false;
      return false;
    }
    try {
      // Real functional probe: catches missing binary, disabled userns, or AppArmor denials
      const probeArgs = [
        '--ro-bind', '/usr', '/usr',
        '--ro-bind', '/bin', '/bin',
        '--ro-bind', '/lib', '/lib',
        '--ro-bind-try', '/lib64', '/lib64',
        '--tmpfs', '/tmp',
        '--proc', '/proc',
        '--dev', '/dev',
        '--unshare-pid',
        '--unshare-ipc',
        '--unshare-uts',
        '--unshare-net',
        '--die-with-parent',
        '--clearenv',
        '--setenv', 'PATH', '/usr/bin:/bin',
        '--',
        '/bin/sh', '-c', 'true',
      ];
      const res = spawnSync(this.bwrapBin, probeArgs, {
        timeout: 5_000,
        stdio: 'ignore',
        env: { PATH: '/usr/bin:/bin' },
      });
      this.cachedAvailable = res.status === 0;
    } catch {
      this.cachedAvailable = false;
    }
    return this.cachedAvailable;
  }

  async execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult> {
    const safeUserId = validateUserId(execOptions.userId);
    const argv = resolveExecutionArgv(execOptions);
    const dirs = resolveUserSandboxDirs(
      {
        usersDir: this.options.usersDir,
        workspacesDir: this.options.workspacesDir,
        explicitWorkspacesDir: this.options.explicitWorkspacesDir,
        createVenv: true,
      },
      safeUserId,
    );

    if (execOptions.ensurePythonVenv === true || commandNeedsPythonVenv(execOptions.command, execOptions.argv)) {
      const venvFn =
        this.options.ensureVenvFn ??
        ((root: string, uid: string, override?: string) =>
          ensureUserPythonVenv(root, uid, { venvDirOverride: override }));
      await venvFn(this.options.usersDir, safeUserId, dirs.venvDir);
    }

    const allowNetwork = execOptions.allowNetwork ?? this.defaultAllowNetwork;
    const bwrapArgs = buildBwrapArgs({
      workspaceDir: dirs.workspaceDir,
      venvDir: dirs.venvDir,
      cwd: execOptions.cwd,
      allowNetwork,
      extraEnv: execOptions.extraEnv,
      argv,
    });

    const usePrlimit = detectPrlimit(this.options.prlimitProbeOverride);
    const invocation = usePrlimit
      ? wrapWithPrlimit(this.bwrapBin, bwrapArgs, this.resourceLimits)
      : { binary: this.bwrapBin, args: bwrapArgs };

    const result = await spawnWithLimits({
      binary: invocation.binary,
      args: invocation.args,
      // Minimal outer env — NEVER pass host process.env into bwrap!
      env: { PATH: '/usr/bin:/bin' },
      stdin: execOptions.stdin,
      timeoutMs: execOptions.timeoutMs ?? this.defaultTimeoutMs,
      maxOutputBytes: execOptions.maxOutputBytes ?? this.defaultMaxOutputBytes,
      signal: execOptions.signal,
    });

    return {
      ...result,
      provider: this.name,
    };
  }
}
