import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedMultiuserConfig, UserDirectories } from '../../shared/types.js';
import { resolveSafeUserPath, validateUserId } from '../storage/paths.js';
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

/** Default system read-only allow-list for multi-user Landlock confinement (NEVER `--ro /`). */
export const LANDLOCK_READ_ONLY_SYSTEM_PATHS: readonly string[] = Object.freeze([
  '/usr',
  '/bin',
  '/lib',
  '/lib64',
  '/etc/ssl',
  '/etc/ca-certificates',
  '/etc/alternatives',
  '/etc/ld.so.cache',
  '/etc/ld.so.conf',
  '/etc/ld.so.conf.d',
  '/proc/self',
  '/dev/urandom',
  '/dev/zero',
]);

export const LANDLOCK_NETWORK_READ_ONLY_PATHS: readonly string[] = Object.freeze([
  '/etc/resolv.conf',
  '/etc/hosts',
]);

export interface BuildLandlockArgsInput {
  readonly workspaceDir: string;
  readonly venvDir: string;
  readonly tmpDir: string;
  readonly allowNetwork?: boolean;
  readonly argv: readonly string[];
  readonly existsFn?: (p: string) => boolean;
}

/**
 * Build strict multi-user Landlock launcher arguments (`--ro <path>` / `--rw <path> -- <argv>`).
 * Unlike single-user Landlock (`--ro /`), this NEVER grants read access to `/` so other users'
 * directories, host `.env` files, and `secrets/session.key` are completely inaccessible.
 */
export function buildLandlockArgs(input: BuildLandlockArgsInput): string[] {
  const exists = input.existsFn ?? ((p: string) => fs.existsSync(p));
  const args: string[] = [];

  for (const roPath of LANDLOCK_READ_ONLY_SYSTEM_PATHS) {
    if (exists(roPath)) {
      args.push('--ro', roPath);
    }
  }
  if (input.allowNetwork === true) {
    for (const netPath of LANDLOCK_NETWORK_READ_ONLY_PATHS) {
      if (exists(netPath)) {
        args.push('--ro', netPath);
      }
    }
  }

  args.push('--rw', path.resolve(input.workspaceDir));
  args.push('--rw', path.resolve(input.venvDir));
  args.push('--rw', path.resolve(input.tmpDir));
  if (exists('/dev/null')) {
    args.push('--rw', '/dev/null');
  }

  args.push('--', ...input.argv);
  return args;
}

/**
 * Build scrubbed environment for Landlock / host-path sandbox execution.
 * Completely drops all host secrets and points `HOME` & `TMPDIR` to user private dirs.
 */
export function buildLandlockEnv(
  dirs: Pick<UserDirectories, 'workspaceDir' | 'venvDir' | 'tmpDir'>,
  extraEnv?: Readonly<Record<string, string>>,
): Record<string, string> {
  const safeExtra = filterExtraEnv(extraEnv);
  return {
    PATH: `${path.resolve(dirs.venvDir)}/bin:/usr/bin:/bin`,
    HOME: path.resolve(dirs.workspaceDir),
    TMPDIR: path.resolve(dirs.tmpDir),
    VIRTUAL_ENV: path.resolve(dirs.venvDir),
    LANG: 'C.UTF-8',
    PYTHONUNBUFFERED: '1',
    ...safeExtra,
  };
}

/**
 * Locate the `landlock-run` launcher binary:
 * 1. Explicit configured path (`DSH_LANDLOCK_LAUNCHER`).
 * 2. Host DSH 0.3.0-rc.5 built-in `@deepseek-ai/node-addon-system/landlock-run` (zero npm dep).
 * 3. `landlock-run` on `PATH`.
 */
export async function resolveLandlockLauncher(explicitPath?: string): Promise<string | undefined> {
  if (explicitPath && explicitPath.trim()) {
    const resolved = path.resolve(explicitPath.trim());
    if (fs.existsSync(resolved)) return resolved;
    return undefined;
  }

  // Dynamically probe DSH's bundled prebuilt Landlock launcher without declaring a hard dependency
  try {
    const specifier = '@deepseek-ai/node-addon-system/landlock-run';
    const mod = (await import(specifier)) as { launcherPath?: () => string };
    if (typeof mod.launcherPath === 'function') {
      const candidate = mod.launcherPath();
      if (candidate && fs.existsSync(candidate)) {
        return candidate;
      }
    }
  } catch {
    // Running standalone outside DSH or platform package absent — try PATH
  }

  const pathDirs = (process.env.PATH ?? '/usr/bin:/bin').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const candidate = path.join(dir, 'landlock-run');
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // continue
    }
  }
  return undefined;
}

export interface LandlockSandboxProviderOptions {
  readonly usersDir: string;
  readonly workspacesDir?: string;
  readonly explicitWorkspacesDir?: boolean;
  readonly launcherPath?: string;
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
 * Fallback Linux-native sandbox provider powered by Landlock LSM (`landlock-run`).
 * Reuses DSH `0.3.0-rc.5`'s prebuilt `landlock-run` launcher when available, with a
 * strict multi-user allow-list (system RO, only user's workspace/venv/tmp RW, everything else denied)
 * and scrubbed environment.
 */
export class LandlockSandboxProvider implements SandboxProvider {
  readonly name = 'landlock' as const;
  readonly workspaceMountPath = undefined;

  private readonly defaultAllowNetwork: boolean;
  private readonly defaultTimeoutMs: number;
  private readonly defaultMaxOutputBytes: number;
  private readonly resourceLimits: ResourceLimits;
  private resolvedLauncher: string | undefined;
  private cachedAvailable: boolean | undefined;

  constructor(private readonly options: LandlockSandboxProviderOptions) {
    this.defaultAllowNetwork = options.defaultAllowNetwork ?? false;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 30_000;
    this.defaultMaxOutputBytes = options.defaultMaxOutputBytes ?? 512 * 1024;
    this.resourceLimits = options.resourceLimits ?? DEFAULT_RESOURCE_LIMITS;
  }

  static fromConfig(config: ResolvedMultiuserConfig): LandlockSandboxProvider {
    return new LandlockSandboxProvider({
      usersDir: config.usersDir,
      workspacesDir: config.workspacesDir,
      explicitWorkspacesDir: config.explicitWorkspacesDir,
      launcherPath: config.landlockLauncherPath,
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
    const launcher = await resolveLandlockLauncher(this.options.launcherPath);
    if (!launcher) {
      this.cachedAvailable = false;
      return false;
    }
    try {
      const res = spawnSync(launcher, ['--probe'], {
        timeout: 5_000,
        stdio: 'pipe',
        env: { PATH: '/usr/bin:/bin' },
      });
      if (res.status === 0) {
        this.resolvedLauncher = launcher;
        this.cachedAvailable = true;
        return true;
      }
    } catch {
      // probe failed
    }
    this.cachedAvailable = false;
    return false;
  }

  private resolveSafeCwd(rawCwd: string | undefined, dirs: UserDirectories, safeUserId: string): string {
    if (!rawCwd || !rawCwd.trim()) return dirs.workspaceDir;
    const trimmed = rawCwd.trim();
    const wsReal = fs.realpathSync(dirs.workspaceDir);
    if (trimmed === dirs.workspaceDir || trimmed === wsReal || trimmed === '/workspace') {
      return wsReal;
    }
    if (trimmed.startsWith('/workspace/')) {
      const rel = trimmed.slice('/workspace/'.length);
      return this.options.explicitWorkspacesDir
        ? this.safeResolveUnderExplicitWs(wsReal, rel)
        : resolveSafeUserPath(this.options.usersDir, safeUserId, rel, 'workspace');
    }
    if (path.isAbsolute(trimmed)) {
      const norm = path.resolve(trimmed);
      if (norm.startsWith(wsReal + path.sep)) {
        const rel = path.relative(wsReal, norm);
        return this.options.explicitWorkspacesDir
          ? this.safeResolveUnderExplicitWs(wsReal, rel)
          : resolveSafeUserPath(this.options.usersDir, safeUserId, rel, 'workspace');
      }
      throw new Error(`sandbox: access denied outside workspace (${rawCwd})`);
    }
    return this.options.explicitWorkspacesDir
      ? this.safeResolveUnderExplicitWs(wsReal, trimmed)
      : resolveSafeUserPath(this.options.usersDir, safeUserId, trimmed, 'workspace');
  }

  private safeResolveUnderExplicitWs(wsReal: string, rel: string): string {
    const candidate = path.resolve(wsReal, rel);
    if (candidate !== wsReal && !candidate.startsWith(wsReal + path.sep)) {
      throw new Error(`sandbox: path traversal denied (${rel})`);
    }
    if (fs.existsSync(candidate)) {
      const real = fs.realpathSync(candidate);
      if (real !== wsReal && !real.startsWith(wsReal + path.sep)) {
        throw new Error(`sandbox: symlink escape denied (${rel})`);
      }
      return real;
    }
    return candidate;
  }

  async execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult> {
    const safeUserId = validateUserId(execOptions.userId);
    const launcher = this.resolvedLauncher ?? (await resolveLandlockLauncher(this.options.launcherPath));
    if (!launcher) {
      throw new Error('sandbox: landlock-run launcher is unavailable on this host');
    }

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

    const cwd = this.resolveSafeCwd(execOptions.cwd, dirs, safeUserId);
    const allowNetwork = execOptions.allowNetwork ?? this.defaultAllowNetwork;
    const landlockArgs = buildLandlockArgs({
      workspaceDir: dirs.workspaceDir,
      venvDir: dirs.venvDir,
      tmpDir: dirs.tmpDir,
      allowNetwork,
      argv,
    });
    const env = buildLandlockEnv(dirs, execOptions.extraEnv);

    const usePrlimit = detectPrlimit(this.options.prlimitProbeOverride);
    const invocation = usePrlimit
      ? wrapWithPrlimit(launcher, landlockArgs, this.resourceLimits)
      : { binary: launcher, args: landlockArgs };

    const result = await spawnWithLimits({
      binary: invocation.binary,
      args: invocation.args,
      env,
      cwd,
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
