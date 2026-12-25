import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedMultiuserConfig, UserDirectories } from '../../shared/types.js';
import { resolveSafeUserPath, validateUserId } from '../storage/paths.js';
import { buildLandlockEnv } from './landlock-provider.js';
import { spawnWithLimits } from './process-runner.js';
import {
  resolveExecutionArgv,
  resolveUserSandboxDirs,
  type SandboxExecuteOptions,
  type SandboxExecuteResult,
  type SandboxProvider,
} from './provider.js';
import { commandNeedsPythonVenv, ensureUserPythonVenv } from './venv.js';

/**
 * Dev-only unsafe local execution provider.
 * Available ONLY when `ALLOW_UNSAFE_LOCAL_EXEC=true` is explicitly set.
 * Still enforces `userId` validation, scrubbed environment, per-user venv/cwd/tmp,
 * hard timeouts, process-group kill, and output byte truncation — but provides
 * NO kernel/namespace filesystem or network isolation.
 */
export class UnsafeLocalSandboxProvider implements SandboxProvider {
  readonly name = 'unsafe-local' as const;
  readonly workspaceMountPath = undefined;

  constructor(
    private readonly options: {
      readonly allowUnsafeLocalExec: boolean;
      readonly usersDir: string;
      readonly workspacesDir?: string;
      readonly explicitWorkspacesDir?: boolean;
      readonly defaultTimeoutMs?: number;
      readonly defaultMaxOutputBytes?: number;
    },
  ) {}

  static fromConfig(config: ResolvedMultiuserConfig): UnsafeLocalSandboxProvider {
    return new UnsafeLocalSandboxProvider({
      allowUnsafeLocalExec: config.allowUnsafeLocalExec,
      usersDir: config.usersDir,
      workspacesDir: config.workspacesDir,
      explicitWorkspacesDir: config.explicitWorkspacesDir,
      defaultTimeoutMs: config.sandboxTimeoutMs,
      defaultMaxOutputBytes: config.sandboxMaxOutputBytes,
    });
  }

  async isAvailable(): Promise<boolean> {
    return this.options.allowUnsafeLocalExec === true;
  }

  private resolveSafeCwd(rawCwd: string | undefined, dirs: UserDirectories, safeUserId: string): string {
    if (!rawCwd || !rawCwd.trim()) return dirs.workspaceDir;
    const trimmed = rawCwd.trim();
    const wsReal = fs.realpathSync(dirs.workspaceDir);
    if (trimmed === dirs.workspaceDir || trimmed === wsReal || trimmed === '/workspace') {
      return wsReal;
    }
    const rel = trimmed.startsWith('/workspace/')
      ? trimmed.slice('/workspace/'.length)
      : path.isAbsolute(trimmed)
        ? trimmed.startsWith(wsReal + path.sep)
          ? path.relative(wsReal, trimmed)
          : (() => {
              throw new Error(`sandbox: access denied outside workspace (${rawCwd})`);
            })()
        : trimmed;
    if (this.options.explicitWorkspacesDir) {
      const candidate = path.resolve(wsReal, rel);
      if (candidate !== wsReal && !candidate.startsWith(wsReal + path.sep)) {
        throw new Error(`sandbox: path traversal denied (${rawCwd})`);
      }
      return candidate;
    }
    return resolveSafeUserPath(this.options.usersDir, safeUserId, rel, 'workspace');
  }

  async execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult> {
    if (!this.options.allowUnsafeLocalExec) {
      throw new Error('sandbox: UnsafeLocalSandboxProvider requires ALLOW_UNSAFE_LOCAL_EXEC=true');
    }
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
      await ensureUserPythonVenv(this.options.usersDir, safeUserId, { venvDirOverride: dirs.venvDir });
    }

    const cwd = this.resolveSafeCwd(execOptions.cwd, dirs, safeUserId);
    const env = buildLandlockEnv(dirs, execOptions.extraEnv);
    const res = await spawnWithLimits({
      binary: argv[0]!,
      args: argv.slice(1),
      env,
      cwd,
      stdin: execOptions.stdin,
      timeoutMs: execOptions.timeoutMs ?? this.options.defaultTimeoutMs ?? 30_000,
      maxOutputBytes: execOptions.maxOutputBytes ?? this.options.defaultMaxOutputBytes ?? 512 * 1024,
      signal: execOptions.signal,
    });

    return {
      ...res,
      provider: this.name,
    };
  }
}
