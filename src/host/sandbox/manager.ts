import { execFile as execFileCb } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  ResolvedMultiuserConfig,
  SandboxNetworkMode,
  SandboxRuntime,
} from '../../shared/types.js';
import { sanitizeUserId } from '../db/repository.js';
import { ensureUserDirectories } from '../storage/paths.js';

const execFileAsync = promisify(execFileCb);

export type ContainerState = 'missing' | 'running' | 'stopped' | 'unknown';

export interface SandboxCommandRunner {
  exec(
    binary: string,
    args: readonly string[],
    options?: { timeoutMs?: number },
  ): Promise<{ stdout: string; stderr: string }>;
}

export const defaultCommandRunner: SandboxCommandRunner = {
  async exec(binary, args, options) {
    const res = await execFileAsync(binary, [...args], {
      timeout: options?.timeoutMs ?? 30_000,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
    });
    return {
      stdout: String(res.stdout),
      stderr: String(res.stderr),
    };
  },
};

export interface SandboxStatusSnapshot {
  readonly userId: string;
  readonly containerName: string;
  readonly workspacePath: string;
  readonly state: ContainerState;
  readonly lastActiveAt: number | null;
}

export interface HardenedContainerArgsInput {
  readonly runtime: SandboxRuntime;
  readonly containerName: string;
  readonly image: string;
  readonly workspacePath: string;
  readonly networkMode: SandboxNetworkMode;
  readonly proxyUrl?: string;
  readonly restrictedNetworkName?: string;
}

/**
 * Hard-coded immutable container security baseline.
 * Matches every line of the security specification in deepseek_harness.md §3.4.3.
 */
export function buildHardenedContainerArgs(input: HardenedContainerArgsInput): string[] {
  const args: string[] = [
    'run',
    '-d',
    '--name', input.containerName,
    // 1. Non-privileged user & capability drop
    '--user', '1000:1000',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    // 2. Read-only rootfs + restricted tmpfs
    '--read-only',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
    // 3. Per-user persistent workspace (only writable area)
    // Note: Podman supports `nosuid,nodev` in `-v` mount flags; Docker rejects them (`invalid mode`).
    '-v',
    input.runtime === 'podman'
      ? `${input.workspacePath}:/workspace:rw,nosuid,nodev`
      : `${input.workspacePath}:/workspace:rw`,
    '-w', '/workspace',
    // 4. Compute limits (prevent fork bombs / OOM DoS)
    '--cpus=1',
    '--memory=1g',
    '--memory-swap=1g',
    '--pids-limit=128',
    // 5. Labels for lifecycle management & auditing
    '--label', 'dsh.multiuser.sandbox=true',
    '--label', `dsh.multiuser.container=${input.containerName}`,
    // Ensure zero host env leakage
    '-e', 'HOME=/workspace',
    '-e', 'TMPDIR=/tmp',
  ];

  // 6. Network isolation (default: completely disconnected)
  if (input.networkMode === 'restricted-proxy' && input.proxyUrl) {
    args.push('--network', input.restrictedNetworkName ?? 'dsh-internal-proxy');
    args.push('-e', `HTTP_PROXY=${input.proxyUrl}`);
    args.push('-e', `HTTPS_PROXY=${input.proxyUrl}`);
    args.push('-e', `http_proxy=${input.proxyUrl}`);
    args.push('-e', `https_proxy=${input.proxyUrl}`);
    args.push('-e', 'NO_PROXY=localhost,127.0.0.1');
  } else {
    args.push('--network=none');
  }

  // Keep container alive waiting for `exec -i ... daemon.js serve --stdio`
  args.push(input.image, 'sleep', 'infinity');
  return args;
}

export function containerNameForUser(userId: string): string {
  const safe = sanitizeUserId(userId);
  return `dsh-sbx-${safe}`;
}

/**
 * Manages per-user container sandbox lifecycle:
 * - On-demand create / start / reuse
 * - Idle auto-stop after N minutes (default 30 min)
 * - Hard reset / destroy (optionally wiping workspace)
 */
export class UserSandboxManager {
  private readonly lastActive = new Map<string, number>();
  private readonly stateCache = new Map<string, ContainerState>();
  private readonly pending = new Map<string, Promise<string>>();
  private idleTimer: NodeJS.Timeout | undefined;
  private readonly runner: SandboxCommandRunner;
  private readonly config: ResolvedMultiuserConfig;
  private readonly onAudit?: (entry: { userId: string; action: string; target: string; result: 'allow' | 'deny' | 'error'; meta?: Record<string, unknown> }) => void;

  constructor(options: {
    config: ResolvedMultiuserConfig;
    runner?: SandboxCommandRunner;
    onAudit?: (entry: { userId: string; action: string; target: string; result: 'allow' | 'deny' | 'error'; meta?: Record<string, unknown> }) => void;
  }) {
    this.config = options.config;
    this.runner = options.runner ?? defaultCommandRunner;
    this.onAudit = options.onAudit;
  }

  workspacePathForUser(userId: string): string {
    const safe = sanitizeUserId(userId);
    if (this.config.explicitWorkspacesDir) {
      const ws = path.resolve(this.config.workspacesDir, safe);
      const root = path.resolve(this.config.workspacesDir);
      if (!ws.startsWith(root + path.sep)) {
        throw new Error(`multiuser: workspace path escape detected for user "${safe}"`);
      }
      return ws;
    }
    const usersRoot = path.resolve(this.config.usersDir);
    const userRoot = path.resolve(usersRoot, safe);
    if (!userRoot.startsWith(usersRoot + path.sep)) {
      throw new Error(`multiuser: workspace path escape detected for user "${safe}"`);
    }
    return path.join(userRoot, 'workspace');
  }

  startIdleReaper(): void {
    if (this.idleTimer) return;
    const intervalMs = 60_000;
    this.idleTimer = setInterval(() => {
      void this.reapIdleContainers();
    }, intervalMs);
    this.idleTimer.unref?.();
  }

  stopIdleReaper(): void {
    if (this.idleTimer) {
      clearInterval(this.idleTimer);
      this.idleTimer = undefined;
    }
  }

  touch(userId: string, nowMs = Date.now()): void {
    this.lastActive.set(userId, nowMs);
  }

  getStatusSnapshot(userId: string): SandboxStatusSnapshot {
    const safe = sanitizeUserId(userId);
    return {
      userId: safe,
      containerName: containerNameForUser(safe),
      workspacePath: this.workspacePathForUser(safe),
      state: this.stateCache.get(safe) ?? 'unknown',
      lastActiveAt: this.lastActive.get(safe) ?? null,
    };
  }

  async inspectState(userId: string): Promise<ContainerState> {
    const name = containerNameForUser(userId);
    try {
      const { stdout } = await this.runner.exec(this.config.sandboxRuntime, [
        'inspect',
        '-f',
        '{{.State.Running}}',
        name,
      ]);
      const val = stdout.trim().toLowerCase();
      const state: ContainerState = val === 'true' ? 'running' : 'stopped';
      this.stateCache.set(userId, state);
      return state;
    } catch {
      this.stateCache.set(userId, 'missing');
      return 'missing';
    }
  }

  /**
   * Ensure the user's container exists and is running, serialized per userId.
   * Returns the container name.
   */
  async ensureRunning(userId: string): Promise<string> {
    const safe = sanitizeUserId(userId);
    const existing = this.pending.get(safe);
    if (existing) return existing;

    const task = this.doEnsureRunning(safe).finally(() => {
      this.pending.delete(safe);
    });
    this.pending.set(safe, task);
    return task;
  }

  private async doEnsureRunning(userId: string): Promise<string> {
    const containerName = containerNameForUser(userId);
    const workspacePath = this.workspacePathForUser(userId);
    if (this.config.explicitWorkspacesDir) {
      fs.mkdirSync(workspacePath, { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(workspacePath, 'uploads'), { recursive: true, mode: 0o700 });
    } else {
      ensureUserDirectories(this.config.usersDir, userId);
    }

    const state = await this.inspectState(userId);
    if (state === 'running') {
      this.touch(userId);
      return containerName;
    }

    if (state === 'stopped') {
      await this.runner.exec(this.config.sandboxRuntime, ['start', containerName]);
      this.stateCache.set(userId, 'running');
      this.touch(userId);
      this.onAudit?.({
        userId,
        action: 'sandbox.start',
        target: containerName,
        result: 'allow',
      });
      return containerName;
    }

    // Create fresh hardened container
    const runArgs = buildHardenedContainerArgs({
      runtime: this.config.sandboxRuntime,
      containerName,
      image: this.config.sandboxImage,
      workspacePath,
      networkMode: this.config.sandboxNetworkMode,
      proxyUrl: this.config.sandboxProxyUrl,
    });
    await this.runner.exec(this.config.sandboxRuntime, runArgs, { timeoutMs: 60_000 });
    this.stateCache.set(userId, 'running');
    this.touch(userId);
    this.onAudit?.({
      userId,
      action: 'sandbox.create',
      target: containerName,
      result: 'allow',
      meta: { image: this.config.sandboxImage, networkMode: this.config.sandboxNetworkMode },
    });
    return containerName;
  }

  async stop(userId: string): Promise<void> {
    const containerName = containerNameForUser(userId);
    await this.runner.exec(this.config.sandboxRuntime, ['stop', '-t', '5', containerName]).catch(() => {});
    this.stateCache.set(userId, 'stopped');
    this.onAudit?.({
      userId,
      action: 'sandbox.stop',
      target: containerName,
      result: 'allow',
    });
  }

  async destroy(userId: string, wipeWorkspace = false): Promise<void> {
    const safe = sanitizeUserId(userId);
    const containerName = containerNameForUser(safe);
    await this.runner.exec(this.config.sandboxRuntime, ['rm', '-f', containerName]).catch(() => {});
    this.stateCache.set(safe, 'missing');
    this.lastActive.delete(safe);
    if (wipeWorkspace) {
      const ws = this.workspacePathForUser(safe);
      if (fs.existsSync(ws)) {
        fs.rmSync(ws, { recursive: true, force: true });
      }
    }
    this.onAudit?.({
      userId: safe,
      action: 'sandbox.destroy',
      target: containerName,
      result: 'allow',
      meta: { wipeWorkspace },
    });
  }

  async reapIdleContainers(nowMs = Date.now()): Promise<string[]> {
    const timeoutMs = this.config.sandboxIdleTimeoutMin * 60_000;
    const stopped: string[] = [];
    for (const [userId, lastMs] of [...this.lastActive.entries()]) {
      if (nowMs - lastMs < timeoutMs) continue;
      if (this.stateCache.get(userId) !== 'running') continue;
      await this.stop(userId);
      stopped.push(userId);
    }
    return stopped;
  }
}
