import { spawn, spawnSync } from 'node:child_process';

export interface ResourceLimits {
  /** Virtual address space cap in bytes (`prlimit --as=...`, default 1 GiB). */
  readonly memoryLimitBytes: number;
  /** Max processes/threads cap (`prlimit --nproc=...`, default 64). */
  readonly maxProcs: number;
  /** Max CPU seconds cap (`prlimit --cpu=...`, default 30s). */
  readonly cpuLimitSec: number;
}

export const DEFAULT_RESOURCE_LIMITS: ResourceLimits = Object.freeze({
  memoryLimitBytes: 1024 * 1024 * 1024,
  maxProcs: 64,
  cpuLimitSec: 30,
});

export const DEFAULT_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024;

let cachedPrlimitAvailable: boolean | undefined;

/**
 * Detect whether `prlimit` is installed and usable on this host.
 * Result is cached per process unless a custom probe function is passed.
 */
export function detectPrlimit(probeFn?: () => boolean): boolean {
  if (probeFn) return probeFn();
  if (cachedPrlimitAvailable !== undefined) return cachedPrlimitAvailable;
  try {
    const res = spawnSync('prlimit', ['--version'], {
      stdio: 'ignore',
      timeout: 3000,
    });
    cachedPrlimitAvailable = res.status === 0;
  } catch {
    cachedPrlimitAvailable = false;
  }
  return cachedPrlimitAvailable;
}

/** Build `prlimit` CLI arguments enforcing hard memory, process count, and CPU limits. */
export function buildPrlimitArgs(limits: ResourceLimits): string[] {
  return [
    `--as=${Math.max(64 * 1024 * 1024, Math.floor(limits.memoryLimitBytes))}`,
    `--nproc=${Math.max(8, Math.floor(limits.maxProcs))}`,
    `--cpu=${Math.max(1, Math.floor(limits.cpuLimitSec))}`,
  ];
}

/** Wrap a command invocation with `prlimit` resource hard caps. */
export function wrapWithPrlimit(
  binary: string,
  args: readonly string[],
  limits: ResourceLimits,
  prlimitBin = 'prlimit',
): { binary: string; args: string[] } {
  return {
    binary: prlimitBin,
    args: [...buildPrlimitArgs(limits), '--', binary, ...args],
  };
}

export interface SpawnWithLimitsOptions {
  readonly binary: string;
  readonly args: readonly string[];
  /** Explicit environment injected into the spawned process (never inherits full `process.env`). */
  readonly env: Readonly<Record<string, string>>;
  readonly cwd?: string;
  readonly stdin?: string;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly signal?: AbortSignal;
}

export interface SpawnWithLimitsResult {
  readonly exitCode: number;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly aborted: boolean;
  readonly truncatedStdout: boolean;
  readonly truncatedStderr: boolean;
}

class BoundedBuffer {
  private readonly chunks: Buffer[] = [];
  private totalBytes = 0;
  private _truncated = false;

  constructor(private readonly maxBytes: number) {}

  push(chunk: Buffer): void {
    if (this._truncated || this.totalBytes >= this.maxBytes) {
      this._truncated = true;
      return;
    }
    const remaining = this.maxBytes - this.totalBytes;
    if (chunk.length > remaining) {
      this.chunks.push(chunk.subarray(0, remaining));
      this.totalBytes += remaining;
      this._truncated = true;
      return;
    }
    this.chunks.push(chunk);
    this.totalBytes += chunk.length;
  }

  get truncated(): boolean {
    return this._truncated;
  }

  toString(): string {
    return Buffer.concat(this.chunks).toString('utf8');
  }
}

function killProcessGroup(pid: number | undefined, sig: NodeJS.Signals): void {
  if (!pid || pid <= 0) return;
  if (process.platform !== 'win32') {
    try {
      process.kill(-pid, sig);
      return;
    } catch {
      // Fall through to direct pid signal (e.g. if group already exited or EPERM)
    }
  }
  try {
    process.kill(pid, sig);
  } catch {
    // Process already exited
  }
}

/**
 * Spawn a subprocess inside its own POSIX process group with:
 * - Hard wall-clock timeout (kills entire process group: SIGTERM -> SIGKILL grace).
 * - External `AbortSignal` cancellation (kills entire process group).
 * - Per-stream UTF-8 byte cap (`stdout`/`stderr`) while continuously draining pipes
 *   so noisy infinite loops cannot OOM the host or deadlock on full pipe buffers.
 */
export function spawnWithLimits(options: SpawnWithLimitsOptions): Promise<SpawnWithLimitsResult> {
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_TIMEOUT_MS;
  const maxOutputBytes =
    typeof options.maxOutputBytes === 'number' && Number.isFinite(options.maxOutputBytes) && options.maxOutputBytes >= 1024
      ? Math.floor(options.maxOutputBytes)
      : DEFAULT_MAX_OUTPUT_BYTES;

  if (options.signal?.aborted) {
    return Promise.resolve({
      exitCode: 130,
      signal: 'SIGTERM',
      stdout: '',
      stderr: 'sandbox: command aborted before start',
      timedOut: false,
      aborted: true,
      truncatedStdout: false,
      truncatedStderr: false,
    });
  }

  return new Promise((resolve) => {
    const stdoutBuf = new BoundedBuffer(maxOutputBytes);
    const stderrBuf = new BoundedBuffer(maxOutputBytes);
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let killEscalationTimer: NodeJS.Timeout | undefined;
    let settleFallbackTimer: NodeJS.Timeout | undefined;

    const child = spawn(options.binary, [...options.args], {
      cwd: options.cwd,
      env: { ...options.env },
      detached: process.platform !== 'win32',
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const cleanupTimers = (): void => {
      clearTimeout(timeoutTimer);
      if (killEscalationTimer) clearTimeout(killEscalationTimer);
      if (settleFallbackTimer) clearTimeout(settleFallbackTimer);
      options.signal?.removeEventListener('abort', onAbort);
    };

    const finish = (exitCode: number, signal: NodeJS.Signals | null): void => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      resolve({
        exitCode,
        signal,
        stdout: stdoutBuf.toString(),
        stderr: stderrBuf.toString(),
        timedOut,
        aborted,
        truncatedStdout: stdoutBuf.truncated,
        truncatedStderr: stderrBuf.truncated,
      });
    };

    const terminateGroup = (): void => {
      killProcessGroup(child.pid, 'SIGTERM');
      if (!killEscalationTimer) {
        killEscalationTimer = setTimeout(() => {
          killProcessGroup(child.pid, 'SIGKILL');
        }, 150);
        killEscalationTimer.unref?.();
      }
      if (!settleFallbackTimer) {
        settleFallbackTimer = setTimeout(() => {
          killProcessGroup(child.pid, 'SIGKILL');
          child.stdout?.destroy();
          child.stderr?.destroy();
          child.stdin?.destroy();
          finish(timedOut ? 124 : aborted ? 130 : 1, 'SIGKILL');
        }, 1500);
        settleFallbackTimer.unref?.();
      }
    };

    const onAbort = (): void => {
      if (settled) return;
      aborted = true;
      terminateGroup();
    };

    const timeoutTimer = setTimeout(() => {
      if (settled) return;
      timedOut = true;
      terminateGroup();
    }, timeoutMs);
    timeoutTimer.unref?.();

    options.signal?.addEventListener('abort', onAbort, { once: true });

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuf.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderrBuf.push(chunk);
    });
    child.stdin.on('error', () => {
      // Child may exit before reading stdin (EPIPE) — ignore cleanly
    });

    child.on('error', (err) => {
      stderrBuf.push(Buffer.from(err.message, 'utf8'));
      finish(127, null);
    });

    child.on('close', (code, signal) => {
      const normalizedCode =
        typeof code === 'number' ? code : timedOut ? 124 : aborted ? 130 : 1;
      finish(normalizedCode, signal);
    });

    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin, 'utf8');
    }
    child.stdin.end();
  });
}
