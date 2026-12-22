import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import path from 'node:path';
import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { UserSandboxManager } from './manager.js';

export interface ContainerExecHandle {
  readonly id: string;
  readonly kind: 'container-sandbox';
  readonly userId: string;
  readonly containerName: string;
  readonly runtime: string;
  readonly daemonPath: string;
  openStdio(): Promise<ChildProcessWithoutNullStreams>;
  execCommand(
    cmd: string,
    args?: { timeoutMs?: number; cwd?: string; signal?: AbortSignal; stdin?: string },
  ): Promise<{
    exitCode: number;
    stdout: string;
    stderr: string;
  }>;
  readFile(containerPath: string): Promise<string>;
  writeFile(containerPath: string, content: string): Promise<void>;
}

/**
 * Ensures any path passed to container file helpers resolves cleanly inside `/workspace`.
 * Note: actual symlinks are resolved INSIDE the container mount namespace, never on host.
 */
function normalizeContainerPath(rawPath: string): string {
  const candidate = rawPath.startsWith('/') ? path.posix.normalize(rawPath) : path.posix.normalize(`/workspace/${rawPath}`);
  if (candidate !== '/workspace' && !candidate.startsWith('/workspace/')) {
    throw new Error(`sandbox: access denied outside /workspace (${rawPath})`);
  }
  return candidate;
}

/**
 * Provider that binds each regular user's DSH Agent execution host strictly
 * to their dedicated container (`podman exec -i dsh-sbx-<userId> ...`).
 *
 * Supports both:
 * 1. Primary path: `ctx.toolExecHosts` via `openStdio()` running `dsh-daemon serve --stdio`
 * 2. Fallback path: paired `execCommand` + `readFile` + `writeFile` executed strictly inside
 *    the container namespace (never reading mounted host directories directly!).
 */
export class ContainerExecHostProvider {
  readonly id = 'multiuser-container-sandbox';

  constructor(
    private readonly config: ResolvedMultiuserConfig,
    private readonly manager: UserSandboxManager,
  ) {}

  handleForUser(userId: string): ContainerExecHandle {
    const { config, manager } = this;
    const handleId = `sbx:${userId}`;

    const runExec = async (
      argv: readonly string[],
      options: { timeoutMs?: number; stdin?: string; signal?: AbortSignal } = {},
    ): Promise<{ exitCode: number; stdout: string; stderr: string }> => {
      const containerName = await manager.ensureRunning(userId);
      manager.touch(userId);

      return new Promise((resolve, reject) => {
        if (options.signal?.aborted) {
          reject(new Error('sandbox: command aborted before start'));
          return;
        }
        const child = spawn(config.sandboxRuntime, ['exec', '-i', containerName, ...argv], {
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        let settled = false;

        const finishReject = (err: Error): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          options.signal?.removeEventListener('abort', onAbort);
          reject(err);
        };

        const onAbort = (): void => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          finishReject(new Error('sandbox: command aborted'));
        };

        options.signal?.addEventListener('abort', onAbort, { once: true });

        const timer = setTimeout(() => {
          try {
            // Kill process inside container to avoid zombie loops
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          finishReject(new Error(`sandbox: command timed out after ${options.timeoutMs ?? 60_000}ms`));
        }, options.timeoutMs ?? 60_000);

        child.stdout.on('data', (chunk: Buffer) => {
          stdout += chunk.toString('utf8');
        });
        child.stderr.on('data', (chunk: Buffer) => {
          stderr += chunk.toString('utf8');
        });
        child.on('error', (err) => {
          finishReject(err);
        });
        child.on('close', (code) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          options.signal?.removeEventListener('abort', onAbort);
          resolve({ exitCode: code ?? 1, stdout, stderr });
        });

        if (options.stdin !== undefined) {
          child.stdin.write(options.stdin, 'utf8');
        }
        child.stdin.end();
      });
    };

    return {
      id: handleId,
      kind: 'container-sandbox',
      userId,
      get containerName() {
        return `dsh-sbx-${userId}`;
      },
      runtime: config.sandboxRuntime,
      daemonPath: config.sandboxDaemonPath,

      async openStdio(): Promise<ChildProcessWithoutNullStreams> {
        const containerName = await manager.ensureRunning(userId);
        manager.touch(userId);
        return spawn(
          config.sandboxRuntime,
          ['exec', '-i', containerName, 'node', config.sandboxDaemonPath, 'serve', '--stdio'],
          { stdio: ['pipe', 'pipe', 'pipe'] },
        );
      },

      async execCommand(cmd, args = {}) {
        const cwd = normalizeContainerPath(args.cwd ?? '/workspace');
        return runExec(['/bin/sh', '-c', `cd -- "$1" && exec /bin/sh -c "$2"`, '--', cwd, cmd], {
          timeoutMs: args.timeoutMs,
          signal: args.signal,
          stdin: args.stdin,
        });
      },

      async readFile(containerPath) {
        const safePath = normalizeContainerPath(containerPath);
        // Resolve realpath inside container namespace so symlinks pointing outside /workspace are blocked!
        const res = await runExec([
          '/bin/sh',
          '-c',
          'rp=$(realpath -- "$1") || exit 1; case "$rp" in /workspace|/workspace/*) cat -- "$rp" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac',
          '--',
          safePath,
        ]);
        if (res.exitCode !== 0) {
          throw new Error(res.stderr.trim() || `sandbox: readFile failed (${res.exitCode})`);
        }
        return res.stdout;
      },

      async writeFile(containerPath, content) {
        const safePath = normalizeContainerPath(containerPath);
        const dir = path.posix.dirname(safePath);
        const res = await runExec(
          [
            '/bin/sh',
            '-c',
            'mkdir -p -- "$1" && rp=$(realpath -- "$1") || exit 1; case "$rp" in /workspace|/workspace/*) cat > "$rp/$2" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac',
            '--',
            dir,
            path.posix.basename(safePath),
          ],
          { stdin: content },
        );
        if (res.exitCode !== 0) {
          throw new Error(res.stderr.trim() || `sandbox: writeFile failed (${res.exitCode})`);
        }
      },
    };
  }
}
