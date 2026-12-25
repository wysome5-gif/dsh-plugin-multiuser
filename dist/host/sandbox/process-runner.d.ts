export interface ResourceLimits {
    /** Virtual address space cap in bytes (`prlimit --as=...`, default 1 GiB). */
    readonly memoryLimitBytes: number;
    /** Max processes/threads cap (`prlimit --nproc=...`, default 64). */
    readonly maxProcs: number;
    /** Max CPU seconds cap (`prlimit --cpu=...`, default 30s). */
    readonly cpuLimitSec: number;
}
export declare const DEFAULT_RESOURCE_LIMITS: ResourceLimits;
export declare const DEFAULT_TIMEOUT_MS = 30000;
export declare const DEFAULT_MAX_OUTPUT_BYTES: number;
/**
 * Detect whether `prlimit` is installed and usable on this host.
 * Result is cached per process unless a custom probe function is passed.
 */
export declare function detectPrlimit(probeFn?: () => boolean): boolean;
/** Build `prlimit` CLI arguments enforcing hard memory, process count, and CPU limits. */
export declare function buildPrlimitArgs(limits: ResourceLimits): string[];
/** Wrap a command invocation with `prlimit` resource hard caps. */
export declare function wrapWithPrlimit(binary: string, args: readonly string[], limits: ResourceLimits, prlimitBin?: string): {
    binary: string;
    args: string[];
};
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
/**
 * Spawn a subprocess inside its own POSIX process group with:
 * - Hard wall-clock timeout (kills entire process group: SIGTERM -> SIGKILL grace).
 * - External `AbortSignal` cancellation (kills entire process group).
 * - Per-stream UTF-8 byte cap (`stdout`/`stderr`) while continuously draining pipes
 *   so noisy infinite loops cannot OOM the host or deadlock on full pipe buffers.
 */
export declare function spawnWithLimits(options: SpawnWithLimitsOptions): Promise<SpawnWithLimitsResult>;
