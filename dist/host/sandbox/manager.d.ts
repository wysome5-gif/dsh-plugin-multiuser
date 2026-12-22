import type { ResolvedMultiuserConfig, SandboxNetworkMode, SandboxRuntime } from '../../shared/types.js';
export type ContainerState = 'missing' | 'running' | 'stopped' | 'unknown';
export interface SandboxCommandRunner {
    exec(binary: string, args: readonly string[], options?: {
        timeoutMs?: number;
    }): Promise<{
        stdout: string;
        stderr: string;
    }>;
}
export declare const defaultCommandRunner: SandboxCommandRunner;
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
export declare function buildHardenedContainerArgs(input: HardenedContainerArgsInput): string[];
export declare function containerNameForUser(userId: string): string;
/**
 * Manages per-user container sandbox lifecycle:
 * - On-demand create / start / reuse
 * - Idle auto-stop after N minutes (default 30 min)
 * - Hard reset / destroy (optionally wiping workspace)
 */
export declare class UserSandboxManager {
    private readonly lastActive;
    private readonly stateCache;
    private readonly pending;
    private idleTimer;
    private readonly runner;
    private readonly config;
    private readonly onAudit?;
    constructor(options: {
        config: ResolvedMultiuserConfig;
        runner?: SandboxCommandRunner;
        onAudit?: (entry: {
            userId: string;
            action: string;
            target: string;
            result: 'allow' | 'deny' | 'error';
            meta?: Record<string, unknown>;
        }) => void;
    });
    workspacePathForUser(userId: string): string;
    startIdleReaper(): void;
    stopIdleReaper(): void;
    touch(userId: string, nowMs?: number): void;
    getStatusSnapshot(userId: string): SandboxStatusSnapshot;
    inspectState(userId: string): Promise<ContainerState>;
    /**
     * Ensure the user's container exists and is running, serialized per userId.
     * Returns the container name.
     */
    ensureRunning(userId: string): Promise<string>;
    private doEnsureRunning;
    stop(userId: string): Promise<void>;
    destroy(userId: string, wipeWorkspace?: boolean): Promise<void>;
    reapIdleContainers(nowMs?: number): Promise<string[]>;
}
