import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import { type ResourceLimits } from './process-runner.js';
import { type SandboxExecuteOptions, type SandboxExecuteResult, type SandboxProvider } from './provider.js';
export declare const BWRAP_WORKSPACE_MOUNT = "/workspace";
export declare const BWRAP_VENV_MOUNT = "/venv";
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
export declare function resolveBwrapCwd(rawCwd: string | undefined, hostWorkspaceDir: string): string;
/**
 * Build hardened Bubblewrap (`bwrap`) argv for multi-user isolation.
 * - System mounts are strictly read-only.
 * - Only this user's `workspace` (`/workspace`) and `venv` (`/venv`) are writable.
 * - Other users' directories and host project code/secrets are completely invisible.
 * - Network is isolated (`--unshare-net`) by default.
 * - `--clearenv` wipes all host env vars, injecting only a minimal strict whitelist.
 */
export declare function buildBwrapArgs(input: BuildBwrapArgsInput): string[];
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
export declare class BwrapSandboxProvider implements SandboxProvider {
    private readonly options;
    readonly name: "bwrap";
    readonly workspaceMountPath = "/workspace";
    private readonly bwrapBin;
    private readonly defaultAllowNetwork;
    private readonly defaultTimeoutMs;
    private readonly defaultMaxOutputBytes;
    private readonly resourceLimits;
    private cachedAvailable;
    constructor(options: BwrapSandboxProviderOptions);
    static fromConfig(config: ResolvedMultiuserConfig): BwrapSandboxProvider;
    isAvailable(): Promise<boolean>;
    execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}
