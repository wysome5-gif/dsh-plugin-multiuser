import type { ResolvedMultiuserConfig, UserDirectories } from '../../shared/types.js';
import { type ResourceLimits } from './process-runner.js';
import { type SandboxExecuteOptions, type SandboxExecuteResult, type SandboxProvider } from './provider.js';
/** Default system read-only allow-list for multi-user Landlock confinement (NEVER `--ro /`). */
export declare const LANDLOCK_READ_ONLY_SYSTEM_PATHS: readonly string[];
export declare const LANDLOCK_NETWORK_READ_ONLY_PATHS: readonly string[];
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
export declare function buildLandlockArgs(input: BuildLandlockArgsInput): string[];
/**
 * Build scrubbed environment for Landlock / host-path sandbox execution.
 * Completely drops all host secrets and points `HOME` & `TMPDIR` to user private dirs.
 */
export declare function buildLandlockEnv(dirs: Pick<UserDirectories, 'workspaceDir' | 'venvDir' | 'tmpDir'>, extraEnv?: Readonly<Record<string, string>>): Record<string, string>;
/**
 * Locate the `landlock-run` launcher binary:
 * 1. Explicit configured path (`DSH_LANDLOCK_LAUNCHER`).
 * 2. Host DSH 0.3.0-rc.5 built-in `@deepseek-ai/node-addon-system/landlock-run` (zero npm dep).
 * 3. `landlock-run` on `PATH`.
 */
export declare function resolveLandlockLauncher(explicitPath?: string): Promise<string | undefined>;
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
export declare class LandlockSandboxProvider implements SandboxProvider {
    private readonly options;
    readonly name: "landlock";
    readonly workspaceMountPath: undefined;
    private readonly defaultAllowNetwork;
    private readonly defaultTimeoutMs;
    private readonly defaultMaxOutputBytes;
    private readonly resourceLimits;
    private resolvedLauncher;
    private cachedAvailable;
    constructor(options: LandlockSandboxProviderOptions);
    static fromConfig(config: ResolvedMultiuserConfig): LandlockSandboxProvider;
    isAvailable(): Promise<boolean>;
    private resolveSafeCwd;
    private safeResolveUnderExplicitWs;
    execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}
