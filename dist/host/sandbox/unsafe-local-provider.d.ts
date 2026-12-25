import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import { type SandboxExecuteOptions, type SandboxExecuteResult, type SandboxProvider } from './provider.js';
/**
 * Dev-only unsafe local execution provider.
 * Available ONLY when `ALLOW_UNSAFE_LOCAL_EXEC=true` is explicitly set.
 * Still enforces `userId` validation, scrubbed environment, per-user venv/cwd/tmp,
 * hard timeouts, process-group kill, and output byte truncation — but provides
 * NO kernel/namespace filesystem or network isolation.
 */
export declare class UnsafeLocalSandboxProvider implements SandboxProvider {
    private readonly options;
    readonly name: "unsafe-local";
    readonly workspaceMountPath: undefined;
    constructor(options: {
        readonly allowUnsafeLocalExec: boolean;
        readonly usersDir: string;
        readonly workspacesDir?: string;
        readonly explicitWorkspacesDir?: boolean;
        readonly defaultTimeoutMs?: number;
        readonly defaultMaxOutputBytes?: number;
    });
    static fromConfig(config: ResolvedMultiuserConfig): UnsafeLocalSandboxProvider;
    isAvailable(): Promise<boolean>;
    private resolveSafeCwd;
    execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}
