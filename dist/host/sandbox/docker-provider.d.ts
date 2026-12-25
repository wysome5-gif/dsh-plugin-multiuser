import type { ResolvedMultiuserConfig, SandboxRuntime } from '../../shared/types.js';
import type { UserSandboxManager } from './manager.js';
import { type SandboxExecuteOptions, type SandboxExecuteResult, type SandboxProvider } from './provider.js';
/**
 * Optional legacy container sandbox provider (`docker` or `podman`).
 * NO LONGER used by default — selected ONLY when explicitly configured via
 * `DSH_SANDBOX_PROVIDER=docker` or `DSH_SANDBOX_PROVIDER=podman`.
 */
export declare class DockerSandboxProvider implements SandboxProvider {
    private readonly config;
    private readonly manager;
    private readonly probeOverride?;
    readonly name: SandboxRuntime;
    readonly workspaceMountPath = "/workspace";
    constructor(config: ResolvedMultiuserConfig, manager: UserSandboxManager, probeOverride?: (() => boolean) | undefined);
    isAvailable(): Promise<boolean>;
    execute(options: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}
