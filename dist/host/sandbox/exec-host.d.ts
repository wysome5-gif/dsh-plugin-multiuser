import { type ChildProcessWithoutNullStreams } from 'node:child_process';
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
    execCommand(cmd: string, args?: {
        timeoutMs?: number;
        cwd?: string;
        signal?: AbortSignal;
        stdin?: string;
    }): Promise<{
        exitCode: number;
        stdout: string;
        stderr: string;
    }>;
    readFile(containerPath: string): Promise<string>;
    writeFile(containerPath: string, content: string): Promise<void>;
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
export declare class ContainerExecHostProvider {
    private readonly config;
    private readonly manager;
    readonly id = "multiuser-container-sandbox";
    constructor(config: ResolvedMultiuserConfig, manager: UserSandboxManager);
    handleForUser(userId: string): ContainerExecHandle;
}
