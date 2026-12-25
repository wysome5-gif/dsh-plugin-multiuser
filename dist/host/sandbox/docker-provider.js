import { spawnSync } from 'node:child_process';
import { validateUserId } from '../storage/paths.js';
import { resolveBwrapCwd } from './bwrap-provider.js';
import { spawnWithLimits } from './process-runner.js';
import { resolveExecutionArgv, resolveUserSandboxDirs, } from './provider.js';
/**
 * Optional legacy container sandbox provider (`docker` or `podman`).
 * NO LONGER used by default — selected ONLY when explicitly configured via
 * `DSH_SANDBOX_PROVIDER=docker` or `DSH_SANDBOX_PROVIDER=podman`.
 */
export class DockerSandboxProvider {
    config;
    manager;
    probeOverride;
    name;
    workspaceMountPath = '/workspace';
    constructor(config, manager, probeOverride) {
        this.config = config;
        this.manager = manager;
        this.probeOverride = probeOverride;
        this.name = config.sandboxProvider === 'docker' || config.sandboxProvider === 'podman'
            ? config.sandboxProvider
            : config.sandboxRuntime;
    }
    async isAvailable() {
        if (this.probeOverride)
            return this.probeOverride();
        try {
            const res = spawnSync(this.name, ['info'], {
                timeout: 5_000,
                stdio: 'ignore',
            });
            return res.status === 0;
        }
        catch {
            return false;
        }
    }
    async execute(options) {
        const safeUserId = validateUserId(options.userId);
        const argv = resolveExecutionArgv(options);
        const dirs = resolveUserSandboxDirs({
            usersDir: this.config.usersDir,
            workspacesDir: this.config.workspacesDir,
            explicitWorkspacesDir: this.config.explicitWorkspacesDir,
        }, safeUserId);
        const containerName = await this.manager.ensureRunning(safeUserId);
        this.manager.touch(safeUserId);
        const cwd = resolveBwrapCwd(options.cwd, dirs.workspaceDir);
        const execArgs = ['exec', '-i', '-w', cwd, containerName, ...argv];
        const res = await spawnWithLimits({
            binary: this.name,
            args: execArgs,
            env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: process.env.HOME ?? '/tmp' },
            stdin: options.stdin,
            timeoutMs: options.timeoutMs ?? this.config.sandboxTimeoutMs,
            maxOutputBytes: options.maxOutputBytes ?? this.config.sandboxMaxOutputBytes,
            signal: options.signal,
        });
        return {
            ...res,
            provider: this.name,
        };
    }
}
//# sourceMappingURL=docker-provider.js.map