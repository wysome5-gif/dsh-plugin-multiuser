import fs from 'node:fs';
import path from 'node:path';
import { ensureUserDirectories, validateUserId } from '../storage/paths.js';
/** Regex blocking any secret-like environment variable key from entering the sandbox. */
export const SENSITIVE_ENV_KEY_RE = /(KEY|SECRET|TOKEN|PASS|PWD|AUTH|COOKIE|CREDENTIAL|DATABASE|DB_|DSN|PRIVATE|SESSION)/i;
/**
 * Filter optional caller-supplied environment overrides to guarantee host
 * credentials, API keys, DB strings, and session keys can never leak in.
 */
export function filterExtraEnv(extraEnv) {
    if (!extraEnv)
        return {};
    const clean = {};
    for (const [key, value] of Object.entries(extraEnv)) {
        if (!/^[A-Z_][A-Z0-9_]*$/i.test(key))
            continue;
        if (SENSITIVE_ENV_KEY_RE.test(key))
            continue;
        if (typeof value !== 'string' || value.includes('\0'))
            continue;
        clean[key] = value;
    }
    return clean;
}
/** Build a clear Fail-Closed error message guiding the operator on how to install a sandbox. */
export function buildFailClosedMessage(details) {
    const base = 'sandbox: 当前宿主机未检测到可用的隔离沙箱（bwrap / landlock），已按 Fail-Closed 策略拒绝执行命令。' +
        '请先安装 Bubblewrap：Debian/Ubuntu 执行 `sudo apt install bubblewrap`，RHEL/Fedora 执行 `sudo dnf install bubblewrap`；' +
        '或确认内核启用了 Landlock。' +
        '（仅限本地开发调试可显式设置环境变量 ALLOW_UNSAFE_LOCAL_EXEC=true 放行。）';
    return details ? `${base} [${details}]` : base;
}
export class SandboxUnavailableError extends Error {
    code = 'SANDBOX_UNAVAILABLE';
    constructor(details, message) {
        super(message ?? buildFailClosedMessage(details));
        this.name = 'SandboxUnavailableError';
    }
}
/** Validate and extract the argv to run inside the sandbox. */
export function resolveExecutionArgv(options) {
    if (Array.isArray(options.argv) && options.argv.length > 0) {
        return options.argv.map((a) => String(a));
    }
    if (typeof options.command === 'string' && options.command.trim().length > 0) {
        return ['/bin/sh', '-c', options.command];
    }
    throw new Error('sandbox: either command or non-empty argv is required');
}
/**
 * Resolve per-user sandbox directories consistently for both:
 * - Standard unified layout: `<usersDir>/<userId>/{workspace,workspace/uploads,venv,tmp}`
 * - Legacy explicit workspaces layout: `workspaceDir = <workspacesDir>/<userId>`,
 *   `venvDir` & `tmpDir` under `<usersDir>/<userId>/{venv,tmp}` (keeping workspace layout backwards-compatible).
 */
export function resolveUserSandboxDirs(options, userId) {
    const safeId = validateUserId(userId);
    if (!options.explicitWorkspacesDir || !options.workspacesDir) {
        return ensureUserDirectories(options.usersDir, safeId, { createVenv: options.createVenv });
    }
    const baseDirs = ensureUserDirectories(options.usersDir, safeId, { createVenv: options.createVenv });
    const wsRoot = path.resolve(options.workspacesDir);
    const workspaceDir = path.resolve(wsRoot, safeId);
    if (workspaceDir !== wsRoot && !workspaceDir.startsWith(wsRoot + path.sep)) {
        throw new Error(`multiuser: workspace path escape detected for "${safeId}"`);
    }
    const uploadsDir = path.join(workspaceDir, 'uploads');
    fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });
    try {
        fs.chmodSync(workspaceDir, 0o700);
        fs.chmodSync(uploadsDir, 0o700);
    }
    catch {
        // Non-fatal on filesystems without POSIX chmod
    }
    return {
        userRoot: baseDirs.userRoot,
        workspaceDir,
        uploadsDir,
        venvDir: baseDirs.venvDir,
        tmpDir: baseDirs.tmpDir,
    };
}
//# sourceMappingURL=provider.js.map