import type { SandboxProviderName, UserDirectories } from '../../shared/types.js';
export interface SandboxExecuteOptions {
    /** Authenticated user ID (strictly validated before touching filesystem). */
    readonly userId: string;
    /** Shell command executed via `/bin/sh -c`. Provide either `command` or `argv`. */
    readonly command?: string;
    /** Direct argv array (preferred when invoking structured tools). */
    readonly argv?: readonly string[];
    /** Working directory (sandbox-relative, `/workspace/...` for mounted providers, or host workspace path). */
    readonly cwd?: string;
    /** Wall-clock timeout in ms (defaults to configured `sandboxTimeoutMs`, usually 30_000). */
    readonly timeoutMs?: number;
    /** Allow outbound network access for this command (default: false / isolated). */
    readonly allowNetwork?: boolean;
    /** Optional stdin content written to the child process before closing stdin. */
    readonly stdin?: string;
    /** Optional cancellation signal. */
    readonly signal?: AbortSignal;
    /** Per-stream output byte cap (defaults to configured `sandboxMaxOutputBytes`). */
    readonly maxOutputBytes?: number;
    /** Force lazy creation of `users/<userId>/venv` before execution. */
    readonly ensurePythonVenv?: boolean;
    /** Optional non-sensitive extra env vars (filtered against `SENSITIVE_ENV_KEY_RE`). */
    readonly extraEnv?: Readonly<Record<string, string>>;
}
export interface SandboxExecuteResult {
    readonly exitCode: number;
    readonly signal: NodeJS.Signals | null;
    readonly stdout: string;
    readonly stderr: string;
    readonly timedOut: boolean;
    readonly aborted: boolean;
    readonly truncatedStdout: boolean;
    readonly truncatedStderr: boolean;
    readonly provider: SandboxProviderName;
}
/**
 * Pluggable multi-user sandbox execution provider interface.
 *
 * Security boundary note: regular members (`role: 'user'`) are strictly forbidden
 * from installing third-party plugins or modifying shared host MCP configurations,
 * because host-loaded plugins and MCP servers execute outside this subprocess sandbox.
 */
export interface SandboxProvider {
    readonly name: SandboxProviderName;
    /**
     * Mount point of the user's workspace inside the sandbox namespace (e.g. `'/workspace'`
     * for `bwrap`/`docker`/`podman`). `undefined` for host-path providers (`landlock`/`unsafe-local`).
     */
    readonly workspaceMountPath?: string;
    /** Functional availability probe for this host. */
    isAvailable(): Promise<boolean>;
    /** Execute one command strictly inside this user's isolated sandbox. */
    execute(options: SandboxExecuteOptions): Promise<SandboxExecuteResult>;
}
/** Regex blocking any secret-like environment variable key from entering the sandbox. */
export declare const SENSITIVE_ENV_KEY_RE: RegExp;
/**
 * Filter optional caller-supplied environment overrides to guarantee host
 * credentials, API keys, DB strings, and session keys can never leak in.
 */
export declare function filterExtraEnv(extraEnv: Readonly<Record<string, string>> | undefined): Record<string, string>;
/** Build a clear Fail-Closed error message guiding the operator on how to install a sandbox. */
export declare function buildFailClosedMessage(details?: string): string;
export declare class SandboxUnavailableError extends Error {
    readonly code = "SANDBOX_UNAVAILABLE";
    constructor(details?: string, message?: string);
}
/** Validate and extract the argv to run inside the sandbox. */
export declare function resolveExecutionArgv(options: Pick<SandboxExecuteOptions, 'command' | 'argv'>): string[];
/**
 * Resolve per-user sandbox directories consistently for both:
 * - Standard unified layout: `<usersDir>/<userId>/{workspace,workspace/uploads,venv,tmp}`
 * - Legacy explicit workspaces layout: `workspaceDir = <workspacesDir>/<userId>`,
 *   `venvDir` & `tmpDir` under `<usersDir>/<userId>/{venv,tmp}` (keeping workspace layout backwards-compatible).
 */
export declare function resolveUserSandboxDirs(options: {
    readonly usersDir: string;
    readonly workspacesDir?: string;
    readonly explicitWorkspacesDir?: boolean;
    readonly createVenv?: boolean;
}, userId: string): UserDirectories;
