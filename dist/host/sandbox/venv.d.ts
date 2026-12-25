export interface VenvEnsureResult {
    readonly venvDir: string;
    readonly binDir: string;
    readonly pythonBin: string;
    readonly pipBin: string;
    readonly created: boolean;
    readonly tool: 'existing' | 'uv' | 'python3-venv';
}
export interface VenvCommandRunner {
    which(name: string): string | undefined;
    exists(filePath: string): boolean;
    run(binary: string, args: readonly string[], timeoutMs?: number): {
        status: number;
        stderr: string;
    };
}
/** Detect whether a command/argv invokes Python tooling and benefits from lazy venv creation. */
export declare function commandNeedsPythonVenv(command?: string, argv?: readonly string[]): boolean;
/**
 * Rewrite hardcoded host venv shebangs (e.g. `#!/data/users/u_abc/venv/bin/python3`)
 * to `#!/usr/bin/env python3` so installed scripts (like `pip`) execute cleanly both:
 * - inside `bwrap` (where `/venv/bin` is first on `PATH`)
 * - inside `Landlock` (where `<hostVenvDir>/bin` is first on `PATH`)
 */
export declare function normalizeVenvShebangs(binDir: string, venvDir: string): number;
/**
 * Lazily ensure a per-user isolated Python virtual environment at `<usersRootDir>/<userId>/venv`.
 * - Prefers `uv venv --seed --python <systemPython>` when `uv` is available.
 * - Falls back to `<systemPython> -m venv <venvDir>`.
 * - Prefers `/usr/bin/python3` so the venv Python symlink remains valid inside `bwrap` (`--ro-bind /usr /usr`).
 * - Concurrent calls for the same user share a single initialization promise.
 */
export declare function ensureUserPythonVenv(usersRootDir: string, userId: string, options?: {
    runner?: VenvCommandRunner;
    venvDirOverride?: string;
}): Promise<VenvEnsureResult>;
