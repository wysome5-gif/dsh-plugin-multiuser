import type { UserDirectories } from '../../shared/types.js';
export declare const USER_ID_REGEX: RegExp;
/**
 * Strictly validate a userId so it is safe for filesystem paths and container names.
 * Rejects `..`, `/`, `\`, NUL bytes, and anything outside `/^[a-zA-Z0-9_-]{3,32}$/`.
 */
export declare function validateUserId(userId: string): string;
export interface SessionKeyResult {
    readonly key: string;
    readonly source: 'env' | 'file' | 'generated';
    readonly path: string;
}
/**
 * Load or auto-generate the persistent session signing/HMAC key at
 * `<dataDir>/secrets/session.key` with `0600` permissions.
 * Explicit environment variable overrides take precedence.
 */
export declare function ensureSessionKey(dataDir: string, envOverride?: string): SessionKeyResult;
/**
 * Create and enforce `0700` permissions on a user's isolated directories:
 * - `<usersRootDir>/<userId>/workspace/`
 * - `<usersRootDir>/<userId>/workspace/uploads/`
 * - `<usersRootDir>/<userId>/tmp/`
 * - `<usersRootDir>/<userId>/venv/` (lazy by default; created when `options.createVenv` is true)
 */
export declare function ensureUserDirectories(usersRootDir: string, userId: string, options?: {
    createVenv?: boolean;
}): UserDirectories;
/**
 * Resolve a relative path strictly inside a user's isolated subdirectory
 * (`workspace` | `tmp` | `venv`), defending against `../` traversal, absolute
 * paths, NUL bytes, and symlink escapes (including non-existent targets whose
 * existing parent directory is a symlink pointing outside).
 */
export declare function resolveSafeUserPath(usersRootDir: string, userId: string, relativePath: string, subdir?: 'workspace' | 'tmp' | 'venv'): string;
