import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
export const USER_ID_REGEX = /^[a-zA-Z0-9_-]{3,32}$/;
function safeChmod(targetPath, mode) {
    try {
        fs.chmodSync(targetPath, mode);
    }
    catch {
        // Non-fatal on filesystems/platforms without POSIX chmod
    }
}
function isWithinBase(target, base) {
    return target === base || target.startsWith(base + path.sep);
}
/**
 * Strictly validate a userId so it is safe for filesystem paths and container names.
 * Rejects `..`, `/`, `\`, NUL bytes, and anything outside `/^[a-zA-Z0-9_-]{3,32}$/`.
 */
export function validateUserId(userId) {
    if (typeof userId !== 'string' ||
        userId.includes('\0') ||
        userId.includes('..') ||
        userId.includes('/') ||
        userId.includes('\\') ||
        !USER_ID_REGEX.test(userId)) {
        throw new Error(`multiuser: invalid userId "${String(userId)}"`);
    }
    return userId;
}
/**
 * Load or auto-generate the persistent session signing/HMAC key at
 * `<dataDir>/secrets/session.key` with `0600` permissions.
 * Explicit environment variable overrides take precedence.
 */
export function ensureSessionKey(dataDir, envOverride) {
    const secretsDir = path.join(path.resolve(dataDir), 'secrets');
    const keyPath = path.join(secretsDir, 'session.key');
    const trimmedEnv = envOverride?.trim();
    if (trimmedEnv) {
        if (trimmedEnv.length < 16) {
            throw new Error('multiuser: explicit sessionKey must be at least 16 characters');
        }
        return { key: trimmedEnv, source: 'env', path: keyPath };
    }
    fs.mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    safeChmod(secretsDir, 0o700);
    if (fs.existsSync(keyPath)) {
        const existing = fs.readFileSync(keyPath, 'utf8').trim();
        if (existing.length < 32) {
            throw new Error(`multiuser: existing session key at "${keyPath}" is invalid or truncated`);
        }
        safeChmod(keyPath, 0o600);
        return { key: existing, source: 'file', path: keyPath };
    }
    const generated = crypto.randomBytes(32).toString('hex');
    try {
        fs.writeFileSync(keyPath, `${generated}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        safeChmod(keyPath, 0o600);
        return { key: generated, source: 'generated', path: keyPath };
    }
    catch (err) {
        if (err.code === 'EEXIST') {
            const existing = fs.readFileSync(keyPath, 'utf8').trim();
            if (existing.length < 32) {
                throw new Error(`multiuser: existing session key at "${keyPath}" is invalid or truncated`);
            }
            safeChmod(keyPath, 0o600);
            return { key: existing, source: 'file', path: keyPath };
        }
        throw err;
    }
}
/**
 * Create and enforce `0700` permissions on a user's isolated directories:
 * - `<usersRootDir>/<userId>/workspace/`
 * - `<usersRootDir>/<userId>/workspace/uploads/`
 * - `<usersRootDir>/<userId>/tmp/`
 * - `<usersRootDir>/<userId>/venv/` (lazy by default; created when `options.createVenv` is true)
 */
export function ensureUserDirectories(usersRootDir, userId, options = {}) {
    const safeId = validateUserId(userId);
    const rootResolved = path.resolve(usersRootDir);
    fs.mkdirSync(rootResolved, { recursive: true, mode: 0o700 });
    safeChmod(rootResolved, 0o700);
    const userRoot = path.resolve(rootResolved, safeId);
    if (!isWithinBase(userRoot, rootResolved) || userRoot === rootResolved) {
        throw new Error(`multiuser: user directory escape detected for "${safeId}"`);
    }
    const workspaceDir = path.join(userRoot, 'workspace');
    const uploadsDir = path.join(workspaceDir, 'uploads');
    const venvDir = path.join(userRoot, 'venv');
    const tmpDir = path.join(userRoot, 'tmp');
    fs.mkdirSync(userRoot, { recursive: true, mode: 0o700 });
    safeChmod(userRoot, 0o700);
    fs.mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
    safeChmod(workspaceDir, 0o700);
    fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });
    safeChmod(uploadsDir, 0o700);
    fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    safeChmod(tmpDir, 0o700);
    if (options.createVenv) {
        fs.mkdirSync(venvDir, { recursive: true, mode: 0o700 });
        safeChmod(venvDir, 0o700);
    }
    return { userRoot, workspaceDir, uploadsDir, venvDir, tmpDir };
}
/**
 * Resolve a relative path strictly inside a user's isolated subdirectory
 * (`workspace` | `tmp` | `venv`), defending against `../` traversal, absolute
 * paths, NUL bytes, and symlink escapes (including non-existent targets whose
 * existing parent directory is a symlink pointing outside).
 */
export function resolveSafeUserPath(usersRootDir, userId, relativePath, subdir = 'workspace') {
    const safeId = validateUserId(userId);
    if (typeof relativePath !== 'string' || relativePath.includes('\0')) {
        throw new Error('multiuser: invalid relative path');
    }
    if (path.isAbsolute(relativePath) || /^[a-zA-Z]:[\\/]/.test(relativePath)) {
        throw new Error(`multiuser: absolute path is not allowed ("${relativePath}")`);
    }
    const dirs = ensureUserDirectories(usersRootDir, safeId, { createVenv: subdir === 'venv' });
    const baseDir = subdir === 'tmp' ? dirs.tmpDir : subdir === 'venv' ? dirs.venvDir : dirs.workspaceDir;
    const baseReal = fs.realpathSync(baseDir);
    const normalizedRel = relativePath.trim().replaceAll('\\', '/');
    const lexicalCandidate = path.resolve(baseReal, normalizedRel);
    if (!isWithinBase(lexicalCandidate, baseReal)) {
        throw new Error(`multiuser: path traversal denied ("${relativePath}")`);
    }
    const relFromBase = path.relative(baseReal, lexicalCandidate);
    if (!relFromBase)
        return baseReal;
    const segments = relFromBase.split(path.sep).filter((seg) => seg.length > 0);
    let current = baseReal;
    let missingIdx = -1;
    for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        if (seg === '.' || seg === '..') {
            throw new Error(`multiuser: path traversal denied ("${relativePath}")`);
        }
        const nextPath = path.join(current, seg);
        let stat;
        try {
            stat = fs.lstatSync(nextPath);
        }
        catch (err) {
            if (err.code === 'ENOENT') {
                missingIdx = i;
                break;
            }
            throw err;
        }
        if (stat.isSymbolicLink()) {
            let resolved;
            try {
                resolved = fs.realpathSync(nextPath);
            }
            catch {
                throw new Error(`multiuser: dangling symlink denied ("${relativePath}")`);
            }
            if (!isWithinBase(resolved, baseReal)) {
                throw new Error(`multiuser: symlink escape denied ("${relativePath}")`);
            }
            current = resolved;
        }
        else {
            current = nextPath;
        }
    }
    if (missingIdx !== -1) {
        // Verify the deepest existing ancestor resolves inside baseReal
        const parentReal = fs.realpathSync(current);
        if (!isWithinBase(parentReal, baseReal)) {
            throw new Error(`multiuser: parent symlink escape denied ("${relativePath}")`);
        }
        const remaining = segments.slice(missingIdx);
        const finalPath = path.resolve(parentReal, ...remaining);
        if (!isWithinBase(finalPath, baseReal)) {
            throw new Error(`multiuser: path escape denied ("${relativePath}")`);
        }
        return finalPath;
    }
    const finalReal = fs.realpathSync(current);
    if (!isWithinBase(finalReal, baseReal)) {
        throw new Error(`multiuser: path escape denied ("${relativePath}")`);
    }
    return finalReal;
}
//# sourceMappingURL=paths.js.map