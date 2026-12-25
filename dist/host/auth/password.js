import crypto from 'node:crypto';
import { promisify } from 'node:util';
const scryptAsync = promisify(crypto.scrypt);
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SALT_BYTES = 16;
/**
 * Hash a plaintext password using Node.js built-in scrypt (zero native dependencies).
 * Format: $scrypt$n=16384,r=8,p=1$<salt_b64url>$<hash_b64url>
 */
export async function hashPassword(password) {
    if (typeof password !== 'string' || password.length === 0) {
        throw new Error('Password must not be empty');
    }
    const salt = crypto.randomBytes(SALT_BYTES);
    const derived = await scryptAsync(password, salt, SCRYPT_KEYLEN, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        maxmem: 64 * 1024 * 1024,
    });
    return `$scrypt$n=${SCRYPT_N},r=${SCRYPT_R},p=${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}
/**
 * Verify a plaintext password against a stored hash using timing-safe comparison.
 */
export async function verifyPassword(password, storedHash) {
    if (!password || !storedHash)
        return false;
    const parts = storedHash.split('$');
    // Expected: ['', 'scrypt', 'n=...,r=...,p=...', '<salt>', '<hash>']
    if (parts.length !== 5 || parts[1] !== 'scrypt') {
        return false;
    }
    const paramsStr = parts[2] ?? '';
    const saltStr = parts[3] ?? '';
    const expectedStr = parts[4] ?? '';
    const params = new Map();
    for (const kv of paramsStr.split(',')) {
        const [k, v] = kv.split('=');
        const num = Number.parseInt(v ?? '', 10);
        if (k && Number.isFinite(num) && num > 0)
            params.set(k, num);
    }
    const N = params.get('n');
    const r = params.get('r');
    const p = params.get('p');
    if (!N || !r || !p)
        return false;
    let salt;
    let expected;
    try {
        salt = Buffer.from(saltStr, 'base64url');
        expected = Buffer.from(expectedStr, 'base64url');
    }
    catch {
        return false;
    }
    if (salt.length < 8 || expected.length < 16)
        return false;
    try {
        const actual = await scryptAsync(password, salt, expected.length, {
            N,
            r,
            p,
            maxmem: 128 * 1024 * 1024,
        });
        return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
    }
    catch {
        return false;
    }
}
/** Generate a cryptographically random opaque session token (256 bits). */
export function generateSessionToken() {
    return crypto.randomBytes(32).toString('base64url');
}
/**
 * Compute session token digest for database storage.
 * Uses HMAC-SHA256 keyed by `sessionKey` when provided, otherwise plain SHA-256.
 */
export function hashSessionToken(token, sessionKey) {
    if (sessionKey) {
        return crypto.createHmac('sha256', sessionKey).update(token, 'utf8').digest('hex');
    }
    return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}
/** Validate minimum password policy for new/changed passwords. */
export function validatePasswordStrength(password) {
    if (password.length < 8)
        return '密码长度至少为 8 位';
    if (password.length > 256)
        return '密码长度不能超过 256 位';
    let classes = 0;
    if (/[a-z]/.test(password))
        classes++;
    if (/[A-Z]/.test(password))
        classes++;
    if (/[0-9]/.test(password))
        classes++;
    if (/[^a-zA-Z0-9]/.test(password))
        classes++;
    if (classes < 2)
        return '密码需至少包含大小写字母、数字、特殊字符中的两类';
    return null;
}
//# sourceMappingURL=password.js.map