/**
 * Hash a plaintext password using Node.js built-in scrypt (zero native dependencies).
 * Format: $scrypt$n=16384,r=8,p=1$<salt_b64url>$<hash_b64url>
 */
export declare function hashPassword(password: string): Promise<string>;
/**
 * Verify a plaintext password against a stored hash using timing-safe comparison.
 */
export declare function verifyPassword(password: string, storedHash: string): Promise<boolean>;
/** Generate a cryptographically random opaque session token (256 bits). */
export declare function generateSessionToken(): string;
/**
 * Compute session token digest for database storage.
 * Uses HMAC-SHA256 keyed by `sessionKey` when provided, otherwise plain SHA-256.
 */
export declare function hashSessionToken(token: string, sessionKey?: string): string;
/** Validate minimum password policy for new/changed passwords. */
export declare function validatePasswordStrength(password: string): string | null;
