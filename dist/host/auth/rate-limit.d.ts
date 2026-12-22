export interface RateLimitDecision {
    readonly allowed: boolean;
    readonly retryAfterSec: number;
    readonly dimension?: 'ip' | 'account' | 'ip+account';
}
/**
 * Dual-dimension (IP + Account) sliding-window login brute-force limiter.
 * Default: 5 consecutive failures within 5 minutes locks for 15 minutes.
 */
export declare class LoginRateLimiter {
    private readonly buckets;
    private readonly windowMs;
    private readonly maxAttempts;
    private readonly lockMs;
    constructor(options?: {
        windowMs?: number;
        maxAttempts?: number;
        lockMs?: number;
    });
    private keys;
    check(ip: string, username: string, nowMs?: number): RateLimitDecision;
    recordFailure(ip: string, username: string, nowMs?: number): RateLimitDecision;
    recordSuccess(ip: string, username: string): void;
    prune(nowMs?: number): void;
}
