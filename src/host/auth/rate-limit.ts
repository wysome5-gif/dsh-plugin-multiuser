export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly retryAfterSec: number;
  readonly dimension?: 'ip' | 'account' | 'ip+account';
}

interface Bucket {
  failures: number[];
  lockedUntil: number;
}

/**
 * Dual-dimension (IP + Account) sliding-window login brute-force limiter.
 * Default: 5 consecutive failures within 5 minutes locks for 15 minutes.
 */
export class LoginRateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly windowMs: number;
  private readonly maxAttempts: number;
  private readonly lockMs: number;

  constructor(options: {
    windowMs?: number;
    maxAttempts?: number;
    lockMs?: number;
  } = {}) {
    this.windowMs = options.windowMs ?? 5 * 60 * 1000;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.lockMs = options.lockMs ?? 15 * 60 * 1000;
  }

  private keys(ip: string, username: string): Array<{ key: string; dim: 'ip' | 'account' | 'ip+account'; limit: number }> {
    const normIp = ip.trim() || 'unknown';
    const normUser = username.trim().toLowerCase() || 'unknown';
    return [
      { key: `ip+u:${normIp}:${normUser}`, dim: 'ip+account', limit: this.maxAttempts },
      { key: `u:${normUser}`, dim: 'account', limit: this.maxAttempts * 2 },
      { key: `ip:${normIp}`, dim: 'ip', limit: this.maxAttempts * 4 },
    ];
  }

  check(ip: string, username: string, nowMs: number = Date.now()): RateLimitDecision {
    let maxRetryMs = 0;
    let blockedDim: 'ip' | 'account' | 'ip+account' | undefined;
    for (const { key, dim } of this.keys(ip, username)) {
      const bucket = this.buckets.get(key);
      if (!bucket) continue;
      if (bucket.lockedUntil > nowMs) {
        const remaining = bucket.lockedUntil - nowMs;
        if (remaining > maxRetryMs) {
          maxRetryMs = remaining;
          blockedDim = dim;
        }
      }
    }
    if (blockedDim) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil(maxRetryMs / 1000)),
        dimension: blockedDim,
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  recordFailure(ip: string, username: string, nowMs: number = Date.now()): RateLimitDecision {
    const cutoff = nowMs - this.windowMs;
    let lockedDim: 'ip' | 'account' | 'ip+account' | undefined;
    let maxRetryMs = 0;

    for (const { key, dim, limit } of this.keys(ip, username)) {
      let bucket = this.buckets.get(key);
      if (!bucket) {
        bucket = { failures: [], lockedUntil: 0 };
        this.buckets.set(key, bucket);
      }
      bucket.failures = bucket.failures.filter((ts) => ts > cutoff);
      bucket.failures.push(nowMs);
      if (bucket.failures.length >= limit) {
        bucket.lockedUntil = nowMs + this.lockMs;
        bucket.failures = [];
        if (this.lockMs > maxRetryMs) {
          maxRetryMs = this.lockMs;
          lockedDim = dim;
        }
      }
    }

    if (lockedDim) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil(maxRetryMs / 1000)),
        dimension: lockedDim,
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  recordSuccess(ip: string, username: string): void {
    const normIp = ip.trim() || 'unknown';
    const normUser = username.trim().toLowerCase() || 'unknown';
    this.buckets.delete(`ip+u:${normIp}:${normUser}`);
    this.buckets.delete(`u:${normUser}`);
  }

  prune(nowMs: number = Date.now()): void {
    const cutoff = nowMs - this.windowMs;
    for (const [key, bucket] of this.buckets.entries()) {
      bucket.failures = bucket.failures.filter((ts) => ts > cutoff);
      if (bucket.failures.length === 0 && bucket.lockedUntil <= nowMs) {
        this.buckets.delete(key);
      }
    }
  }
}
