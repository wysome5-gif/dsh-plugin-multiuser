import type { MultiuserRepository } from '../db/repository.js';
import { formatUtcDate } from '../db/repository.js';

export interface QuotaCheckResult {
  readonly allowed: boolean;
  readonly used: number;
  readonly limit: number;
  readonly remaining: number;
}

/**
 * Per-user daily token quota tracker and circuit breaker.
 * `dailyTokenLimit === 0` means unlimited.
 */
export class QuotaGuard {
  constructor(private readonly repo: MultiuserRepository) {}

  check(userId: string, dateStr = formatUtcDate()): QuotaCheckResult {
    const user = this.repo.getUserById(userId);
    if (!user || user.status !== 'active') {
      return { allowed: false, used: 0, limit: 0, remaining: 0 };
    }
    const limit = user.dailyTokenLimit;
    const usage = this.repo.getDailyTokenUsage(userId, dateStr);
    if (limit <= 0) {
      return { allowed: true, used: usage.totalTokens, limit: 0, remaining: Infinity };
    }
    const remaining = Math.max(0, limit - usage.totalTokens);
    return {
      allowed: usage.totalTokens < limit,
      used: usage.totalTokens,
      limit,
      remaining,
    };
  }

  record(
    userId: string,
    promptTokens: number,
    completionTokens: number,
    dateStr = formatUtcDate(),
  ): void {
    this.repo.addTokenUsage(userId, promptTokens, completionTokens, dateStr);
  }
}
