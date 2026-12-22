import { formatUtcDate } from '../db/repository.js';
/**
 * Per-user daily token quota tracker and circuit breaker.
 * `dailyTokenLimit === 0` means unlimited.
 */
export class QuotaGuard {
    repo;
    constructor(repo) {
        this.repo = repo;
    }
    check(userId, dateStr = formatUtcDate()) {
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
    record(userId, promptTokens, completionTokens, dateStr = formatUtcDate()) {
        this.repo.addTokenUsage(userId, promptTokens, completionTokens, dateStr);
    }
}
//# sourceMappingURL=quota-guard.js.map