import type { MultiuserRepository } from '../db/repository.js';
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
export declare class QuotaGuard {
    private readonly repo;
    constructor(repo: MultiuserRepository);
    check(userId: string, dateStr?: string): QuotaCheckResult;
    record(userId: string, promptTokens: number, completionTokens: number, dateStr?: string): void;
}
