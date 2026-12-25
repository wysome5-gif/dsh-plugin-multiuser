import type { MultiuserRepository } from '../db/repository.js';
import type { DshLogger } from '../types/dsh-ambient.js';
/**
 * Manages the one-time in-memory First-Run Admin Setup code (`setupCode`).
 * - Created only when no admin account exists in the database.
 * - Verified via constant-time comparison (`crypto.timingSafeEqual`).
 * - Destroyed immediately after successful admin initialization.
 */
export declare class FirstRunSetupManager {
    private readonly repo;
    private setupCode;
    constructor(repo: MultiuserRepository);
    needsSetup(): boolean;
    isInitialized(): boolean;
    /** Returns the active in-memory setup code (for startup banner/tests only; never expose over HTTP). */
    getSetupCode(): string | null;
    verifyCode(candidate: string): boolean;
    verifyAndConsume(candidate: string): boolean;
    /** Immediately wipe the in-memory setup code after admin creation succeeds. */
    complete(): void;
    printStartupBanner(logger: Pick<DshLogger, 'warn' | 'info'>): void;
}
