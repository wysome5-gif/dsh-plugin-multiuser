import crypto from 'node:crypto';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshLogger } from '../types/dsh-ambient.js';

const SETUP_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 unambiguous chars
const SETUP_CODE_LENGTH = 8;

function generateSetupCode(): string {
  const bytes = crypto.randomBytes(SETUP_CODE_LENGTH);
  let out = '';
  for (let i = 0; i < SETUP_CODE_LENGTH; i++) {
    out += SETUP_CODE_ALPHABET[bytes[i]! % SETUP_CODE_ALPHABET.length];
  }
  return out;
}

/**
 * Manages the one-time in-memory First-Run Admin Setup code (`setupCode`).
 * - Created only when no admin account exists in the database.
 * - Verified via constant-time comparison (`crypto.timingSafeEqual`).
 * - Destroyed immediately after successful admin initialization.
 */
export class FirstRunSetupManager {
  private setupCode: string | null = null;

  constructor(private readonly repo: MultiuserRepository) {
    if (this.repo.countAdmins() === 0) {
      this.setupCode = generateSetupCode();
    }
  }

  needsSetup(): boolean {
    if (this.setupCode === null) return false;
    if (this.repo.countAdmins() > 0) {
      this.setupCode = null;
      return false;
    }
    return true;
  }

  isInitialized(): boolean {
    return !this.needsSetup();
  }

  /** Returns the active in-memory setup code (for startup banner/tests only; never expose over HTTP). */
  getSetupCode(): string | null {
    return this.needsSetup() ? this.setupCode : null;
  }

  verifyCode(candidate: string): boolean {
    if (!this.needsSetup() || !this.setupCode) return false;
    if (typeof candidate !== 'string') return false;
    const normalized = candidate.trim().toUpperCase();
    const expectedBuf = Buffer.from(this.setupCode, 'utf8');
    const actualBuf = Buffer.from(normalized, 'utf8');
    if (actualBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  }

  verifyAndConsume(candidate: string): boolean {
    if (!this.verifyCode(candidate)) return false;
    this.complete();
    return true;
  }

  /** Immediately wipe the in-memory setup code after admin creation succeeds. */
  complete(): void {
    this.setupCode = null;
  }

  printStartupBanner(logger: Pick<DshLogger, 'warn' | 'info'>): void {
    if (!this.needsSetup() || !this.setupCode) return;
    const code = this.setupCode;
    const banner = [
      '',
      '================================================================',
      '  [dsh-plugin-multiuser] First-Run Setup Required (needs_setup)',
      '----------------------------------------------------------------',
      '  No administrator account exists yet.',
      `  One-time Setup Code : ${code}`,
      '  Setup Page          : /setup',
      '  Setup API           : POST /api/setup/init',
      '  This code is stored ONLY in memory and destroyed after use.',
      '================================================================',
      '',
    ].join('\n');
    logger.warn(banner);
    process.stderr.write(`${banner}\n`);
  }
}
