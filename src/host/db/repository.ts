import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import type {
  AuditLogRecord,
  AuditResult,
  DailyUsageRecord,
  ModelGrant,
  PluginGrant,
  PublicUser,
  UserRole,
  UserStatus,
} from '../../shared/types.js';
import { validateUserId } from '../storage/paths.js';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_CANDIDATES = [
  path.join(MODULE_DIR, 'schema.sql'),
  path.resolve(MODULE_DIR, '../../../src/host/db/schema.sql'),
];

function loadSchemaSql(): string {
  for (const candidate of SCHEMA_CANDIDATES) {
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  throw new Error(`multiuser: schema.sql not found in candidates: ${SCHEMA_CANDIDATES.join(', ')}`);
}

export interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  role: UserRole;
  status: UserStatus;
  workspace_path: string;
  daily_token_limit: number;
  must_change_password: number;
  created_at: number;
  updated_at: number;
}

export interface SessionRow {
  token_hash: string;
  user_id: string;
  ip_address: string | null;
  user_agent: string | null;
  expires_at: number;
  created_at: number;
}

function toPublicUser(row: UserRow): PublicUser {
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    status: row.status,
    workspacePath: row.workspace_path,
    dailyTokenLimit: row.daily_token_limit,
    mustChangePassword: row.must_change_password === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseAllowedTools(raw: string): '*' | string[] {
  const trimmed = raw.trim();
  if (trimmed === '*' || trimmed === '') return '*';
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed) && parsed.every((item): item is string => typeof item === 'string')) {
      return parsed;
    }
  } catch {
    // Fall closed on corrupt JSON: allow no tools rather than '*'
  }
  return [];
}

/** Validate userId format so it is always safe for container names and workspace directory names. */
export function sanitizeUserId(userId: string): string {
  return validateUserId(userId);
}

export function formatUtcDate(nowMs: number = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

/**
 * SQLite persistence repository built on Node.js built-in `node:sqlite`.
 * Zero native C++ dependencies; enforces 0600 file permissions on disk.
 */
export class MultiuserRepository {
  private readonly db: DatabaseSync;
  readonly dbPath: string;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // Non-fatal on platforms without POSIX chmod
      }
    }
    this.db.exec(loadSchemaSql());
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  // ---- Users ----

  countUsers(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number };
    return Number(row.cnt);
  }

  countAdmins(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").get() as { cnt: number };
    return Number(row.cnt);
  }

  createUser(input: {
    id?: string;
    username: string;
    passwordHash: string;
    role: UserRole;
    workspacePath: string;
    dailyTokenLimit?: number;
    mustChangePassword?: boolean;
  }): PublicUser {
    const id = sanitizeUserId(input.id ?? `u_${crypto.randomUUID().replaceAll('-', '').slice(0, 16)}`);
    const username = input.username.trim();
    if (!/^[a-zA-Z0-9._@-]{2,64}$/.test(username)) {
      throw new Error(`multiuser: invalid username "${username}"`);
    }
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO users (id, username, password_hash, role, status, workspace_path, daily_token_limit, must_change_password, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        username,
        input.passwordHash,
        input.role,
        input.workspacePath,
        Math.max(0, Math.floor(input.dailyTokenLimit ?? 0)),
        input.mustChangePassword ? 1 : 0,
        now,
        now,
      );
    const created = this.getUserById(id);
    if (!created) throw new Error('multiuser: failed to reload created user');
    return created;
  }

  getUserRowByUsername(username: string): UserRow | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(username.trim()) as UserRow | undefined;
  }

  getUserRowById(id: string): UserRow | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE id = ?')
      .get(id) as UserRow | undefined;
  }

  getUserById(id: string): PublicUser | undefined {
    const row = this.getUserRowById(id);
    return row ? toPublicUser(row) : undefined;
  }

  listUsers(): PublicUser[] {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY created_at ASC')
      .all() as unknown as UserRow[];
    return rows.map(toPublicUser);
  }

  updateUser(
    id: string,
    patch: {
      role?: UserRole;
      status?: UserStatus;
      dailyTokenLimit?: number;
      mustChangePassword?: boolean;
      passwordHash?: string;
    },
  ): PublicUser | undefined {
    const existing = this.getUserRowById(id);
    if (!existing) return undefined;
    const now = Date.now();
    this.db
      .prepare(
        `UPDATE users
         SET role = ?, status = ?, daily_token_limit = ?, must_change_password = ?, password_hash = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.role ?? existing.role,
        patch.status ?? existing.status,
        patch.dailyTokenLimit !== undefined ? Math.max(0, Math.floor(patch.dailyTokenLimit)) : existing.daily_token_limit,
        patch.mustChangePassword !== undefined ? (patch.mustChangePassword ? 1 : 0) : existing.must_change_password,
        patch.passwordHash ?? existing.password_hash,
        now,
        id,
      );
    return this.getUserById(id);
  }

  deleteUser(id: string): boolean {
    const info = this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
    return Number(info.changes) > 0;
  }

  // ---- Auth Sessions ----

  createAuthSession(input: {
    tokenHash: string;
    userId: string;
    ipAddress?: string | null;
    userAgent?: string | null;
    expiresAt: number;
  }): void {
    this.db
      .prepare(
        `INSERT INTO auth_sessions (token_hash, user_id, ip_address, user_agent, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.tokenHash,
        input.userId,
        input.ipAddress ?? null,
        input.userAgent ?? null,
        input.expiresAt,
        Date.now(),
      );
  }

  getActiveSessionWithUser(tokenHash: string, nowMs: number = Date.now()): { session: SessionRow; user: PublicUser } | undefined {
    const row = this.db
      .prepare(
        `SELECT s.token_hash, s.user_id, s.ip_address, s.user_agent, s.expires_at, s.created_at AS s_created_at,
                u.id, u.username, u.password_hash, u.role, u.status, u.workspace_path,
                u.daily_token_limit, u.must_change_password, u.created_at, u.updated_at
         FROM auth_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as (UserRow & {
      token_hash: string;
      user_id: string;
      ip_address: string | null;
      user_agent: string | null;
      expires_at: number;
      s_created_at: number;
    }) | undefined;

    if (!row) return undefined;
    if (row.expires_at <= nowMs) {
      this.deleteAuthSession(tokenHash);
      return undefined;
    }
    if (row.status !== 'active') return undefined;

    return {
      session: {
        token_hash: row.token_hash,
        user_id: row.user_id,
        ip_address: row.ip_address,
        user_agent: row.user_agent,
        expires_at: row.expires_at,
        created_at: row.s_created_at,
      },
      user: toPublicUser(row),
    };
  }

  deleteAuthSession(tokenHash: string): boolean {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash);
    return Number(info.changes) > 0;
  }

  deleteSessionsForUser(userId: string): number {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(userId);
    return Number(info.changes);
  }

  pruneExpiredSessions(nowMs: number = Date.now()): number {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').run(nowMs);
    return Number(info.changes);
  }

  // ---- Model Grants ----

  listModelGrants(userId: string): ModelGrant[] {
    const rows = this.db
      .prepare('SELECT id, user_id, provider_id, model_id, is_default FROM user_model_grants WHERE user_id = ? ORDER BY is_default DESC, id ASC')
      .all(userId) as unknown as Array<{
      id: number;
      user_id: string;
      provider_id: string;
      model_id: string;
      is_default: number;
    }>;
    return rows.map((r) => ({
      id: Number(r.id),
      userId: r.user_id,
      providerId: r.provider_id,
      modelId: r.model_id,
      isDefault: r.is_default === 1,
    }));
  }

  replaceModelGrants(
    userId: string,
    grants: readonly { providerId: string; modelId: string; isDefault?: boolean }[],
  ): ModelGrant[] {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('DELETE FROM user_model_grants WHERE user_id = ?').run(userId);
      const stmt = this.db.prepare(
        `INSERT INTO user_model_grants (user_id, provider_id, model_id, is_default)
         VALUES (?, ?, ?, ?)`,
      );
      let defaultAssigned = false;
      for (const grant of grants) {
        const isDef = Boolean(grant.isDefault) && !defaultAssigned;
        if (isDef) defaultAssigned = true;
        stmt.run(userId, grant.providerId.trim(), grant.modelId.trim(), isDef ? 1 : 0);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.listModelGrants(userId);
  }

  hasModelGrant(userId: string, providerId: string, modelId: string): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 FROM user_model_grants
         WHERE user_id = ? AND provider_id = ? AND (model_id = ? OR model_id = '*')
         LIMIT 1`,
      )
      .get(userId, providerId, modelId);
    if (row) return true;
    // Also allow wildcard provider '*' if explicitly granted
    const globalRow = this.db
      .prepare(
        `SELECT 1 FROM user_model_grants
         WHERE user_id = ? AND provider_id = '*' AND (model_id = ? OR model_id = '*')
         LIMIT 1`,
      )
      .get(userId, modelId);
    return Boolean(globalRow);
  }

  // ---- Plugin Grants ----

  listPluginGrants(userId: string): PluginGrant[] {
    const rows = this.db
      .prepare('SELECT id, user_id, plugin_id, allowed_tools_json FROM user_plugin_grants WHERE user_id = ? ORDER BY id ASC')
      .all(userId) as unknown as Array<{
      id: number;
      user_id: string;
      plugin_id: string;
      allowed_tools_json: string;
    }>;
    return rows.map((r) => ({
      id: Number(r.id),
      userId: r.user_id,
      pluginId: r.plugin_id,
      allowedTools: parseAllowedTools(r.allowed_tools_json),
    }));
  }

  replacePluginGrants(
    userId: string,
    grants: readonly { pluginId: string; allowedTools: '*' | readonly string[] }[],
  ): PluginGrant[] {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('DELETE FROM user_plugin_grants WHERE user_id = ?').run(userId);
      const stmt = this.db.prepare(
        `INSERT INTO user_plugin_grants (user_id, plugin_id, allowed_tools_json)
         VALUES (?, ?, ?)`,
      );
      for (const grant of grants) {
        const serialized =
          grant.allowedTools === '*' ? '*' : JSON.stringify(Array.from(new Set(grant.allowedTools)));
        stmt.run(userId, grant.pluginId.trim(), serialized);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.listPluginGrants(userId);
  }

  // ---- Sessions ACL ----

  assignSessionOwner(sessionId: string, ownerUserId: string): void {
    const existing = this.getSessionOwner(sessionId);
    if (existing !== undefined) {
      if (existing !== ownerUserId) {
        throw new Error(`multiuser: session "${sessionId}" is already owned by another user`);
      }
      return;
    }
    this.db
      .prepare('INSERT INTO sessions_acl (session_id, owner_user_id, created_at) VALUES (?, ?, ?)')
      .run(sessionId, ownerUserId, Date.now());
  }

  getSessionOwner(sessionId: string): string | undefined {
    const row = this.db
      .prepare('SELECT owner_user_id FROM sessions_acl WHERE session_id = ?')
      .get(sessionId) as { owner_user_id: string } | undefined;
    return row?.owner_user_id;
  }

  listSessionIdsForUser(ownerUserId: string): string[] {
    const rows = this.db
      .prepare('SELECT session_id FROM sessions_acl WHERE owner_user_id = ? ORDER BY created_at DESC')
      .all(ownerUserId) as unknown as Array<{ session_id: string }>;
    return rows.map((r) => r.session_id);
  }

  deleteSessionAcl(sessionId: string): boolean {
    const info = this.db.prepare('DELETE FROM sessions_acl WHERE session_id = ?').run(sessionId);
    return Number(info.changes) > 0;
  }

  // ---- Token Usage ----

  addTokenUsage(userId: string, promptTokens: number, completionTokens: number, dateStr = formatUtcDate()): void {
    const p = Math.max(0, Math.floor(promptTokens));
    const c = Math.max(0, Math.floor(completionTokens));
    if (p === 0 && c === 0) return;
    this.db
      .prepare(
        `INSERT INTO token_usage_daily (user_id, usage_date, prompt_tokens, completion_tokens)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id, usage_date) DO UPDATE SET
           prompt_tokens = prompt_tokens + excluded.prompt_tokens,
           completion_tokens = completion_tokens + excluded.completion_tokens`,
      )
      .run(userId, dateStr, p, c);
  }

  getDailyTokenUsage(userId: string, dateStr = formatUtcDate()): DailyUsageRecord {
    const row = this.db
      .prepare(
        'SELECT user_id, usage_date, prompt_tokens, completion_tokens FROM token_usage_daily WHERE user_id = ? AND usage_date = ?',
      )
      .get(userId, dateStr) as
      | { user_id: string; usage_date: string; prompt_tokens: number; completion_tokens: number }
      | undefined;
    const promptTokens = Number(row?.prompt_tokens ?? 0);
    const completionTokens = Number(row?.completion_tokens ?? 0);
    return {
      userId,
      usageDate: dateStr,
      promptTokens,
      completionTokens,
      totalTokens: promptTokens + completionTokens,
    };
  }

  listDailyUsageRanking(dateStr = formatUtcDate(), limit = 100): DailyUsageRecord[] {
    const rows = this.db
      .prepare(
        `SELECT t.user_id, u.username, t.usage_date, t.prompt_tokens, t.completion_tokens
         FROM token_usage_daily t
         LEFT JOIN users u ON u.id = t.user_id
         WHERE t.usage_date = ?
         ORDER BY (t.prompt_tokens + t.completion_tokens) DESC
         LIMIT ?`,
      )
      .all(dateStr, Math.max(1, Math.min(500, limit))) as unknown as Array<{
      user_id: string;
      username: string | null;
      usage_date: string;
      prompt_tokens: number;
      completion_tokens: number;
    }>;
    return rows.map((r) => {
      const promptTokens = Number(r.prompt_tokens);
      const completionTokens = Number(r.completion_tokens);
      return {
        userId: r.user_id,
        username: r.username ?? undefined,
        usageDate: r.usage_date,
        promptTokens,
        completionTokens,
        totalTokens: promptTokens + completionTokens,
      };
    });
  }

  // ---- Audit Logs ----

  writeAuditLog(entry: {
    userId?: string | null;
    action: string;
    target?: string | null;
    result: AuditResult;
    meta?: Record<string, unknown> | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO audit_logs (timestamp, user_id, action, target, result, meta_json)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        Date.now(),
        entry.userId ?? null,
        entry.action,
        entry.target ?? null,
        entry.result,
        entry.meta ? JSON.stringify(entry.meta) : null,
      );
  }

  listAuditLogs(options: { userId?: string; action?: string; result?: AuditResult; limit?: number; offset?: number } = {}): AuditLogRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (options.userId) {
      clauses.push('user_id = ?');
      params.push(options.userId);
    }
    if (options.action) {
      clauses.push('action = ?');
      params.push(options.action);
    }
    if (options.result) {
      clauses.push('result = ?');
      params.push(options.result);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(500, options.limit ?? 100));
    const offset = Math.max(0, options.offset ?? 0);
    params.push(limit, offset);

    const rows = this.db
      .prepare(
        `SELECT id, timestamp, user_id, action, target, result, meta_json
         FROM audit_logs ${where}
         ORDER BY timestamp DESC, id DESC
         LIMIT ? OFFSET ?`,
      )
      .all(...params) as unknown as Array<{
      id: number;
      timestamp: number;
      user_id: string | null;
      action: string;
      target: string | null;
      result: AuditResult;
      meta_json: string | null;
    }>;

    return rows.map((r) => {
      let meta: Record<string, unknown> | null = null;
      if (r.meta_json) {
        try {
          meta = JSON.parse(r.meta_json) as Record<string, unknown>;
        } catch {
          meta = { raw: r.meta_json };
        }
      }
      return {
        id: Number(r.id),
        timestamp: Number(r.timestamp),
        userId: r.user_id,
        action: r.action,
        target: r.target,
        result: r.result,
        meta,
      };
    });
  }
}
