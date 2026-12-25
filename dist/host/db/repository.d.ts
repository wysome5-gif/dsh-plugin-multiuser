import type { AuditLogRecord, AuditResult, DailyUsageRecord, ModelGrant, PluginGrant, PublicUser, UserRole, UserStatus } from '../../shared/types.js';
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
/** Validate userId format so it is always safe for container names and workspace directory names. */
export declare function sanitizeUserId(userId: string): string;
export declare function formatUtcDate(nowMs?: number): string;
/**
 * SQLite persistence repository built on Node.js built-in `node:sqlite`.
 * Zero native C++ dependencies; enforces 0600 file permissions on disk.
 */
export declare class MultiuserRepository {
    private readonly db;
    readonly dbPath: string;
    private closed;
    constructor(dbPath: string);
    close(): void;
    countUsers(): number;
    countAdmins(): number;
    createUser(input: {
        id?: string;
        username: string;
        passwordHash: string;
        role: UserRole;
        workspacePath: string;
        dailyTokenLimit?: number;
        mustChangePassword?: boolean;
    }): PublicUser;
    getUserRowByUsername(username: string): UserRow | undefined;
    getUserRowById(id: string): UserRow | undefined;
    getUserById(id: string): PublicUser | undefined;
    listUsers(): PublicUser[];
    updateUser(id: string, patch: {
        role?: UserRole;
        status?: UserStatus;
        dailyTokenLimit?: number;
        mustChangePassword?: boolean;
        passwordHash?: string;
    }): PublicUser | undefined;
    deleteUser(id: string): boolean;
    createAuthSession(input: {
        tokenHash: string;
        userId: string;
        ipAddress?: string | null;
        userAgent?: string | null;
        expiresAt: number;
    }): void;
    getActiveSessionWithUser(tokenHash: string, nowMs?: number): {
        session: SessionRow;
        user: PublicUser;
    } | undefined;
    deleteAuthSession(tokenHash: string): boolean;
    deleteSessionsForUser(userId: string): number;
    pruneExpiredSessions(nowMs?: number): number;
    listModelGrants(userId: string): ModelGrant[];
    replaceModelGrants(userId: string, grants: readonly {
        providerId: string;
        modelId: string;
        isDefault?: boolean;
    }[]): ModelGrant[];
    hasModelGrant(userId: string, providerId: string, modelId: string): boolean;
    listPluginGrants(userId: string): PluginGrant[];
    replacePluginGrants(userId: string, grants: readonly {
        pluginId: string;
        allowedTools: '*' | readonly string[];
    }[]): PluginGrant[];
    assignSessionOwner(sessionId: string, ownerUserId: string): void;
    getSessionOwner(sessionId: string): string | undefined;
    listSessionIdsForUser(ownerUserId: string): string[];
    deleteSessionAcl(sessionId: string): boolean;
    addTokenUsage(userId: string, promptTokens: number, completionTokens: number, dateStr?: string): void;
    getDailyTokenUsage(userId: string, dateStr?: string): DailyUsageRecord;
    listDailyUsageRanking(dateStr?: string, limit?: number): DailyUsageRecord[];
    writeAuditLog(entry: {
        userId?: string | null;
        action: string;
        target?: string | null;
        result: AuditResult;
        meta?: Record<string, unknown> | null;
    }): void;
    listAuditLogs(options?: {
        userId?: string;
        action?: string;
        result?: AuditResult;
        limit?: number;
        offset?: number;
    }): AuditLogRecord[];
}
