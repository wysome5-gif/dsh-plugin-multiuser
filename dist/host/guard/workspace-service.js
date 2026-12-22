import fs from 'node:fs';
import path from 'node:path';
function safeRealpath(dirPath) {
    let current = path.resolve(dirPath);
    const suffix = [];
    while (true) {
        try {
            const real = fs.realpathSync(current);
            return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
        }
        catch {
            const parent = path.dirname(current);
            if (parent === current) {
                return path.resolve(dirPath);
            }
            suffix.push(path.basename(current));
            current = parent;
        }
    }
}
export function defaultCloudWorkspaceTitle(username) {
    return `云电脑 · ${username}`;
}
/**
 * Manages the 1:1 mapping between each regular user and their dedicated
 * sandbox / cloud-computer Workspace inside DSH's `workspaceRegistry`.
 *
 * - Regular users NEVER need `directoryPicker` or `workspace/create`.
 * - Every regular user's workspace is auto-created on startup / user creation.
 * - Any new Session created with `cwd` inside that user's workspace directory
 *   is automatically attributed to that user in `sessions_acl`.
 */
export class UserWorkspaceService {
    repo;
    userToWorkspace = new Map();
    workspaceToUser = new Map();
    registry;
    constructor(repo) {
        this.repo = repo;
    }
    attachRegistry(registry) {
        this.registry = registry;
    }
    getWorkspaceId(userId) {
        return this.userToWorkspace.get(userId)?.workspaceId;
    }
    getWorkspaceInfo(userId) {
        return this.userToWorkspace.get(userId);
    }
    getUserIdByWorkspaceId(workspaceId) {
        return this.workspaceToUser.get(workspaceId);
    }
    /** Find which regular user owns a given session `cwd` path (strict boundary check). */
    findUserIdByCwd(cwd) {
        if (!cwd || typeof cwd !== 'string')
            return undefined;
        const realCwd = safeRealpath(cwd);
        // 1. Check active registered workspace paths first
        for (const [userId, info] of this.userToWorkspace.entries()) {
            if (realCwd === info.canonicalPath || realCwd.startsWith(info.canonicalPath + path.sep)) {
                return userId;
            }
        }
        // 2. Fall back to database `users.workspace_path` (covers before registry attaches)
        for (const user of this.repo.listUsers()) {
            if (user.role !== 'user' || user.status !== 'active')
                continue;
            const canonical = safeRealpath(user.workspacePath);
            if (realCwd === canonical || realCwd.startsWith(canonical + path.sep)) {
                return user.id;
            }
        }
        return undefined;
    }
    /**
     * Ensure the user's isolated directory and DSH Workspace exist, and backfill
     * any sessions already attached to that workspace into `sessions_acl`.
     */
    async ensureUserWorkspace(user) {
        if (user.role !== 'user' || user.status !== 'active')
            return undefined;
        const wsDir = path.resolve(user.workspacePath);
        fs.mkdirSync(wsDir, { recursive: true, mode: 0o700 });
        fs.mkdirSync(path.join(wsDir, 'uploads'), { recursive: true, mode: 0o700 });
        const canonicalPath = safeRealpath(wsDir);
        const title = defaultCloudWorkspaceTitle(user.username);
        if (!this.registry)
            return undefined;
        const entity = await this.registry.create(canonicalPath, title);
        this.userToWorkspace.set(user.id, {
            workspaceId: entity.id,
            title: entity.title ?? title,
            canonicalPath,
        });
        this.workspaceToUser.set(entity.id, user.id);
        // Backfill sessions already residing in this user's dedicated workspace
        if (Array.isArray(entity.sessionIds)) {
            for (const sid of entity.sessionIds) {
                if (!this.repo.getSessionOwner(sid)) {
                    try {
                        this.repo.assignSessionOwner(sid, user.id);
                    }
                    catch {
                        // Skip if already owned by another user
                    }
                }
            }
        }
        return { workspaceId: entity.id, title: entity.title ?? title };
    }
    /** Provision cloud/sandbox workspaces for all active regular users. */
    async ensureAllUsers() {
        let count = 0;
        for (const user of this.repo.listUsers()) {
            if (user.role !== 'user' || user.status !== 'active')
                continue;
            try {
                const res = await this.ensureUserWorkspace(user);
                if (res)
                    count++;
            }
            catch {
                // Ignore single-user provisioning error so others still proceed
            }
        }
        return count;
    }
    /** Claim a newly created session into `sessions_acl` if its cwd belongs to a regular user. */
    claimSessionIfOwnedByCwd(sessionId, cwd) {
        const existing = this.repo.getSessionOwner(sessionId);
        if (existing)
            return existing;
        const ownerId = this.findUserIdByCwd(cwd);
        if (!ownerId)
            return undefined;
        try {
            this.repo.assignSessionOwner(sessionId, ownerId);
            return ownerId;
        }
        catch {
            return this.repo.getSessionOwner(sessionId);
        }
    }
}
//# sourceMappingURL=workspace-service.js.map