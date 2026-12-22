import type { PublicUser } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
export interface DshWorkspaceEntityLike {
    readonly id: string;
    readonly path: string;
    readonly title?: string;
    readonly sessionIds?: readonly string[];
}
export interface DshWorkspaceRegistryLike {
    create(dirPath: string, title?: string): Promise<DshWorkspaceEntityLike>;
    list(): readonly DshWorkspaceEntityLike[];
    get(id: string): DshWorkspaceEntityLike | undefined;
}
export declare function defaultCloudWorkspaceTitle(username: string): string;
/**
 * Manages the 1:1 mapping between each regular user and their dedicated
 * sandbox / cloud-computer Workspace inside DSH's `workspaceRegistry`.
 *
 * - Regular users NEVER need `directoryPicker` or `workspace/create`.
 * - Every regular user's workspace is auto-created on startup / user creation.
 * - Any new Session created with `cwd` inside that user's workspace directory
 *   is automatically attributed to that user in `sessions_acl`.
 */
export declare class UserWorkspaceService {
    private readonly repo;
    private readonly userToWorkspace;
    private readonly workspaceToUser;
    private registry;
    constructor(repo: MultiuserRepository);
    attachRegistry(registry: DshWorkspaceRegistryLike): void;
    getWorkspaceId(userId: string): string | undefined;
    getWorkspaceInfo(userId: string): {
        workspaceId: string;
        title: string;
        canonicalPath: string;
    } | undefined;
    getUserIdByWorkspaceId(workspaceId: string): string | undefined;
    /** Find which regular user owns a given session `cwd` path (strict boundary check). */
    findUserIdByCwd(cwd: string | undefined): string | undefined;
    /**
     * Ensure the user's isolated directory and DSH Workspace exist, and backfill
     * any sessions already attached to that workspace into `sessions_acl`.
     */
    ensureUserWorkspace(user: PublicUser): Promise<{
        workspaceId: string;
        title: string;
    } | undefined>;
    /** Provision cloud/sandbox workspaces for all active regular users. */
    ensureAllUsers(): Promise<number>;
    /** Claim a newly created session into `sessions_acl` if its cwd belongs to a regular user. */
    claimSessionIfOwnedByCwd(sessionId: string, cwd: string | undefined): string | undefined;
}
