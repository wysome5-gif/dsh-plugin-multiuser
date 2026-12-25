import type { MultiuserRepository } from '../db/repository.js';
import type { DshAgentLike, DshToolEntry } from '../types/dsh-ambient.js';
/**
 * Tools unconditionally stripped from regular users regardless of plugin grants.
 * Protects host plugin management, shared MCP configuration, scheduling, and global settings.
 *
 * Security boundary: regular members MUST NOT install third-party plugins or mutate shared
 * host MCP configs, because those execute outside the per-user subprocess sandbox.
 */
export declare const MANDATORY_DENY_TOOLS: ReadonlySet<string>;
/**
 * Host execution & filesystem tools disabled in Phase 1 when `sandboxEnabled === false`.
 * Once Phase 2 container sandbox is active, these tools execute strictly inside the user's container.
 */
export declare const HOST_EXEC_TOOLS: ReadonlySet<string>;
/**
 * Default safe base plugin grants automatically assigned to newly created
 * regular users (`role: 'user'`). Zero host-filesystem or privilege-escalation risk.
 */
export declare const DEFAULT_BASE_PLUGIN_GRANTS: readonly {
    pluginId: string;
    allowedTools: '*' | string[];
}[];
/** Assign default base plugin grants to a user (idempotent if called on empty grants). */
export declare function ensureDefaultPluginGrants(repo: MultiuserRepository, userId: string, overwrite?: boolean): void;
/** Built-in safe interactive tools always visible for regular chat. */
export declare const ALWAYS_ALLOWED_BASE_TOOLS: ReadonlySet<string>;
export interface ToolDecision {
    readonly allowed: boolean;
    readonly reason?: string;
}
/** Decide whether a specific tool should be visible to a regular user. */
export declare function evaluateToolPermission(tool: DshToolEntry, userId: string, repo: MultiuserRepository, sandboxEnabled: boolean): ToolDecision;
/** Enforce sandboxPolicy lockdown so regular users cannot escalate to `danger-full-access`. */
export declare function clampSandboxModeForUser(requestedMode: string): 'read-only' | 'workspace-write';
export interface AgentGuardOptions {
    repo: MultiuserRepository;
    sandboxEnabled: boolean;
    resolveOwnerByCwd?: (cwd: string | undefined) => string | undefined;
    onSessionClaimed?: (userId: string) => void;
    onBindSandbox?: (agent: DshAgentLike, userId: string) => Promise<void> | void;
}
/**
 * Apply runtime tool/skill pruning, sandbox policy lock, and container binding
 * whenever an Agent instance is created for a regular user.
 */
export declare function applyAgentGuard(agent: DshAgentLike, options: AgentGuardOptions): Promise<{
    prunedTools: string[];
    prunedSkills: string[];
    ownerUserId?: string;
    skippedReason?: string;
}>;
