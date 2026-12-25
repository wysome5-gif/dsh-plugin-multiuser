import { stripIncludePrefix } from '../../shared/localize.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshAgentLike, DshToolEntry } from '../types/dsh-ambient.js';

/**
 * Tools unconditionally stripped from regular users regardless of plugin grants.
 * Protects host plugin management, shared MCP configuration, scheduling, and global settings.
 *
 * Security boundary: regular members MUST NOT install third-party plugins or mutate shared
 * host MCP configs, because those execute outside the per-user subprocess sandbox.
 */
export const MANDATORY_DENY_TOOLS: ReadonlySet<string> = new Set([
  'plugin_manager',
  'plugin_market',
  'plugin_install',
  'plugin_uninstall',
  'dsh_plugin_manager',
  'dsh_config_write',
  'mcp_install',
  'mcp_config_write',
  'mcp_server_add',
  'mcp_server_remove',
  'settings_mutate',
  'schedule_host',
  'system_cron',
  'cordis_eval',
  'exec_host_switch',
]);

/**
 * Host execution & filesystem tools disabled in Phase 1 when `sandboxEnabled === false`.
 * Once Phase 2 container sandbox is active, these tools execute strictly inside the user's container.
 */
export const HOST_EXEC_TOOLS: ReadonlySet<string> = new Set([
  'bash',
  'sh',
  'pwsh',
  'powershell',
  'shell',
  'exec',
  'terminal',
  'read',
  'write',
  'edit',
  'glob',
  'grep',
  'ls',
  'fs_read',
  'fs_write',
  'fs_edit',
]);

/**
 * Default safe base plugin grants automatically assigned to newly created
 * regular users (`role: 'user'`). Zero host-filesystem or privilege-escalation risk.
 */
export const DEFAULT_BASE_PLUGIN_GRANTS: readonly { pluginId: string; allowedTools: '*' | string[] }[] = Object.freeze([
  { pluginId: 'tool-todo', allowedTools: '*' },
  { pluginId: 'tool-goal', allowedTools: '*' },
  { pluginId: 'user-questions', allowedTools: '*' },
]);

/** Assign default base plugin grants to a user (idempotent if called on empty grants). */
export function ensureDefaultPluginGrants(
  repo: MultiuserRepository,
  userId: string,
  overwrite = false,
): void {
  if (!overwrite && repo.listPluginGrants(userId).length > 0) return;
  repo.replacePluginGrants(userId, DEFAULT_BASE_PLUGIN_GRANTS);
}

/** Built-in safe interactive tools always visible for regular chat. */
export const ALWAYS_ALLOWED_BASE_TOOLS: ReadonlySet<string> = new Set([
  'todo',
  'todo_read',
  'todo_write',
  'todoread',
  'todowrite',
  'goal',
  'goal_get',
  'goal_create',
  'goal_update',
  'think',
  'ask_user',
  'ask_question',
  'user_question',
]);

export interface ToolDecision {
  readonly allowed: boolean;
  readonly reason?: string;
}

/** Decide whether a specific tool should be visible to a regular user. */
export function evaluateToolPermission(
  tool: DshToolEntry,
  userId: string,
  repo: MultiuserRepository,
  sandboxEnabled: boolean,
): ToolDecision {
  const name = tool.name.trim();
  if (MANDATORY_DENY_TOOLS.has(name)) {
    return { allowed: false, reason: 'mandatory-blacklist' };
  }
  if (!sandboxEnabled && HOST_EXEC_TOOLS.has(name)) {
    return { allowed: false, reason: 'sandbox-disabled-phase1-lockdown' };
  }
  if (ALWAYS_ALLOWED_BASE_TOOLS.has(name)) {
    return { allowed: true };
  }
  // When container sandbox is enabled, container-routed exec/fs tools are allowed
  if (sandboxEnabled && HOST_EXEC_TOOLS.has(name)) {
    return { allowed: true };
  }

  const grants = repo.listPluginGrants(userId);
  if (grants.length === 0) {
    return { allowed: false, reason: 'no-plugin-grant' };
  }

  const pluginId = tool.pluginId ?? tool.source;
  if (!pluginId) {
    // Unknown origin tool: fail closed!
    return { allowed: false, reason: 'unknown-plugin-origin' };
  }

  const normPluginId = stripIncludePrefix(pluginId);
  for (const grant of grants) {
    if (stripIncludePrefix(grant.pluginId) !== normPluginId) continue;
    if (grant.allowedTools === '*') return { allowed: true };
    if (grant.allowedTools.includes(name)) return { allowed: true };
  }

  return { allowed: false, reason: `plugin-not-granted:${pluginId}` };
}

/** Enforce sandboxPolicy lockdown so regular users cannot escalate to `danger-full-access`. */
export function clampSandboxModeForUser(requestedMode: string): 'read-only' | 'workspace-write' {
  if (requestedMode === 'workspace-write') return 'workspace-write';
  // Block 'danger-full-access' and any unknown mode (fail-closed to 'read-only')
  return 'read-only';
}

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
export async function applyAgentGuard(
  agent: DshAgentLike,
  options: AgentGuardOptions,
): Promise<{ prunedTools: string[]; prunedSkills: string[]; ownerUserId?: string; skippedReason?: string }> {
  const { repo, sandboxEnabled, resolveOwnerByCwd, onSessionClaimed, onBindSandbox } = options;
  const sessionId = agent.sessionId || agent.id || agent.session?.id;
  if (!sessionId) {
    return { prunedTools: [], prunedSkills: [], skippedReason: 'no-session-id' };
  }

  let ownerUserId = repo.getSessionOwner(sessionId);
  if (!ownerUserId && resolveOwnerByCwd) {
    const cwd = typeof agent.session?.meta?.cwd === 'string' ? agent.session.meta.cwd : undefined;
    const matched = resolveOwnerByCwd(cwd);
    if (matched) {
      try {
        repo.assignSessionOwner(sessionId, matched);
        ownerUserId = matched;
        onSessionClaimed?.(matched);
      } catch {
        ownerUserId = repo.getSessionOwner(sessionId);
      }
    }
  }
  if (!ownerUserId) {
    // Could be an admin session created before ACL tracking or non-user internal session
    return { prunedTools: [], prunedSkills: [], skippedReason: 'no-acl-owner' };
  }

  const user = repo.getUserById(ownerUserId);
  if (!user || user.role === 'admin') {
    return { prunedTools: [], prunedSkills: [], ownerUserId, skippedReason: 'admin-unrestricted' };
  }

  const prunedTools: string[] = [];
  const prunedSkills: string[] = [];

  // 1. Prune unauthorized / blacklisted tools
  if (agent.tools?.list) {
    const entries = [...agent.tools.list()];
    const keptNames: string[] = [];
    for (const tool of entries) {
      const decision = evaluateToolPermission(tool, ownerUserId, repo, sandboxEnabled);
      if (!decision.allowed) {
        if (agent.tools.unregister) agent.tools.unregister(tool.name);
        else if (agent.tools.delete) agent.tools.delete(tool.name);
        prunedTools.push(tool.name);
      } else {
        keptNames.push(tool.name);
      }
    }
    if (agent.tools.restrict) {
      agent.tools.restrict(keptNames);
    }
  }

  // 2. Prune unauthorized skills
  if (agent.skills?.list) {
    const grantedPluginIds = new Set(repo.listPluginGrants(ownerUserId).map((g) => g.pluginId));
    for (const skill of [...agent.skills.list()]) {
      const allowed = skill.pluginId ? grantedPluginIds.has(skill.pluginId) : false;
      if (!allowed) {
        if (agent.skills.unregister) agent.skills.unregister(skill.name);
        else if (agent.skills.delete) agent.skills.delete(skill.name);
        prunedSkills.push(skill.name);
      }
    }
  }

  // 3. Lock sandbox policy away from `danger-full-access`
  if (agent.session?.append) {
    const safeMode = sandboxEnabled ? 'workspace-write' : 'read-only';
    try {
      agent.session.append('sandbox/mode', { mode: safeMode, source: 'delegation' });
    } catch {
      // Non-fatal if session log is read-only during replay
    }
  }

  // 4. Bind per-user container sandbox if enabled
  if (sandboxEnabled && onBindSandbox) {
    await onBindSandbox(agent, ownerUserId);
  }

  if (prunedTools.length > 0 || prunedSkills.length > 0) {
    repo.writeAuditLog({
      userId: ownerUserId,
      action: 'agent.prune',
      target: sessionId,
      result: 'allow',
      meta: { prunedTools, prunedSkills, sandboxEnabled },
    });
  }

  return { prunedTools, prunedSkills, ownerUserId };
}
