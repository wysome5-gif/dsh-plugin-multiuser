/** Safe read-only metadata actions allowed even inside otherwise restricted namespaces. */
export const ALLOWED_METADATA_ACTIONS = new Set([
    // Only returns { configured, source, writable, masked }; never returns secret values.
    'credentials/describe',
]);
/**
 * Namespaces completely forbidden for regular (`dsh-user`) peers (except ALLOWED_METADATA_ACTIONS).
 *
 * Security boundary: regular members are strictly prohibited from installing third-party
 * plugins or modifying shared host MCP configurations, because host-loaded plugins and
 * shared MCP servers execute outside the per-user subprocess sandbox (`bwrap` / `landlock`).
 */
export const BLOCKED_NAMESPACES_FOR_USER = Object.freeze([
    'pluginManager',
    'pluginMarket',
    'mcpManager',
    'mcpServers',
    'mcpConfig',
    'credentials',
    'desktopFiles',
    'directoryPicker',
]);
/** Specific RPC actions forbidden for regular users even inside otherwise allowed namespaces. */
export const BLOCKED_ACTIONS_FOR_USER = new Set([
    'settings/mutate',
    'settings/set',
    'settings/update',
    'settings/replace',
    'settings/patch',
    'settings/reset',
    'settings/write',
    'settings/openSettingsDocument',
    'models/initializeDefaultModel',
    'models/create',
    'models/update',
    'models/delete',
    'models/mutate',
    'models/setKey',
    'models/addProvider',
    'models/removeProvider',
    'permissionPresets/setPreset',
    'execHosts/selectLocal',
    'execHosts/switch',
    'execHosts/create',
    'execHosts/delete',
    'execHostOption/setSelection',
    'execHostOption/clearSelection',
]);
/**
 * Verified baseline global actions required for DSH 0.3.0-rc.4 Web UI to boot
 * cleanly for regular (`dsh-user`) peers (verified directly against every
 * `@Remote` declaration in DSH 0.3.0-rc.4).
 */
export const GLOBAL_USER_ACTIONS = Object.freeze([
    'remoteAccess/follow',
    'commands/list',
    'credentials/describe',
    'settings/describe',
    'models/catalog',
    'models/list',
    'llm/listProviders',
    'llm/listConfigurableProviders',
    'llm/listModels',
    'llm/discoverModels',
    'agentPresets/list',
    'agentPresets/read',
    'agentPresets/composed',
    'permissionPresets/catalog',
    'session/modelCatalog',
    'session/control',
    'session/list',
    'session/search',
    'session/create',
    'sessionStatus/follow',
    'sessionStatus/mark',
    'sessionAutoResume/watch',
    'sessionFeedback/record',
    'skills/list',
    'workspace/follow',
    'pluginEvents/follow',
    'event:llm/models-updated',
    'pluginRecommendations/describe',
    'productAnalytics/enabled',
    'productAnalytics/watchPolicy',
    'account/getState',
    'account/getProfile',
    'account/watchState',
    'account/watchExpiry',
    'speech/catalog',
    'speech/follow',
    'speech/prepare',
    'speech/cancelPreparation',
    'speech/transcribe',
]);
/**
 * Baseline actions & forwarded events allowed on a session owned by the user
 * (verified against `sessions_acl`). Covers full chat streaming, attachments,
 * interactive questions, goals, background jobs, and live status events.
 */
export const OWNED_SESSION_ACTIONS = Object.freeze([
    // Read & live streaming
    'session/get',
    'session/list',
    'session/control',
    'session/events',
    'session/follow',
    'session/observeEvent',
    'session/observeProjections',
    'session/observeState',
    'session/page',
    'session/projections',
    'session/state',
    'session/wait',
    'session/attachment',
    'session/export',
    // Write & lifecycle on own session
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
    'session/updateQueue',
    'session/append',
    'session/cancel',
    'session/stop',
    'session/abort',
    'session/fork',
    'session/rename',
    'session/archive',
    'session/delete',
    'session/setModel',
    'session/selectModel',
    'session/switchModel',
    // Safe interactive helpers & references
    'commands/list',
    'commands/execute',
    'skills/list',
    'agentPresets/list',
    'agentPresets/read',
    'agentPresets/composed',
    'permissionPresets/catalog',
    'sessionStatus/follow',
    'sessionStatus/mark',
    'sessionAutoResume/watch',
    'sessionAutoResume/decide',
    'sessionFeedback/record',
    'subagents/prompt',
    'subagents/interruptByUser',
    'subagents/selectModelByUser',
    'fileReferences/list',
    'fileUploads/upload',
    'sessionReferenceResolver/candidates',
    'userQuestions/answer',
    'userQuestions/attachWait',
    'userQuestions/watchTimeout',
    'userQuestions/holdTimeout',
    'toolResults/watch',
    'workspace/follow',
    // Goals & background jobs scoped to own session
    'goals/get',
    'goals/create',
    'goals/edit',
    'goals/pause',
    'goals/resume',
    'goals/complete',
    'goals/clear',
    'job/list',
    'job/follow',
    'job/get',
    'job/cancel',
    'job/kill',
    // Forwarded live session events required by the Web UI
    'event:api-session/activity',
    'event:api-session/added',
    'event:api-session/error',
    'event:api-session/removed',
    'event:api-session/status',
]);
/**
 * Actions allowed on a regular user's own default cloud/sandbox workspace.
 * Explicitly EXCLUDES `workspace/create`, `workspace/delete`, `workspace/rename`,
 * `workspace/initializeDefault`, and `directoryPicker/*` so users cannot mount
 * arbitrary host directories.
 */
export const OWNED_WORKSPACE_ACTIONS = Object.freeze([
    'workspace/follow',
    'workspace/archiveSession',
    'workspace/unarchiveSession',
    'workspace/archiveAllSessions',
    'workspace/pinSession',
    'workspace/unpinSession',
    'workspace/insertSessionBefore',
    'session/create',
    'session/list',
]);
const GLOBAL_USER_ROLE = {
    name: 'dsh-user-global',
    resource: 'global',
    actions: GLOBAL_USER_ACTIONS,
};
const OWNED_WORKSPACE_ROLE = {
    name: 'dsh-user-workspace-owner',
    resource: 'workspace',
    actions: OWNED_WORKSPACE_ACTIONS,
};
const OWNED_SESSION_ROLE = {
    name: 'dsh-user-session-owner',
    resource: 'session',
    actions: OWNED_SESSION_ACTIONS,
};
function extractRequestedModel(args) {
    if (!args)
        return {};
    const directProvider = typeof args.providerId === 'string'
        ? args.providerId
        : typeof args.provider === 'string'
            ? args.provider
            : undefined;
    const directModel = typeof args.modelId === 'string'
        ? args.modelId
        : typeof args.model === 'string'
            ? args.model
            : undefined;
    if (directProvider || directModel)
        return { providerId: directProvider, modelId: directModel };
    const nested = args.request ?? args.modelSelection ?? args.selection;
    if (nested && typeof nested === 'object') {
        const rec = nested;
        return {
            providerId: typeof rec.providerId === 'string'
                ? rec.providerId
                : typeof rec.provider === 'string'
                    ? rec.provider
                    : undefined,
            modelId: typeof rec.modelId === 'string'
                ? rec.modelId
                : typeof rec.model === 'string'
                    ? rec.model
                    : undefined,
        };
    }
    return {};
}
const MODEL_SENSITIVE_ACTIONS = new Set([
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
    'session/setModel',
    'session/selectModel',
    'session/switchModel',
]);
const QUOTA_SENSITIVE_ACTIONS = new Set([
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
]);
/**
 * Native DSH 0.3.x `remoteAccess.registerPolicy('dsh-user', ...)` implementation.
 * Fail-closed: any action not explicitly granted by a binding is denied.
 */
export function createMultiuserRemoteAccessPolicy(repo, quotaGuard, workspaceService) {
    return {
        bindings(principal) {
            if (principal.kind !== 'dsh-user' || typeof principal.userId !== 'string') {
                return [];
            }
            const userId = principal.userId;
            const user = repo.getUserById(userId);
            if (!user || user.status !== 'active') {
                return [];
            }
            const bindings = [
                {
                    role: GLOBAL_USER_ROLE,
                    resource: { kind: 'global' },
                    condition({ action, args }) {
                        if (BLOCKED_ACTIONS_FOR_USER.has(action)) {
                            return { kind: 'deny', reason: 'forbidden-for-user' };
                        }
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        return { kind: 'allow' };
                    },
                },
            ];
            // Dedicated cloud/sandbox workspace binding (allows selecting & creating sessions inside it)
            const ownedWorkspaceId = workspaceService?.getWorkspaceId(userId);
            if (ownedWorkspaceId) {
                bindings.push({
                    role: OWNED_WORKSPACE_ROLE,
                    resource: { kind: 'workspace', id: ownedWorkspaceId },
                    condition({ action, args }) {
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        return { kind: 'allow' };
                    },
                });
            }
            // Per-session ACL bindings: user can only access sessions they own
            const ownedSessions = repo.listSessionIdsForUser(userId);
            for (const sessionId of ownedSessions) {
                bindings.push({
                    role: OWNED_SESSION_ROLE,
                    resource: { kind: 'session', id: sessionId },
                    condition({ action, args }) {
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        return { kind: 'allow' };
                    },
                });
            }
            return bindings;
        },
        explain(request) {
            const namespace = request.action.split('/')[0] ?? '';
            let reason = 'no-allow';
            if (BLOCKED_NAMESPACES_FOR_USER.includes(namespace) || BLOCKED_ACTIONS_FOR_USER.has(request.action)) {
                reason = 'admin-only';
            }
            else if (namespace === 'session') {
                reason = 'session-access-denied';
            }
            // Write throttled audit entry so admins & developers can immediately see exact denied actions
            try {
                const userId = request.principal.kind === 'dsh-user' && typeof request.principal.userId === 'string'
                    ? request.principal.userId
                    : null;
                repo.writeAuditLog({
                    userId,
                    action: 'rbac.deny',
                    target: request.action,
                    result: 'deny',
                    meta: { reason, resources: request.resources },
                });
            }
            catch {
                // Never break policy evaluation if audit logging fails
            }
            return reason;
        },
    };
}
//# sourceMappingURL=rbac-policy.js.map