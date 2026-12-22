import type { MultiuserPluginConfig } from '../shared/types.js';
import type { DshContext } from './types/dsh-ambient.js';
/** Stable DSH plugin name. */
export declare const name = "dsh-plugin-multiuser";
/** Services required before mounting. */
export declare const inject: string[];
/** Re-export core building blocks for programmatic testing and integration. */
export { resolveConfig } from './config.js';
export { MultiuserRepository } from './db/repository.js';
export { hashPassword, verifyPassword, validatePasswordStrength } from './auth/password.js';
export { LoginRateLimiter } from './auth/rate-limit.js';
export { ActiveSessionRegistry } from './auth/session-registry.js';
export { createMultiuserAuthProvider, parseCookie, buildSessionCookie } from './auth/provider.js';
export { createHttpMiddleware, sanitizeUploadFilename } from './auth/routes.js';
export { createMultiuserRemoteAccessPolicy } from './guard/rbac-policy.js';
export { evaluateRpcAccess, redactSecrets, filterModelCatalogForUser, filterSessionsForUser, shouldInterceptRpcEndpoint, } from './guard/rpc-guard.js';
export { applyAgentGuard, evaluateToolPermission, clampSandboxModeForUser, DEFAULT_BASE_PLUGIN_GRANTS, ensureDefaultPluginGrants, } from './guard/agent-guard.js';
export { QuotaGuard } from './guard/quota-guard.js';
export { UserSandboxManager, buildHardenedContainerArgs, containerNameForUser } from './sandbox/manager.js';
export { ContainerExecHostProvider } from './sandbox/exec-host.js';
export { createSandboxToolGuards, executeToolInSandbox, translatePathToContainer, SANDBOX_ROUTED_TOOLS, } from './sandbox/tool-interceptor.js';
export { classifyPluginRisk, isHardBlockedPlugin, HARD_BLOCKED_PLUGINS, PLUGIN_GRANT_PRESETS, } from './guard/plugin-risk.js';
export { UserWorkspaceService, defaultCloudWorkspaceTitle } from './guard/workspace-service.js';
/**
 * Main DSH Host Plugin entry point.
 */
export declare function apply(ctx: DshContext, rawConfig?: MultiuserPluginConfig): Promise<void>;
declare const _default: {
    name: string;
    inject: string[];
    apply: typeof apply;
};
export default _default;
