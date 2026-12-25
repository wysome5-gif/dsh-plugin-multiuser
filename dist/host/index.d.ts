import type { MultiuserPluginConfig } from '../shared/types.js';
import type { DshContext } from './types/dsh-ambient.js';
/** Stable DSH plugin name. */
export declare const name = "dsh-plugin-multiuser";
/** Services required before mounting. */
export declare const inject: string[];
/** Re-export core building blocks for programmatic testing and integration. */
export { resolveConfig } from './config.js';
export { MultiuserRepository } from './db/repository.js';
export { hashPassword, verifyPassword, validatePasswordStrength, hashSessionToken, } from './auth/password.js';
export { FirstRunSetupManager } from './auth/setup.js';
export { USER_ID_REGEX, validateUserId, ensureSessionKey, ensureUserDirectories, resolveSafeUserPath, } from './storage/paths.js';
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
export { BwrapSandboxProvider, buildBwrapArgs, resolveBwrapCwd, BWRAP_WORKSPACE_MOUNT, BWRAP_VENV_MOUNT, } from './sandbox/bwrap-provider.js';
export { LandlockSandboxProvider, buildLandlockArgs, buildLandlockEnv, resolveLandlockLauncher, } from './sandbox/landlock-provider.js';
export { DockerSandboxProvider } from './sandbox/docker-provider.js';
export { UnsafeLocalSandboxProvider } from './sandbox/unsafe-local-provider.js';
export { SandboxProviderResolver, resolveSandboxProvider } from './sandbox/resolver.js';
export { SandboxUnavailableError, buildFailClosedMessage, filterExtraEnv, resolveUserSandboxDirs, SENSITIVE_ENV_KEY_RE, } from './sandbox/provider.js';
export { detectPrlimit, buildPrlimitArgs, wrapWithPrlimit, spawnWithLimits, DEFAULT_RESOURCE_LIMITS, } from './sandbox/process-runner.js';
export { ensureUserPythonVenv, commandNeedsPythonVenv, normalizeVenvShebangs, } from './sandbox/venv.js';
export { createSandboxToolGuards, executeToolInSandbox, translatePathToContainer, translatePathForSandbox, SANDBOX_ROUTED_TOOLS, } from './sandbox/tool-interceptor.js';
export { classifyPluginRisk, isHardBlockedPlugin, normalizePluginId, resolvePresetPluginIds, HARD_BLOCKED_PLUGINS, PLUGIN_GRANT_PRESETS, } from './guard/plugin-risk.js';
export { BUILTIN_PLUGIN_CATALOG, lookupBuiltinPluginMeta, } from './guard/builtin-plugin-catalog.js';
export { resolveLocalizedText, humanizePluginId, stripIncludePrefix, } from '../shared/localize.js';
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
