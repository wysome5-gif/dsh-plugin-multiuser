import path from 'node:path';
import { resolveLocalizedText } from '../shared/localize.js';
import { buildUiFlags } from '../shared/types.js';
import { hashPassword } from './auth/password.js';
import { authenticateRequestUser, createMultiuserAuthProvider } from './auth/provider.js';
import { LoginRateLimiter } from './auth/rate-limit.js';
import { createHttpMiddleware } from './auth/routes.js';
import { ActiveSessionRegistry } from './auth/session-registry.js';
import { FirstRunSetupManager } from './auth/setup.js';
import { resolveConfig } from './config.js';
import { MultiuserRepository } from './db/repository.js';
import { ensureSessionKey, ensureUserDirectories } from './storage/paths.js';
import { applyAgentGuard } from './guard/agent-guard.js';
import { classifyPluginRisk, normalizePluginId } from './guard/plugin-risk.js';
import { QuotaGuard } from './guard/quota-guard.js';
import { createMultiuserRemoteAccessPolicy } from './guard/rbac-policy.js';
import { normalizeEndpoint } from './guard/rpc-guard.js';
import { UserWorkspaceService, } from './guard/workspace-service.js';
import { DockerSandboxProvider } from './sandbox/docker-provider.js';
import { ContainerExecHostProvider } from './sandbox/exec-host.js';
import { UserSandboxManager } from './sandbox/manager.js';
import { SandboxProviderResolver } from './sandbox/resolver.js';
import { createSandboxToolGuards } from './sandbox/tool-interceptor.js';
/** Stable DSH plugin name. */
export const name = 'dsh-plugin-multiuser';
/** Services required before mounting. */
export const inject = ['connection', 'connection.authentication'];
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
 * Bootstrap the initial super-admin account if no admin exists and explicit env vars are set.
 * Otherwise FirstRunSetupManager handles zero-config setup via one-time `setupCode`.
 */
async function ensureBootstrapAdmin(repo, config, logger) {
    if (repo.countAdmins() > 0)
        return;
    const initUser = config.initAdminUser?.trim();
    const initPass = config.initAdminPass;
    if (!initUser || !initPass) {
        return;
    }
    const adminId = 'u_admin';
    const workspacePath = config.explicitWorkspacesDir
        ? path.join(config.workspacesDir, adminId)
        : ensureUserDirectories(config.usersDir, adminId).workspaceDir;
    const passwordHash = await hashPassword(initPass);
    repo.createUser({
        id: adminId,
        username: initUser,
        passwordHash,
        role: 'admin',
        workspacePath,
        dailyTokenLimit: 0,
        mustChangePassword: true,
    });
    repo.writeAuditLog({
        userId: adminId,
        action: 'auth.bootstrap_admin',
        target: initUser,
        result: 'allow',
    });
    logger.info(`[multiuser] Bootstrapped initial admin account "${initUser}" (must_change_password=1).`);
}
function buildSnapshotForPeer(peer, repo, sandboxEnabled) {
    if (peer.principal.kind === 'dsh-user' && typeof peer.principal.userId === 'string') {
        const user = repo.getUserById(peer.principal.userId);
        if (user) {
            return {
                userId: user.id,
                username: user.username,
                role: user.role,
                mustChangePassword: user.mustChangePassword,
                dailyTokenLimit: user.dailyTokenLimit,
                uiFlags: buildUiFlags(user.role, sandboxEnabled),
            };
        }
    }
    return {
        userId: 'admin',
        username: 'admin',
        role: 'admin',
        mustChangePassword: false,
        dailyTokenLimit: 0,
        uiFlags: buildUiFlags('admin', sandboxEnabled),
    };
}
/**
 * Main DSH Host Plugin entry point.
 */
export async function apply(ctx, rawConfig = {}) {
    const config = resolveConfig(rawConfig);
    const sessionKeyInfo = ensureSessionKey(config.dataDir, config.sessionKey);
    ctx.logger.info(`[multiuser] Session key loaded (source=${sessionKeyInfo.source}, path=${sessionKeyInfo.path}).`);
    const repo = new MultiuserRepository(config.dbPath);
    const rateLimiter = new LoginRateLimiter({
        windowMs: config.rateLimitWindowMs,
        maxAttempts: config.rateLimitMaxAttempts,
        lockMs: config.rateLimitLockMs,
    });
    const registry = new ActiveSessionRegistry();
    const quotaGuard = new QuotaGuard(repo);
    const workspaceService = new UserWorkspaceService(repo);
    const invalidateUserAccess = (userId) => {
        const ra = ctx.get('remoteAccess');
        const user = repo.getUserById(userId);
        if (ra && user && user.role === 'user') {
            ra.invalidate({ kind: 'dsh-user', userId: user.id, username: user.username, role: 'user' });
        }
        else if (ra) {
            ra.invalidate();
        }
    };
    const useLegacyContainer = config.sandboxEnabled &&
        (config.sandboxProvider === 'docker' || config.sandboxProvider === 'podman');
    const sandboxManager = useLegacyContainer
        ? new UserSandboxManager({
            config,
            onAudit: (entry) => repo.writeAuditLog(entry),
        })
        : undefined;
    const execHostProvider = sandboxManager
        ? new ContainerExecHostProvider(config, sandboxManager)
        : undefined;
    const dockerProvider = sandboxManager
        ? new DockerSandboxProvider(config, sandboxManager)
        : undefined;
    const sandboxResolver = config.sandboxEnabled
        ? SandboxProviderResolver.fromConfig(config, {
            dockerProvider,
            logger: ctx.logger,
        })
        : undefined;
    sandboxManager?.startIdleReaper();
    if (sandboxResolver) {
        const probed = await sandboxResolver.tryResolve();
        if (probed.provider) {
            ctx.logger.info(`[multiuser] Sandbox provider resolved: ${probed.provider.name}`);
        }
        else {
            ctx.logger.warn(`[multiuser] ${probed.error?.message ?? 'No sandbox provider available (Fail-Closed).'}`);
        }
    }
    await ensureBootstrapAdmin(repo, config, ctx.logger);
    const setupManager = new FirstRunSetupManager(repo);
    if (setupManager.needsSetup()) {
        setupManager.printStartupBanner(ctx.logger);
    }
    // Periodic housekeeping: prune expired DB sessions & rate-limit buckets every 10 min
    const cleanupTimer = setInterval(() => {
        repo.pruneExpiredSessions();
        rateLimiter.prune();
    }, 10 * 60_000);
    cleanupTimer.unref?.();
    ctx.effect(() => async () => {
        clearInterval(cleanupTimer);
        sandboxManager?.stopIdleReaper();
        await registry.revokeAll();
        repo.close();
    }, 'dsh-plugin-multiuser: shutdown');
    const hookChecks = {
        authProvider: false,
        webRequestGate: false,
        rpcGuard: false,
        agentGuard: false,
    };
    // ---- 1. Register Authentication Provider (`connection.authentication`) ----
    const connection = ctx.connection ?? ctx.get('connection');
    const authService = ctx['connection.authentication'] ?? ctx.get('connection.authentication');
    if (!connection || !authService) {
        if (config.failClosed) {
            throw new Error('[multiuser] FAIL-CLOSED: connection / connection.authentication service missing');
        }
        ctx.logger.error('[multiuser] connection service unavailable; authentication disabled!');
        return;
    }
    const provider = createMultiuserAuthProvider({
        repo,
        connection,
        registry,
        cookieName: config.cookieName,
        sessionKey: sessionKeyInfo.key,
    });
    const disposeAuth = authService.register(provider);
    ctx.effect(() => () => { void disposeAuth(); }, 'dsh-plugin-multiuser: auth provider');
    hookChecks.authProvider = true;
    // ---- 2. Native DSH RBAC Policy (`remoteAccess.registerPolicy`) ----
    // Note: DSH 0.3.0-rc.4 reserves `connection.rpc.intercept('/api', ...)` as a
    // single-owner slot for `@deepseek-ai/dsh-api-gateway`. All non-owner RPC calls
    // and forwarded events are enforced natively via `ctx.remoteAccess.registerPolicy`,
    // backed by HTTP path defense-in-depth inside `webserver/request`.
    ctx.inject(['remoteAccess'], (raCtx) => {
        const remoteAccess = raCtx.remoteAccess;
        if (!remoteAccess)
            return;
        const disposePolicy = remoteAccess.registerPolicy('dsh-user', createMultiuserRemoteAccessPolicy(repo, quotaGuard, workspaceService));
        raCtx.effect(() => disposePolicy, 'dsh-plugin-multiuser: remoteAccess policy');
        // DSH Web UI pre-generates a new `sessionId` (or reuses a blank session in the
        // user's own cloud workspace) when calling `session/create({ sessionId, workspaceId })`.
        // Gateway therefore evaluates `{ kind: 'session', id: sessionId }` BEFORE `session/created`
        // fires. Pre-claim ONLY genuinely new sessions (or sessions inside this user's own
        // workspace) right before `decide()` runs — never allowing cross-user hijacking.
        const originalDecide = remoteAccess.decide.bind(remoteAccess);
        remoteAccess.decide = (request) => {
            if (request.action === 'session/create' &&
                request.principal.kind === 'dsh-user' &&
                typeof request.principal.userId === 'string') {
                const userId = request.principal.userId;
                const user = repo.getUserById(userId);
                const ownedWsId = workspaceService.getWorkspaceId(userId);
                if (user && user.status === 'active') {
                    const wsRes = request.resources.find((r) => r.kind === 'workspace');
                    const wsAllowed = wsRes === undefined || (wsRes.id !== undefined && wsRes.id === ownedWsId);
                    if (wsAllowed) {
                        const sessionsSvc = ctx.get('sessions');
                        const wsReg = ctx.get('workspaceRegistry');
                        const ownedWsSessions = new Set(ownedWsId && wsReg?.get ? wsReg.get(ownedWsId)?.sessionIds ?? [] : []);
                        let claimedAny = false;
                        for (const res of request.resources) {
                            if (res.kind !== 'session' || !res.id)
                                continue;
                            const sid = res.id;
                            const existingOwner = repo.getSessionOwner(sid);
                            if (existingOwner !== undefined)
                                continue; // Already owned (same or different user)
                            // Reject if a live session with this ID belongs to a different cwd/user
                            const live = sessionsSvc?.get?.(sid);
                            if (live?.header?.cwd) {
                                const cwdOwner = workspaceService.findUserIdByCwd(live.header.cwd);
                                if (cwdOwner !== userId)
                                    continue;
                            }
                            // Reject if session belongs to a different workspace (not in user's own workspace when already stored)
                            if (wsRes?.id && ownedWsSessions.size > 0 && !ownedWsSessions.has(sid) && live !== undefined) {
                                const liveOwner = workspaceService.findUserIdByCwd(live.header?.cwd);
                                if (liveOwner !== userId)
                                    continue;
                            }
                            try {
                                repo.assignSessionOwner(sid, userId);
                                claimedAny = true;
                            }
                            catch {
                                // Race condition: owned by someone else, let originalDecide reject
                            }
                        }
                        if (claimedAny) {
                            remoteAccess.invalidate(request.principal);
                        }
                    }
                }
            }
            return originalDecide(request);
        };
        raCtx.effect(() => () => {
            remoteAccess.decide = originalDecide;
        }, 'dsh-plugin-multiuser: session/create pre-claim wrapper');
        hookChecks.rpcGuard = true;
    });
    void normalizeEndpoint;
    // ---- 2.5 Provision Dedicated Cloud/Sandbox Workspaces for Regular Users ----
    ctx.inject(['workspaceRegistry'], async (wsCtx) => {
        const wsReg = wsCtx.get('workspaceRegistry');
        if (!wsReg)
            return;
        workspaceService.attachRegistry(wsReg);
        const provisioned = await workspaceService.ensureAllUsers();
        if (provisioned > 0) {
            const ra = ctx.get('remoteAccess');
            ra?.invalidate();
            ctx.logger.info(`[multiuser] Provisioned ${provisioned} isolated cloud/sandbox workspace(s).`);
        }
    });
    // ---- 4. Register Container Exec Host Provider (if available) ----
    if (execHostProvider) {
        ctx.inject(['toolExecHosts'], (execCtx) => {
            const reg = execCtx.toolExecHosts;
            if (reg?.register) {
                const dispose = reg.register(execHostProvider);
                execCtx.effect(() => dispose, 'dsh-plugin-multiuser: container exec host');
            }
        });
    }
    // ---- 5. WebServer Request Gate, Upgrade Tracking & Index Injection ----
    ctx.inject(['webServer'], (webCtx) => {
        const webServer = webCtx.webServer;
        if (!webServer)
            return;
        const middleware = createHttpMiddleware({
            config,
            repo,
            rateLimiter,
            registry,
            sessionKey: sessionKeyInfo.key,
            setupManager,
            sandboxManager,
            sandboxResolver,
            workspaceService,
            protocol: () => webServer.protocol,
            onGrantsChanged: invalidateUserAccess,
            listInstalledPlugins: async () => {
                try {
                    const inv = ctx.get('pluginInventory');
                    if (!inv?.list)
                        return [];
                    const snapshot = await inv.list();
                    const entries = Array.isArray(snapshot)
                        ? snapshot
                        : Array.isArray(snapshot?.entries)
                            ? snapshot.entries
                            : [];
                    const agentPresets = !Array.isArray(snapshot) && Array.isArray(snapshot?.agentPresets)
                        ? snapshot.agentPresets
                        : [];
                    // Best-effort runtime tool extraction (keyed by pluginId/source if exposed)
                    const toolsByPlugin = new Map();
                    try {
                        const toolsSvc = ctx.get('tools');
                        if (typeof toolsSvc?.list === 'function') {
                            const list = toolsSvc.list();
                            if (Array.isArray(list)) {
                                for (const t of list) {
                                    const tName = typeof t?.name === 'string' ? t.name.trim() : '';
                                    const owner = typeof t?.pluginId === 'string'
                                        ? t.pluginId.trim()
                                        : typeof t?.source === 'string'
                                            ? t.source.trim()
                                            : '';
                                    if (!tName || !owner)
                                        continue;
                                    const normOwner = normalizePluginId(owner);
                                    let set = toolsByPlugin.get(normOwner);
                                    if (!set) {
                                        set = new Set();
                                        toolsByPlugin.set(normOwner, set);
                                    }
                                    set.add(tName);
                                }
                            }
                        }
                    }
                    catch {
                        // Optional best-effort inspection
                    }
                    const seenIds = new Set();
                    const seenNormBusiness = new Set();
                    const results = [];
                    const pushClassified = (raw, fromPreset) => {
                        const rawId = String((typeof raw.entryId === 'string' && raw.entryId.trim()) ||
                            (typeof raw.id === 'string' && raw.id.trim()) ||
                            raw.moduleName ||
                            '').trim();
                        if (!rawId)
                            return;
                        const normId = normalizePluginId(rawId);
                        if (seenIds.has(rawId))
                            return;
                        if (fromPreset && seenNormBusiness.has(normId))
                            return;
                        const moduleName = typeof raw.moduleName === 'string' ? raw.moduleName : undefined;
                        const enabled = typeof raw.enabled === 'boolean' ? raw.enabled : raw.enabled === 'conditional' ? true : undefined;
                        const rawTitle = raw.meta?.title ?? raw.meta?.name ?? raw.name;
                        const rawDesc = raw.meta?.description ?? raw.description;
                        const runtimeTools = toolsByPlugin.get(normId) ?? toolsByPlugin.get(rawId);
                        const classified = classifyPluginRisk({
                            id: rawId,
                            title: resolveLocalizedText(rawTitle, ''),
                            name: resolveLocalizedText(raw.name, ''),
                            moduleName,
                            description: resolveLocalizedText(rawDesc, ''),
                            enabled,
                            tools: runtimeTools ? [...runtimeTools] : undefined,
                        }, config.dangerousPlugins);
                        seenIds.add(rawId);
                        if (classified.layer === 'business' || classified.layer === 'admin_only') {
                            seenNormBusiness.add(normId);
                        }
                        results.push(classified);
                    };
                    for (const entry of entries) {
                        pushClassified(entry, false);
                    }
                    // Merge model-facing tool entries from agent presets (default preset first)
                    const sortedPresets = [...agentPresets].sort((a, b) => Number(Boolean(b.isDefault)) - Number(Boolean(a.isDefault)));
                    for (const preset of sortedPresets) {
                        if (!Array.isArray(preset.rows))
                            continue;
                        for (const row of preset.rows) {
                            if (!row.entryId)
                                continue;
                            pushClassified(row, true);
                        }
                    }
                    const layerOrder = {
                        business: 0,
                        admin_only: 1,
                        system_core: 2,
                    };
                    const groupOrder = {
                        basic_chat: 0,
                        sandbox_exec: 1,
                        network_web: 2,
                        third_party_mcp: 3,
                        unclassified: 4,
                    };
                    return results.sort((a, b) => {
                        const ld = layerOrder[a.layer] - layerOrder[b.layer];
                        if (ld !== 0)
                            return ld;
                        if (a.layer === 'business' && b.layer === 'business') {
                            const ga = a.group ? groupOrder[a.group] : 99;
                            const gb = b.group ? groupOrder[b.group] : 99;
                            if (ga !== gb)
                                return ga - gb;
                        }
                        return a.name.localeCompare(b.name);
                    });
                }
                catch (err) {
                    ctx.logger.warn('[multiuser] Failed to list installed plugins:', err);
                    return [];
                }
            },
            listCatalogModels: async () => {
                try {
                    const llm = ctx.get('llm');
                    if (!llm?.listProviders || !llm?.listModels)
                        return [];
                    const providers = llm.listProviders();
                    const results = [];
                    for (const provider of providers) {
                        const providerId = String(provider.id ?? provider.providerId ?? '').trim();
                        if (!providerId)
                            continue;
                        try {
                            const models = await llm.listModels(providerId);
                            if (!Array.isArray(models))
                                continue;
                            for (const m of models) {
                                const modelId = String(m.id ?? m.modelId ?? '').trim();
                                if (!modelId)
                                    continue;
                                results.push({
                                    providerId,
                                    modelId,
                                    displayName: m.displayName ?? m.name ?? modelId,
                                });
                            }
                        }
                        catch (providerErr) {
                            ctx.logger.warn(`[multiuser] Failed to list models for provider "${providerId}":`, providerErr);
                        }
                    }
                    return results;
                }
                catch (err) {
                    ctx.logger.warn('[multiuser] Failed to list catalog models:', err);
                    return [];
                }
            },
        });
        const offReq = webCtx.on('webserver/request', middleware);
        webCtx.effect(() => offReq, 'dsh-plugin-multiuser: webserver request gate');
        hookChecks.webRequestGate = true;
        const offUpgrade = webCtx.on('webserver/upgrade', async (req, socket, _head, peer, next) => {
            const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKeyInfo.key);
            if (!auth) {
                socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            if (peer) {
                registry.attachSocket(peer, socket);
            }
            await next();
        });
        webCtx.effect(() => offUpgrade, 'dsh-plugin-multiuser: webserver upgrade tracker');
        const offInject = webCtx.on('webserver/index-inject', (table, peer) => {
            const snapshot = buildSnapshotForPeer(peer, repo, config.sandboxEnabled);
            table.push({
                kind: 'global',
                name: '__DSH_MULTIUSER__',
                value: snapshot,
            });
        });
        webCtx.effect(() => offInject, 'dsh-plugin-multiuser: index inject');
    });
    // ---- 6. Agent Runtime Guard (`agent/created` + `session/created`) ----
    // IMPORTANT: `{ prepend: true }` ensures `sessions_acl` is recorded BEFORE
    // `session-controller`'s listener emits `api-session/added` (otherwise Gateway
    // would drop the event as unauthorized for non-owner peers).
    const offSessionCreated = ctx.on('session/created', (session) => {
        const sid = session?.id;
        const cwd = session?.header?.cwd ?? session?.meta?.cwd;
        if (!sid || !cwd)
            return;
        const claimedBy = workspaceService.claimSessionIfOwnedByCwd(sid, cwd);
        if (claimedBy) {
            invalidateUserAccess(claimedBy);
        }
    }, { prepend: true });
    ctx.effect(() => offSessionCreated, 'dsh-plugin-multiuser: session acl auto-claim');
    // In DSH 0.3.0-rc.4, `agent/created` emits `{ agent }`, not `agent` directly.
    const offAgent = ctx.on('agent/created', async (payload) => {
        const target = 'agent' in payload ? payload.agent : payload;
        await applyAgentGuard(target, {
            repo,
            sandboxEnabled: config.sandboxEnabled,
            resolveOwnerByCwd: (cwd) => workspaceService.findUserIdByCwd(cwd),
            onSessionClaimed: (userId) => invalidateUserAccess(userId),
            onBindSandbox: async (targetAgent, userId) => {
                if (!execHostProvider)
                    return;
                const sid = targetAgent.sessionId ?? targetAgent.id ?? targetAgent.session?.id;
                if (!sid)
                    return;
                try {
                    const handle = execHostProvider.handleForUser(userId);
                    // MUST use `.get()` in Cordis — reading `ctx.toolExecHosts` directly
                    // without injecting it throws `cannot get property "toolExecHosts" without inject`.
                    const agentExecHosts = typeof targetAgent.ctx?.get === 'function'
                        ? targetAgent.ctx.get('toolExecHosts')
                        : undefined;
                    const toolExecHosts = agentExecHosts ??
                        ctx.get('toolExecHosts');
                    if (typeof toolExecHosts?.bind === 'function') {
                        toolExecHosts.bind(sid, handle);
                    }
                }
                catch (err) {
                    ctx.logger.warn(`[multiuser] Failed to bind sandbox exec host for session "${sid}":`, err);
                }
            },
        });
    }, { prepend: true });
    ctx.effect(() => offAgent, 'dsh-plugin-multiuser: agent guard');
    hookChecks.agentGuard = true;
    // ---- 6.5 Real Tool Execution Sandbox Interceptor (`tools/pre-execute` + `tools/execute`) ----
    // Guarantees regular users' bash / read / write / edit / glob / grep calls NEVER run on host:
    // they are short-circuited BEFORE the host tool body and executed inside the resolved SandboxProvider.
    const toolGuards = createSandboxToolGuards({
        repo,
        config,
        sandboxResolver,
        execHostProvider,
        resolveOwnerByCwd: (cwd) => workspaceService.findUserIdByCwd(cwd),
    });
    const offPreTool = ctx.on('tools/pre-execute', toolGuards.preExecute, { prepend: true });
    const offExecTool = ctx.on('tools/execute', toolGuards.aroundExecute, { prepend: true });
    ctx.effect(() => offPreTool, 'dsh-plugin-multiuser: tools pre-execute guard');
    ctx.effect(() => offExecTool, 'dsh-plugin-multiuser: tools execute sandbox redirect');
    // ---- 7. Fail-Closed Startup Self-Check ----
    if (config.failClosed) {
        const failed = Object.entries(hookChecks)
            .filter(([key, ok]) => !ok && key !== 'webRequestGate' && key !== 'rpcGuard') // webServer & remoteAccess mount asynchronously via inject
            .map(([key]) => key);
        if (failed.length > 0) {
            throw new Error(`[multiuser] FAIL-CLOSED startup self-check failed for hooks: ${failed.join(', ')}`);
        }
    }
    const activeSandboxLabel = !config.sandboxEnabled
        ? 'disabled-phase1'
        : (sandboxResolver?.getCachedName() ?? `${config.sandboxProvider}:unavailable(fail-closed)`);
    ctx.logger.info(`[multiuser] Initialized (sandbox=${activeSandboxLabel}, failClosed=${config.failClosed}, db=${config.dbPath})`);
}
export default { name, inject, apply };
//# sourceMappingURL=index.js.map