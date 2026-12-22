import path from 'node:path';
import { buildUiFlags } from '../shared/types.js';
import { hashPassword } from './auth/password.js';
import { authenticateRequestUser, createMultiuserAuthProvider } from './auth/provider.js';
import { LoginRateLimiter } from './auth/rate-limit.js';
import { createHttpMiddleware } from './auth/routes.js';
import { ActiveSessionRegistry } from './auth/session-registry.js';
import { resolveConfig } from './config.js';
import { MultiuserRepository } from './db/repository.js';
import { applyAgentGuard } from './guard/agent-guard.js';
import { classifyPluginRisk } from './guard/plugin-risk.js';
import { QuotaGuard } from './guard/quota-guard.js';
import { createMultiuserRemoteAccessPolicy } from './guard/rbac-policy.js';
import { normalizeEndpoint } from './guard/rpc-guard.js';
import { UserWorkspaceService, } from './guard/workspace-service.js';
import { ContainerExecHostProvider } from './sandbox/exec-host.js';
import { UserSandboxManager } from './sandbox/manager.js';
import { createSandboxToolGuards } from './sandbox/tool-interceptor.js';
/** Stable DSH plugin name. */
export const name = 'dsh-plugin-multiuser';
/** Services required before mounting. */
export const inject = ['connection', 'connection.authentication'];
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
 * Bootstrap the initial super-admin account if the users table is empty.
 */
async function ensureBootstrapAdmin(repo, config, logger) {
    if (repo.countUsers() > 0)
        return;
    const initUser = config.initAdminUser?.trim();
    const initPass = config.initAdminPass;
    if (!initUser || !initPass) {
        logger.warn('[multiuser] users table is empty and DSH_INIT_ADMIN_USER / DSH_INIT_ADMIN_PASS are not set. No user can log in until configured.');
        return;
    }
    const adminId = 'u_admin';
    const passwordHash = await hashPassword(initPass);
    repo.createUser({
        id: adminId,
        username: initUser,
        passwordHash,
        role: 'admin',
        workspacePath: path.join(config.workspacesDir, adminId),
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
    const sandboxManager = config.sandboxEnabled
        ? new UserSandboxManager({
            config,
            onAudit: (entry) => repo.writeAuditLog(entry),
        })
        : undefined;
    const execHostProvider = sandboxManager
        ? new ContainerExecHostProvider(config, sandboxManager)
        : undefined;
    sandboxManager?.startIdleReaper();
    await ensureBootstrapAdmin(repo, config, ctx.logger);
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
            sandboxManager,
            workspaceService,
            protocol: () => webServer.protocol,
            onGrantsChanged: invalidateUserAccess,
            listInstalledPlugins: async () => {
                try {
                    const inv = ctx.get('pluginInventory');
                    if (!inv?.list)
                        return [];
                    const snapshot = await inv.list();
                    const entries = Array.isArray(snapshot) ? snapshot : Array.isArray(snapshot?.entries) ? snapshot.entries : [];
                    return entries
                        .map((p) => {
                        const id = String(('entryId' in p && p.entryId) || ('id' in p && p.id) || p.moduleName || 'unknown');
                        const moduleName = 'moduleName' in p && typeof p.moduleName === 'string' ? p.moduleName : undefined;
                        const enabled = 'enabled' in p && typeof p.enabled === 'boolean' ? p.enabled : undefined;
                        const displayName = String(p.meta?.title || ('name' in p && p.name) || moduleName || id);
                        const description = p.meta?.description || ('description' in p && p.description) || moduleName || undefined;
                        return classifyPluginRisk({ id, name: displayName, moduleName, description, enabled }, config.dangerousPlugins);
                    })
                        .sort((a, b) => {
                        const catOrder = { base: 0, sandbox: 1, extension: 2, dangerous: 3, 'system-internal': 4 };
                        return catOrder[a.category] - catOrder[b.category] || a.name.localeCompare(b.name);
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
            const auth = authenticateRequestUser(req, repo, config.cookieName);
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
    // they are short-circuited BEFORE the host tool body and executed inside `dsh-sbx-<userId>`.
    const toolGuards = createSandboxToolGuards({
        repo,
        config,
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
    ctx.logger.info(`[multiuser] Initialized (sandbox=${config.sandboxEnabled ? config.sandboxRuntime : 'disabled-phase1'}, failClosed=${config.failClosed}, db=${config.dbPath})`);
}
export default { name, inject, apply };
//# sourceMappingURL=index.js.map