import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { buildUiFlags } from '../../shared/types.js';
import { formatUtcDate } from '../db/repository.js';
import { resolveUserSandboxDirs } from '../sandbox/provider.js';
import { ensureUserDirectories, resolveSafeUserPath } from '../storage/paths.js';
import { DEFAULT_BASE_PLUGIN_GRANTS, ensureDefaultPluginGrants } from '../guard/agent-guard.js';
import { isHardBlockedPlugin, resolvePresetPluginIds, } from '../guard/plugin-risk.js';
import { QuotaGuard } from '../guard/quota-guard.js';
import { ALLOWED_METADATA_ACTIONS, BLOCKED_ACTIONS_FOR_USER, BLOCKED_NAMESPACES_FOR_USER, } from '../guard/rbac-policy.js';
import { normalizeEndpoint } from '../guard/rpc-guard.js';
import { renderLoginPageHtml } from './login-page.js';
import { generateSessionToken, hashPassword, hashSessionToken, validatePasswordStrength, verifyPassword, } from './password.js';
import { authenticateRequestUser, buildSessionCookie, readHeader, shouldSetSecureCookie, } from './provider.js';
import { renderSetupPageHtml } from './setup-page.js';
const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MB
function sendJson(res, status, body, extraHeaders = {}) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Length': Buffer.byteLength(payload),
        ...extraHeaders,
    });
    res.end(payload);
}
function sendHtml(res, status, html) {
    res.writeHead(status, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Content-Length': Buffer.byteLength(html),
    });
    res.end(html);
}
async function readBodyBuffer(req, maxBytes) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        if (total > maxBytes) {
            throw new HttpError(413, '请求体超过允许的大小限制');
        }
        chunks.push(buf);
    }
    return Buffer.concat(chunks);
}
async function readJsonBody(req) {
    const raw = await readBodyBuffer(req, MAX_JSON_BODY_BYTES);
    if (raw.length === 0)
        return {};
    try {
        return JSON.parse(raw.toString('utf8'));
    }
    catch {
        throw new HttpError(400, '无效的 JSON 请求体');
    }
}
export class HttpError extends Error {
    status;
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}
export function getClientIp(req) {
    const xff = readHeader(req.headers, 'x-forwarded-for');
    if (xff) {
        const first = xff.split(',')[0]?.trim();
        if (first)
            return first;
    }
    const realIp = readHeader(req.headers, 'x-real-ip')?.trim();
    if (realIp)
        return realIp;
    return req.socket.remoteAddress ?? 'unknown';
}
export function isPublicPath(pathname, publicPaths) {
    for (const p of publicPaths) {
        if (p.endsWith('/')) {
            if (pathname.startsWith(p))
                return true;
        }
        else if (pathname === p) {
            return true;
        }
    }
    return false;
}
export function isApiOrWsPath(pathname) {
    return (pathname.startsWith('/api/') ||
        pathname === '/api' ||
        pathname.startsWith('/admin/api/') ||
        pathname.startsWith('/files/'));
}
/** Validate safe upload filename (no directory traversal, no NUL bytes, no leading dot). */
export function sanitizeUploadFilename(raw) {
    const base = path.basename(raw.trim());
    if (!base || base === '.' || base === '..' || base.includes('\0') || base.startsWith('.')) {
        throw new HttpError(400, '非法的文件名');
    }
    if (!/^[a-zA-Z0-9._\-\u4e00-\u9fa5 ()]{1,180}$/.test(base)) {
        throw new HttpError(400, '文件名包含不允许的字符');
    }
    return base;
}
/** Resolve upload path strictly inside `<workspace>/uploads` without following symlinks outside. */
function resolveSafeUploadPath(config, userId, workspacePath, filename) {
    const safeName = sanitizeUploadFilename(filename);
    if (!config.explicitWorkspacesDir) {
        try {
            return resolveSafeUserPath(config.usersDir, userId, `uploads/${safeName}`, 'workspace');
        }
        catch (err) {
            throw new HttpError(403, err instanceof Error ? err.message : '文件路径越界');
        }
    }
    const wsResolved = path.resolve(workspacePath);
    const uploadsDir = path.join(wsResolved, 'uploads');
    fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });
    const realUploads = fs.realpathSync(uploadsDir);
    const candidate = path.join(realUploads, safeName);
    if (fs.existsSync(candidate)) {
        const stat = fs.lstatSync(candidate);
        if (stat.isSymbolicLink()) {
            throw new HttpError(403, '禁止访问符号链接文件');
        }
        const realCandidate = fs.realpathSync(candidate);
        if (!realCandidate.startsWith(realUploads + path.sep)) {
            throw new HttpError(403, '文件路径越界');
        }
        return realCandidate;
    }
    if (!candidate.startsWith(realUploads + path.sep)) {
        throw new HttpError(403, '文件路径越界');
    }
    return candidate;
}
function generateNewUserId() {
    return `u_${crypto.randomBytes(8).toString('hex')}`;
}
function resolveNewUserWorkspacePath(config, userId) {
    if (config.explicitWorkspacesDir) {
        const ws = path.join(config.workspacesDir, userId);
        fs.mkdirSync(ws, { recursive: true, mode: 0o700 });
        fs.mkdirSync(path.join(ws, 'uploads'), { recursive: true, mode: 0o700 });
        return ws;
    }
    const dirs = ensureUserDirectories(config.usersDir, userId);
    return dirs.workspaceDir;
}
function issueSessionCookieForUser(deps, req, userId, ip) {
    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken, deps.sessionKey);
    const ttlSec = deps.config.sessionTtlHours * 3600;
    deps.repo.createAuthSession({
        tokenHash,
        userId,
        ipAddress: ip,
        userAgent: readHeader(req.headers, 'user-agent') ?? null,
        expiresAt: Date.now() + ttlSec * 1000,
    });
    const secure = shouldSetSecureCookie(deps.config.cookieSecure, deps.protocol?.(), req.headers);
    return buildSessionCookie(deps.config.cookieName, rawToken, ttlSec, secure);
}
/**
 * Create the request waterfall interceptor handling setup wizard,
 * authentication gating, and all `/auth/*`, `/admin/api/*`, and `/files/*` endpoints.
 */
export function createHttpMiddleware(deps) {
    const { config, repo, rateLimiter, registry, setupManager, sessionKey } = deps;
    return async function handleRequest(req, res, next) {
        const url = new URL(req.url ?? '/', 'http://dsh.local');
        const pathname = url.pathname;
        const method = (req.method ?? 'GET').toUpperCase();
        try {
            // ---- 0. First-Run Setup Endpoints ----
            if (pathname === '/api/setup/status' && method === 'GET') {
                const initialized = setupManager ? setupManager.isInitialized() : repo.countAdmins() > 0;
                sendJson(res, 200, { initialized });
                return;
            }
            if (pathname === '/api/setup/init' && method === 'POST') {
                if (!setupManager || !setupManager.needsSetup()) {
                    repo.writeAuditLog({
                        action: 'setup.init',
                        target: 'already_initialized',
                        result: 'deny',
                        meta: { ip: getClientIp(req) },
                    });
                    sendJson(res, 403, { error: '系统已完成初始化，初始化接口已永久关闭' });
                    return;
                }
                const ip = getClientIp(req);
                const gate = rateLimiter.check(ip, '__setup__');
                if (!gate.allowed) {
                    sendJson(res, 429, { error: `尝试次数过多，请 ${Math.ceil(gate.retryAfterSec / 60)} 分钟后再试` }, { 'Retry-After': String(gate.retryAfterSec) });
                    return;
                }
                const body = await readJsonBody(req);
                const setupCode = typeof body.setupCode === 'string' ? body.setupCode.trim() : '';
                const username = typeof body.username === 'string' ? body.username.trim() : '';
                const password = typeof body.password === 'string' ? body.password : '';
                if (!setupManager.verifyCode(setupCode)) {
                    rateLimiter.recordFailure(ip, '__setup__');
                    repo.writeAuditLog({
                        action: 'setup.init',
                        target: username || 'unknown',
                        result: 'deny',
                        meta: { ip, reason: 'invalid_setup_code' },
                    });
                    sendJson(res, 403, { error: '初始化口令错误' });
                    return;
                }
                if (!username || !/^[a-zA-Z0-9._@-]{2,64}$/.test(username)) {
                    sendJson(res, 400, { error: '用户名格式无效（2-64 位字母、数字、._@-）' });
                    return;
                }
                const weak = validatePasswordStrength(password);
                if (weak) {
                    sendJson(res, 400, { error: weak });
                    return;
                }
                if (repo.getUserRowByUsername(username)) {
                    sendJson(res, 409, { error: `用户名 "${username}" 已存在` });
                    return;
                }
                const adminId = 'u_admin';
                const workspacePath = resolveNewUserWorkspacePath(config, adminId);
                const passwordHash = await hashPassword(password);
                const user = repo.createUser({
                    id: adminId,
                    username,
                    passwordHash,
                    role: 'admin',
                    workspacePath,
                    dailyTokenLimit: 0,
                    mustChangePassword: false,
                });
                // Immediately destroy the one-time setup code in memory
                setupManager.complete();
                rateLimiter.recordSuccess(ip, '__setup__');
                const cookie = issueSessionCookieForUser(deps, req, user.id, ip);
                repo.writeAuditLog({
                    userId: user.id,
                    action: 'setup.init',
                    target: user.username,
                    result: 'allow',
                    meta: { ip },
                });
                sendJson(res, 201, {
                    ok: true,
                    user,
                    uiFlags: buildUiFlags(user.role, config.sandboxEnabled),
                }, { 'Set-Cookie': cookie });
                return;
            }
            if (pathname === '/setup' && method === 'GET') {
                const needsSetup = setupManager ? setupManager.needsSetup() : repo.countAdmins() === 0;
                if (!needsSetup) {
                    res.writeHead(302, { Location: '/auth/login', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                sendHtml(res, 200, renderSetupPageHtml());
                return;
            }
            // ---- 1. Public Auth Endpoints ----
            if (pathname === '/auth/login' && method === 'GET') {
                if (setupManager?.needsSetup()) {
                    res.writeHead(302, { Location: '/setup', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                const nextUrl = url.searchParams.get('next') ?? '/';
                sendHtml(res, 200, renderLoginPageHtml({ next: nextUrl }));
                return;
            }
            if (pathname === '/auth/login' && method === 'POST') {
                const ip = getClientIp(req);
                const body = await readJsonBody(req);
                const username = typeof body.username === 'string' ? body.username.trim() : '';
                const password = typeof body.password === 'string' ? body.password : '';
                if (!username || !password) {
                    sendJson(res, 400, { error: '请输入用户名和密码' });
                    return;
                }
                const gate = rateLimiter.check(ip, username);
                if (!gate.allowed) {
                    repo.writeAuditLog({
                        action: 'auth.login.ratelimit',
                        target: username,
                        result: 'deny',
                        meta: { ip, dimension: gate.dimension, retryAfterSec: gate.retryAfterSec },
                    });
                    sendJson(res, 429, { error: `登录失败次数过多，请 ${Math.ceil(gate.retryAfterSec / 60)} 分钟后再试` }, { 'Retry-After': String(gate.retryAfterSec) });
                    return;
                }
                const row = repo.getUserRowByUsername(username);
                const ok = row ? await verifyPassword(password, row.password_hash) : false;
                if (!row || !ok || row.status !== 'active') {
                    const decision = rateLimiter.recordFailure(ip, username);
                    repo.writeAuditLog({
                        userId: row?.id ?? null,
                        action: 'auth.login',
                        target: username,
                        result: 'deny',
                        meta: { ip, reason: !row ? 'not_found' : row.status !== 'active' ? 'disabled' : 'bad_password' },
                    });
                    if (!decision.allowed) {
                        sendJson(res, 429, { error: `登录失败次数过多，账号已临时锁定 ${Math.ceil(decision.retryAfterSec / 60)} 分钟` }, { 'Retry-After': String(decision.retryAfterSec) });
                        return;
                    }
                    sendJson(res, 401, { error: '用户名或密码错误' });
                    return;
                }
                rateLimiter.recordSuccess(ip, username);
                const cookie = issueSessionCookieForUser(deps, req, row.id, ip);
                repo.writeAuditLog({
                    userId: row.id,
                    action: 'auth.login',
                    target: row.username,
                    result: 'allow',
                    meta: { ip },
                });
                sendJson(res, 200, {
                    user: {
                        id: row.id,
                        username: row.username,
                        role: row.role,
                        mustChangePassword: row.must_change_password === 1,
                    },
                    uiFlags: buildUiFlags(row.role, config.sandboxEnabled),
                }, { 'Set-Cookie': cookie });
                return;
            }
            if (pathname === '/auth/logout' && method === 'POST') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (auth) {
                    repo.deleteAuthSession(auth.tokenHash);
                    await registry.revokeToken(auth.tokenHash);
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'auth.logout',
                        target: auth.user.username,
                        result: 'allow',
                    });
                }
                const secure = shouldSetSecureCookie(config.cookieSecure, deps.protocol?.(), req.headers);
                sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildSessionCookie(config.cookieName, '', 0, secure) });
                return;
            }
            if (pathname === '/auth/me' && method === 'GET') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (!auth) {
                    sendJson(res, 401, { error: '未登录' });
                    return;
                }
                const usage = repo.getDailyTokenUsage(auth.user.id);
                const wsInfo = deps.workspaceService?.getWorkspaceInfo(auth.user.id);
                sendJson(res, 200, {
                    user: auth.user,
                    usage,
                    workspace: wsInfo ? { id: wsInfo.workspaceId, title: wsInfo.title } : null,
                    uiFlags: buildUiFlags(auth.user.role, config.sandboxEnabled),
                });
                return;
            }
            if (pathname === '/auth/password' && method === 'POST') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (!auth) {
                    sendJson(res, 401, { error: '未登录' });
                    return;
                }
                const body = await readJsonBody(req);
                const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
                const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
                const row = repo.getUserRowById(auth.user.id);
                if (!row || !(await verifyPassword(currentPassword, row.password_hash))) {
                    sendJson(res, 400, { error: '当前密码错误' });
                    return;
                }
                const weakMsg = validatePasswordStrength(newPassword);
                if (weakMsg) {
                    sendJson(res, 400, { error: weakMsg });
                    return;
                }
                const nextHash = await hashPassword(newPassword);
                repo.updateUser(auth.user.id, { passwordHash: nextHash, mustChangePassword: false });
                repo.writeAuditLog({
                    userId: auth.user.id,
                    action: 'auth.password.change',
                    target: auth.user.username,
                    result: 'allow',
                });
                sendJson(res, 200, { ok: true });
                return;
            }
            // ---- 2. Authentication Gate for Everything Else ----
            if (isPublicPath(pathname, config.publicPaths)) {
                await next();
                return;
            }
            const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
            if (!auth) {
                if (isApiOrWsPath(pathname) || req.headers.accept?.includes('application/json')) {
                    sendJson(res, 401, { error: 'Unauthorized: authentication required' });
                    return;
                }
                if (setupManager?.needsSetup()) {
                    res.writeHead(302, {
                        Location: '/setup',
                        'Cache-Control': 'no-store',
                    });
                    res.end();
                    return;
                }
                const nextEncoded = encodeURIComponent(pathname + url.search);
                res.writeHead(302, {
                    Location: `/auth/login?next=${nextEncoded}`,
                    'Cache-Control': 'no-store',
                });
                res.end();
                return;
            }
            // ---- 2.5 Defense-in-Depth HTTP Path Guard for /api/<namespace>/<method> ----
            if (auth.user.role === 'user' && pathname.startsWith('/api/')) {
                const relEndpoint = pathname.slice('/api/'.length);
                const norm = normalizeEndpoint(relEndpoint);
                const ns = norm.split('/')[0] ?? '';
                if (!ALLOWED_METADATA_ACTIONS.has(norm) &&
                    (BLOCKED_NAMESPACES_FOR_USER.includes(ns) ||
                        BLOCKED_ACTIONS_FOR_USER.has(norm) ||
                        /^settings\/(mutate|set|update|patch|write|reset)$/i.test(norm) ||
                        /^workspace\/(create|delete|rename|initializeDefault)$/i.test(norm) ||
                        /^execHosts?\//i.test(norm))) {
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'rpc.http.block',
                        target: norm,
                        result: 'deny',
                    });
                    sendJson(res, 403, {
                        ok: false,
                        error: {
                            code: 'rbac/forbidden',
                            message: `普通用户无权调用 ${norm}`,
                            details: { status: 403 },
                        },
                    });
                    return;
                }
                // Check daily quota on HTTP session create/prompt/send endpoints without consuming request body
                if (/^session(Controller)?\/(create|prompt|send|sendMessage)$/i.test(norm)) {
                    const quota = new QuotaGuard(repo).check(auth.user.id);
                    if (!quota.allowed) {
                        repo.writeAuditLog({
                            userId: auth.user.id,
                            action: 'quota.http.block',
                            target: norm,
                            result: 'deny',
                            meta: { used: quota.used, limit: quota.limit },
                        });
                        sendJson(res, 429, {
                            ok: false,
                            error: {
                                code: 'quota/daily-limit-exceeded',
                                message: `已超出今日 Token 配额（${quota.used} / ${quota.limit}）`,
                                details: { status: 429 },
                            },
                        });
                        return;
                    }
                }
            }
            // ---- 3. Controlled File Upload / Download (Per-User Workspace, No Symlink Follow) ----
            if (pathname === '/files/upload' && method === 'POST') {
                const filename = url.searchParams.get('filename') ?? readHeader(req.headers, 'x-file-name') ?? '';
                if (!filename) {
                    sendJson(res, 400, { error: '缺少 filename 参数' });
                    return;
                }
                const data = await readBodyBuffer(req, config.maxUploadBytes);
                const dest = resolveSafeUploadPath(config, auth.user.id, auth.user.workspacePath, filename);
                fs.writeFileSync(dest, data, { mode: 0o600 });
                repo.writeAuditLog({
                    userId: auth.user.id,
                    action: 'files.upload',
                    target: path.basename(dest),
                    result: 'allow',
                    meta: { bytes: data.length },
                });
                sendJson(res, 201, { ok: true, filename: path.basename(dest), containerPath: `/workspace/uploads/${path.basename(dest)}`, size: data.length });
                return;
            }
            if (pathname === '/files/download' && method === 'GET') {
                const filename = url.searchParams.get('filename') ?? '';
                if (!filename) {
                    sendJson(res, 400, { error: '缺少 filename 参数' });
                    return;
                }
                const target = resolveSafeUploadPath(config, auth.user.id, auth.user.workspacePath, filename);
                if (!fs.existsSync(target)) {
                    sendJson(res, 404, { error: '文件不存在' });
                    return;
                }
                const buf = fs.readFileSync(target);
                const safeName = path.basename(target);
                res.writeHead(200, {
                    'Content-Type': 'application/octet-stream',
                    'Content-Disposition': `attachment; filename="${safeName}"`,
                    'X-Content-Type-Options': 'nosniff',
                    'Content-Length': buf.length,
                });
                res.end(buf);
                return;
            }
            // ---- 4. Admin Management API (/admin/api/*) ----
            if (pathname.startsWith('/admin/api/')) {
                if (auth.user.role !== 'admin') {
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'admin.api.block',
                        target: `${method} ${pathname}`,
                        result: 'deny',
                    });
                    sendJson(res, 403, { error: 'Forbidden: admin role required' });
                    return;
                }
                await handleAdminApi(deps, auth.user.id, method, pathname, url, req, res);
                return;
            }
            // Authenticated non-plugin route: pass down to DSH webServer
            await next();
        }
        catch (err) {
            if (err instanceof HttpError) {
                sendJson(res, err.status, { error: err.message });
                return;
            }
            sendJson(res, 500, { error: err instanceof Error ? err.message : 'Internal server error' });
        }
    };
}
async function handleAdminApi(deps, adminUserId, method, pathname, url, req, res) {
    const { config, repo, registry, sandboxManager } = deps;
    // GET /admin/api/users
    if (pathname === '/admin/api/users' && method === 'GET') {
        const today = formatUtcDate();
        const users = repo.listUsers().map((u) => ({
            ...u,
            usageToday: repo.getDailyTokenUsage(u.id, today),
            modelGrants: repo.listModelGrants(u.id),
            pluginGrants: repo.listPluginGrants(u.id),
            sandbox: sandboxManager?.getStatusSnapshot(u.id) ?? null,
        }));
        sendJson(res, 200, { users });
        return;
    }
    // POST /admin/api/users
    if (pathname === '/admin/api/users' && method === 'POST') {
        const body = await readJsonBody(req);
        const username = typeof body.username === 'string' ? body.username.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const role = body.role === 'admin' ? 'admin' : 'user';
        if (!username)
            throw new HttpError(400, '用户名不能为空');
        const weak = validatePasswordStrength(password);
        if (weak)
            throw new HttpError(400, weak);
        if (repo.getUserRowByUsername(username)) {
            throw new HttpError(409, `用户名 "${username}" 已存在`);
        }
        const passwordHash = await hashPassword(password);
        const provisionalId = generateNewUserId();
        const workspacePath = resolveNewUserWorkspacePath(config, provisionalId);
        const user = repo.createUser({
            id: provisionalId,
            username,
            passwordHash,
            role,
            workspacePath,
            dailyTokenLimit: body.dailyTokenLimit ?? 0,
            mustChangePassword: body.mustChangePassword ?? true,
        });
        let assignedPlugins = [];
        if (role === 'user') {
            if (Array.isArray(body.defaultPlugins)) {
                const cleaned = body.defaultPlugins
                    .map((id) => String(id).trim())
                    .filter((id) => id.length > 0);
                repo.replacePluginGrants(user.id, cleaned.map((pluginId) => ({ pluginId, allowedTools: '*' })));
                assignedPlugins = cleaned;
            }
            else {
                ensureDefaultPluginGrants(repo, user.id, false);
                assignedPlugins = DEFAULT_BASE_PLUGIN_GRANTS.map((g) => g.pluginId);
            }
            if (deps.workspaceService) {
                await deps.workspaceService.ensureUserWorkspace(user).catch(() => { });
            }
            deps.onGrantsChanged?.(user.id);
        }
        repo.writeAuditLog({
            userId: adminUserId,
            action: 'admin.user.create',
            target: user.id,
            result: 'allow',
            meta: {
                username: user.username,
                role: user.role,
                defaultPluginGrants: assignedPlugins,
            },
        });
        sendJson(res, 201, { user, pluginGrants: repo.listPluginGrants(user.id) });
        return;
    }
    // /admin/api/users/:id...
    const userMatch = /^\/admin\/api\/users\/([a-zA-Z0-9_-]+)(?:\/([a-z-]+))?$/.exec(pathname);
    if (userMatch) {
        const targetUserId = userMatch[1];
        const subAction = userMatch[2];
        const existing = repo.getUserById(targetUserId);
        if (!existing)
            throw new HttpError(404, '用户不存在');
        if (!subAction && method === 'PATCH') {
            const body = await readJsonBody(req);
            let passwordHash;
            if (typeof body.resetPassword === 'string' && body.resetPassword.length > 0) {
                const weak = validatePasswordStrength(body.resetPassword);
                if (weak)
                    throw new HttpError(400, weak);
                passwordHash = await hashPassword(body.resetPassword);
            }
            const nextStatus = body.status === 'active' || body.status === 'disabled' ? body.status : undefined;
            const nextRole = body.role === 'admin' || body.role === 'user' ? body.role : undefined;
            if (targetUserId === adminUserId && nextStatus === 'disabled') {
                throw new HttpError(400, '不能禁用当前登录的管理员账号');
            }
            const updated = repo.updateUser(targetUserId, {
                role: nextRole,
                status: nextStatus,
                dailyTokenLimit: body.dailyTokenLimit,
                mustChangePassword: body.mustChangePassword ?? (passwordHash ? true : undefined),
                passwordHash,
            });
            if (nextStatus === 'disabled') {
                repo.deleteSessionsForUser(targetUserId);
                await registry.revokeUser(targetUserId);
                if (sandboxManager) {
                    await sandboxManager.destroy(targetUserId, false).catch(() => { });
                }
            }
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.update',
                target: targetUserId,
                result: 'allow',
                meta: { status: nextStatus, role: nextRole, passwordReset: Boolean(passwordHash) },
            });
            sendJson(res, 200, { user: updated });
            return;
        }
        if (!subAction && method === 'DELETE') {
            if (targetUserId === adminUserId) {
                throw new HttpError(400, '不能删除当前登录的管理员账号');
            }
            repo.deleteSessionsForUser(targetUserId);
            await registry.revokeUser(targetUserId);
            if (sandboxManager) {
                await sandboxManager.destroy(targetUserId, false).catch(() => { });
            }
            repo.deleteUser(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.delete',
                target: targetUserId,
                result: 'allow',
            });
            sendJson(res, 200, { ok: true });
            return;
        }
        if (subAction === 'kick' && method === 'POST') {
            const removedDb = repo.deleteSessionsForUser(targetUserId);
            const kickedLive = await registry.revokeUser(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.kick',
                target: targetUserId,
                result: 'allow',
                meta: { removedDb, kickedLive },
            });
            sendJson(res, 200, { ok: true, removedDb, kickedLive });
            return;
        }
        if (subAction === 'reset-sandbox' && method === 'POST') {
            const body = await readJsonBody(req);
            const wipeWorkspace = Boolean(body.wipeWorkspace);
            if (sandboxManager) {
                await sandboxManager.destroy(targetUserId, wipeWorkspace);
            }
            else {
                const dirs = resolveUserSandboxDirs({
                    usersDir: config.usersDir,
                    workspacesDir: config.workspacesDir,
                    explicitWorkspacesDir: config.explicitWorkspacesDir,
                }, targetUserId);
                if (fs.existsSync(dirs.tmpDir)) {
                    fs.rmSync(dirs.tmpDir, { recursive: true, force: true });
                }
                if (fs.existsSync(dirs.venvDir)) {
                    fs.rmSync(dirs.venvDir, { recursive: true, force: true });
                }
                if (wipeWorkspace && fs.existsSync(dirs.workspaceDir)) {
                    fs.rmSync(dirs.workspaceDir, { recursive: true, force: true });
                }
                ensureUserDirectories(config.usersDir, targetUserId);
            }
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.sandbox.reset',
                target: targetUserId,
                result: 'allow',
                meta: {
                    wipeWorkspace,
                    provider: sandboxManager ? config.sandboxRuntime : (deps.sandboxResolver?.getCachedName() ?? config.sandboxProvider),
                },
            });
            sendJson(res, 200, { ok: true });
            return;
        }
        if (subAction === 'models' && method === 'PUT') {
            const body = await readJsonBody(req);
            const list = Array.isArray(body.grants) ? body.grants : [];
            const grants = repo.replaceModelGrants(targetUserId, list);
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.models',
                target: targetUserId,
                result: 'allow',
                meta: { count: grants.length },
            });
            sendJson(res, 200, { grants });
            return;
        }
        if (subAction === 'plugins' && method === 'PUT') {
            const body = await readJsonBody(req);
            const list = Array.isArray(body.grants) ? body.grants : [];
            const blocked = list.map((g) => String(g.pluginId ?? '').trim()).filter((id) => isHardBlockedPlugin(id));
            if (blocked.length > 0) {
                repo.writeAuditLog({
                    userId: adminUserId,
                    action: 'admin.grant.plugins.blocked',
                    target: targetUserId,
                    result: 'deny',
                    meta: { blocked },
                });
                throw new HttpError(400, `禁止向普通用户授权系统控制面插件：${blocked.join(', ')}`);
            }
            const grants = repo.replacePluginGrants(targetUserId, list);
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.plugins',
                target: targetUserId,
                result: 'allow',
                meta: { count: grants.length },
            });
            sendJson(res, 200, { grants });
            return;
        }
        if (subAction === 'default-grants' && method === 'POST') {
            const body = await readJsonBody(req);
            const presetKey = (body.preset ?? 'minimal');
            if (presetKey === 'minimal' || presetKey === 'sandbox-dev' || presetKey === 'sandbox-full') {
                const catalog = deps.listInstalledPlugins ? await deps.listInstalledPlugins().catch(() => []) : [];
                const presetPlugins = resolvePresetPluginIds(presetKey, catalog);
                repo.replacePluginGrants(targetUserId, presetPlugins.map((pluginId) => ({ pluginId, allowedTools: '*' })));
            }
            else {
                ensureDefaultPluginGrants(repo, targetUserId, true);
            }
            const grants = repo.listPluginGrants(targetUserId);
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.defaults',
                target: targetUserId,
                result: 'allow',
                meta: { preset: presetKey, plugins: grants.map((g) => g.pluginId) },
            });
            sendJson(res, 200, { grants });
            return;
        }
    }
    // GET /admin/api/catalog/plugins
    if (pathname === '/admin/api/catalog/plugins' && method === 'GET') {
        const plugins = deps.listInstalledPlugins ? await deps.listInstalledPlugins() : [];
        sendJson(res, 200, { plugins });
        return;
    }
    // GET /admin/api/catalog/models
    if (pathname === '/admin/api/catalog/models' && method === 'GET') {
        const models = deps.listCatalogModels ? await deps.listCatalogModels() : [];
        sendJson(res, 200, { models });
        return;
    }
    // GET /admin/api/usage
    if (pathname === '/admin/api/usage' && method === 'GET') {
        const date = url.searchParams.get('date') ?? formatUtcDate();
        const ranking = repo.listDailyUsageRanking(date, 100);
        sendJson(res, 200, { date, ranking });
        return;
    }
    // GET /admin/api/audit
    if (pathname === '/admin/api/audit' && method === 'GET') {
        const userId = url.searchParams.get('userId') ?? undefined;
        const action = url.searchParams.get('action') ?? undefined;
        const rawRes = url.searchParams.get('result');
        const result = rawRes === 'allow' || rawRes === 'deny' || rawRes === 'error' ? rawRes : undefined;
        const limit = Number.parseInt(url.searchParams.get('limit') ?? '100', 10) || 100;
        const offset = Number.parseInt(url.searchParams.get('offset') ?? '0', 10) || 0;
        const logs = repo.listAuditLogs({ userId, action, result, limit, offset });
        sendJson(res, 200, { logs });
        return;
    }
    throw new HttpError(404, `Unknown admin endpoint: ${method} ${pathname}`);
}
//# sourceMappingURL=routes.js.map