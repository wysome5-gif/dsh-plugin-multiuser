import { ALLOWED_METADATA_ACTIONS, BLOCKED_ACTIONS_FOR_USER, BLOCKED_NAMESPACES_FOR_USER, } from './rbac-policy.js';
const SENSITIVE_KEY_PATTERN = /(api[-_]?key|secret|token|password|credential|authorization|private[-_]?key|cookie)/i;
const MODEL_WRITE_PATHS = /^(settings|models|providers|credentials)(\/|\.)/;
const SETTINGS_MUTATE_RE = /^settings\/(mutate|set|update|patch|write|reset)$/i;
const EXEC_HOST_SWITCH_RE = /^execHosts?\//i;
const SESSION_ACTION_RE = /^session(Controller)?\/([a-zA-Z0-9_]+)$/;
const MODEL_CHECK_METHODS = new Set(['create', 'prompt', 'send', 'sendMessage', 'setModel', 'selectModel', 'switchModel']);
const QUOTA_CHECK_METHODS = new Set(['create', 'prompt', 'send', 'sendMessage']);
function isRecord(v) {
    return typeof v === 'object' && v !== null && !Array.isArray(v);
}
/** Recursively redact sensitive credential/API key fields from settings payloads. */
export function redactSecrets(value) {
    if (Array.isArray(value)) {
        return value.map((item) => redactSecrets(item));
    }
    if (!isRecord(value))
        return value;
    const out = {};
    for (const [key, val] of Object.entries(value)) {
        if (SENSITIVE_KEY_PATTERN.test(key)) {
            out[key] = '***REDACTED***';
        }
        else {
            out[key] = redactSecrets(val);
        }
    }
    return out;
}
/** Filter a model catalog list down to models granted to the given user. */
export function filterModelCatalogForUser(catalog, userId, repo) {
    const isAllowed = (item) => {
        if (!isRecord(item))
            return false;
        const providerId = String(item.providerId ?? item.provider ?? '');
        const modelId = String(item.modelId ?? item.id ?? item.model ?? '');
        if (!providerId || !modelId)
            return false;
        return repo.hasModelGrant(userId, providerId, modelId);
    };
    if (Array.isArray(catalog)) {
        return catalog.filter(isAllowed);
    }
    if (isRecord(catalog) && Array.isArray(catalog.models)) {
        return { ...catalog, models: catalog.models.filter(isAllowed) };
    }
    return catalog;
}
/** Filter a session list down to sessions owned by the given user in `sessions_acl`. */
export function filterSessionsForUser(payload, userId, repo) {
    const owned = new Set(repo.listSessionIdsForUser(userId));
    const isOwned = (item) => {
        if (!isRecord(item))
            return false;
        const id = String(item.sessionId ?? item.id ?? '');
        return id.length > 0 && owned.has(id);
    };
    if (Array.isArray(payload)) {
        return payload.filter(isOwned);
    }
    if (isRecord(payload) && Array.isArray(payload.sessions)) {
        return { ...payload, sessions: payload.sessions.filter(isOwned) };
    }
    return payload;
}
function extractModelSelection(payload) {
    if (!isRecord(payload))
        return {};
    const providerId = typeof payload.providerId === 'string'
        ? payload.providerId
        : typeof payload.provider === 'string'
            ? payload.provider
            : undefined;
    const modelId = typeof payload.modelId === 'string'
        ? payload.modelId
        : typeof payload.model === 'string'
            ? payload.model
            : undefined;
    if (providerId || modelId)
        return { providerId, modelId };
    const nested = payload.modelSelection ?? payload.selection;
    if (isRecord(nested)) {
        return extractModelSelection(nested);
    }
    return {};
}
function extractSessionId(payload) {
    if (!isRecord(payload))
        return undefined;
    if (typeof payload.sessionId === 'string' && payload.sessionId.length > 0)
        return payload.sessionId;
    if (typeof payload.id === 'string' && payload.id.length > 0)
        return payload.id;
    return undefined;
}
/** Normalize RPC endpoint names (`foo.bar` or `foo/bar` -> `foo/bar`). */
export function normalizeEndpoint(endpoint) {
    return endpoint.trim().replace(/^\/+/, '').replaceAll('.', '/');
}
/**
 * Evaluate a single RPC call for authorization (used by `connection.rpc.intercept`
 * and directly testable in unit/integration tests).
 */
export function evaluateRpcAccess(options) {
    const { endpoint, payload, peer, repo, quotaGuard } = options;
    // Owner (admin) is unrestricted at the RPC guard layer
    if (peer.principal.kind === 'owner') {
        return { allow: true };
    }
    const userId = peer.principal.kind === 'dsh-user' && typeof peer.principal.userId === 'string'
        ? peer.principal.userId
        : undefined;
    if (!userId) {
        return {
            allow: false,
            status: 403,
            code: 'auth/forbidden',
            message: 'Unrecognized principal',
        };
    }
    const user = repo.getUserById(userId);
    if (!user || user.status !== 'active') {
        return {
            allow: false,
            status: 403,
            code: 'auth/account-disabled',
            message: '账号已被禁用',
        };
    }
    const norm = normalizeEndpoint(endpoint);
    const namespace = norm.split('/')[0] ?? '';
    // 1. Completely blocked namespaces (except explicitly safe metadata actions like credentials/describe)
    if (!ALLOWED_METADATA_ACTIONS.has(norm) &&
        (BLOCKED_NAMESPACES_FOR_USER.includes(namespace) || BLOCKED_ACTIONS_FOR_USER.has(norm))) {
        repo.writeAuditLog({
            userId,
            action: 'rpc.block',
            target: norm,
            result: 'deny',
            meta: { reason: 'admin-only' },
        });
        return {
            allow: false,
            status: 403,
            code: 'rbac/forbidden',
            message: `普通用户无权调用 ${norm}`,
        };
    }
    // 2. Settings mutations affecting models/providers/credentials
    if (SETTINGS_MUTATE_RE.test(norm)) {
        repo.writeAuditLog({
            userId,
            action: 'rpc.block',
            target: norm,
            result: 'deny',
            meta: { reason: 'settings-write-blocked' },
        });
        return {
            allow: false,
            status: 403,
            code: 'rbac/forbidden',
            message: '普通用户禁止修改全局设置或模型密钥',
        };
    }
    if (MODEL_WRITE_PATHS.test(norm) && /\/(set|update|write|delete|create|mutate|add|remove)/i.test(norm)) {
        repo.writeAuditLog({
            userId,
            action: 'rpc.block',
            target: norm,
            result: 'deny',
            meta: { reason: 'model-config-write-blocked' },
        });
        return {
            allow: false,
            status: 403,
            code: 'rbac/forbidden',
            message: '普通用户禁止修改模型或凭据配置',
        };
    }
    // 3. Block switching execHost to local host
    if (EXEC_HOST_SWITCH_RE.test(norm)) {
        const targetHost = isRecord(payload) ? String(payload.host ?? payload.hostId ?? payload.type ?? '') : '';
        if (targetHost === 'local' || targetHost === '' || /switch|select|create|delete/i.test(norm)) {
            repo.writeAuditLog({
                userId,
                action: 'rpc.block',
                target: norm,
                result: 'deny',
                meta: { reason: 'exec-host-locked', targetHost },
            });
            return {
                allow: false,
                status: 403,
                code: 'sandbox/exec-host-locked',
                message: '普通用户的执行环境已锁定至专属隔离容器沙箱',
            };
        }
    }
    // 4. Session ACL + Model Whitelist + Daily Quota Check
    const sessionMatch = SESSION_ACTION_RE.exec(norm);
    if (sessionMatch) {
        const method = sessionMatch[2];
        if (method !== 'list' && method !== 'create' && method !== 'modelCatalog') {
            const sessionId = extractSessionId(payload);
            if (sessionId) {
                const owner = repo.getSessionOwner(sessionId);
                if (owner !== userId) {
                    repo.writeAuditLog({
                        userId,
                        action: 'rpc.block',
                        target: `${norm}:${sessionId}`,
                        result: 'deny',
                        meta: { reason: 'session-acl-mismatch', owner: owner ?? null },
                    });
                    return {
                        allow: false,
                        status: 403,
                        code: 'rbac/session-forbidden',
                        message: '无权访问其他用户的会话',
                    };
                }
            }
        }
        if (QUOTA_CHECK_METHODS.has(method)) {
            const quota = quotaGuard.check(userId);
            if (!quota.allowed) {
                repo.writeAuditLog({
                    userId,
                    action: 'quota.block',
                    target: norm,
                    result: 'deny',
                    meta: { used: quota.used, limit: quota.limit },
                });
                return {
                    allow: false,
                    status: 429,
                    code: 'quota/daily-limit-exceeded',
                    message: `已超出今日 Token 配额（${quota.used} / ${quota.limit}）`,
                };
            }
        }
        if (MODEL_CHECK_METHODS.has(method)) {
            const { providerId, modelId } = extractModelSelection(payload);
            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                repo.writeAuditLog({
                    userId,
                    action: 'rpc.block',
                    target: norm,
                    result: 'deny',
                    meta: { reason: 'model-not-granted', providerId, modelId },
                });
                return {
                    allow: false,
                    status: 403,
                    code: 'rbac/model-forbidden',
                    message: `未获授权使用模型 ${providerId}/${modelId}`,
                };
            }
        }
    }
    return { allow: true };
}
/** Match endpoints that the defense-in-depth `connection.rpc.intercept('/api', ...)` should guard. */
export function shouldInterceptRpcEndpoint(endpoint) {
    const norm = normalizeEndpoint(endpoint);
    const namespace = norm.split('/')[0] ?? '';
    if (BLOCKED_NAMESPACES_FOR_USER.includes(namespace))
        return true;
    if (BLOCKED_ACTIONS_FOR_USER.has(norm))
        return true;
    if (SETTINGS_MUTATE_RE.test(norm))
        return true;
    if (EXEC_HOST_SWITCH_RE.test(norm))
        return true;
    if (SESSION_ACTION_RE.test(norm))
        return true;
    return false;
}
export function toRpcFailure(result) {
    return {
        ok: false,
        error: {
            code: result.code ?? 'rbac/forbidden',
            message: result.message ?? 'Forbidden',
            details: { status: result.status ?? 403 },
        },
    };
}
//# sourceMappingURL=rpc-guard.js.map