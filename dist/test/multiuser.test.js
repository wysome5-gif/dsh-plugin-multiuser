import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ActiveSessionRegistry, DEFAULT_BASE_PLUGIN_GRANTS, FirstRunSetupManager, LoginRateLimiter, MultiuserRepository, QuotaGuard, UserSandboxManager, UserWorkspaceService, applyAgentGuard, buildHardenedContainerArgs, buildSessionCookie, clampSandboxModeForUser, classifyPluginRisk, containerNameForUser, createHttpMiddleware, createMultiuserRemoteAccessPolicy, createSandboxToolGuards, ensureDefaultPluginGrants, ensureSessionKey, ensureUserDirectories, evaluateRpcAccess, evaluateToolPermission, filterModelCatalogForUser, filterSessionsForUser, hashPassword, parseCookie, redactSecrets, resolveConfig, resolveSafeUserPath, sanitizeUploadFilename, translatePathToContainer, validatePasswordStrength, validateUserId, verifyPassword, } from '../host/index.js';
function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
function makeFakePeer(principal) {
    const controller = new AbortController();
    return {
        id: `peer_${Math.random().toString(36).slice(2)}`,
        ctx: {},
        principal,
        interactions: 'answer',
        signal: controller.signal,
        async dispose() {
            controller.abort();
        },
    };
}
test('password hashing & verification (scrypt + timingSafeEqual)', async () => {
    const hash = await hashPassword('StrongPass_2026!');
    assert.ok(hash.startsWith('$scrypt$'));
    assert.equal(await verifyPassword('StrongPass_2026!', hash), true);
    assert.equal(await verifyPassword('WrongPass_2026!', hash), false);
    assert.equal(await verifyPassword('', hash), false);
    assert.notEqual(validatePasswordStrength('short'), null);
    assert.notEqual(validatePasswordStrength('onlylowercase'), null);
    assert.equal(validatePasswordStrength('StrongPass123'), null);
});
test('rate limiter locks after 5 failures in 5 minutes', () => {
    const limiter = new LoginRateLimiter({ windowMs: 300_000, maxAttempts: 5, lockMs: 900_000 });
    const t0 = 1_700_000_000_000;
    for (let i = 0; i < 4; i++) {
        const r = limiter.recordFailure('10.0.0.1', 'alice', t0 + i * 1000);
        assert.equal(r.allowed, true);
    }
    const locked = limiter.recordFailure('10.0.0.1', 'alice', t0 + 5000);
    assert.equal(locked.allowed, false);
    assert.equal(locked.retryAfterSec, 900);
    assert.equal(limiter.check('10.0.0.1', 'alice', t0 + 10_000).allowed, false);
    // Unlocked after lock duration
    assert.equal(limiter.check('10.0.0.1', 'alice', t0 + 910_000).allowed, true);
});
test('SQLite repository CRUD, grants, session ACL, usage & audit', async () => {
    const dir = makeTempDir('dsh-mu-repo-');
    const dbPath = path.join(dir, 'auth.db');
    const repo = new MultiuserRepository(dbPath);
    try {
        const pw = await hashPassword('AlicePass123!');
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: pw,
            role: 'user',
            workspacePath: path.join(dir, 'ws', 'u_alice'),
            dailyTokenLimit: 1000,
        });
        const bob = repo.createUser({
            id: 'u_bob',
            username: 'bob',
            passwordHash: pw,
            role: 'user',
            workspacePath: path.join(dir, 'ws', 'u_bob'),
        });
        // Model grants
        repo.replaceModelGrants(alice.id, [{ providerId: 'deepseek-official', modelId: 'deepseek-chat', isDefault: true }]);
        assert.equal(repo.hasModelGrant(alice.id, 'deepseek-official', 'deepseek-chat'), true);
        assert.equal(repo.hasModelGrant(alice.id, 'openai', 'gpt-4o'), false);
        // Plugin grants
        repo.replacePluginGrants(alice.id, [{ pluginId: 'knowledge-base', allowedTools: ['kb_search'] }]);
        const pGrants = repo.listPluginGrants(alice.id);
        assert.deepEqual(pGrants[0]?.allowedTools, ['kb_search']);
        // Session ACL prevents claiming another user's session
        repo.assignSessionOwner('sess_alice_1', alice.id);
        assert.equal(repo.getSessionOwner('sess_alice_1'), alice.id);
        assert.throws(() => repo.assignSessionOwner('sess_alice_1', bob.id));
        // Token usage & quota
        const quota = new QuotaGuard(repo);
        assert.equal(quota.check(alice.id, '2026-12-22').allowed, true);
        repo.addTokenUsage(alice.id, 600, 450, '2026-12-22');
        const q = quota.check(alice.id, '2026-12-22');
        assert.equal(q.allowed, false);
        assert.equal(q.used, 1050);
        // Audit log
        repo.writeAuditLog({ userId: alice.id, action: 'rpc.block', target: 'pluginManager/install', result: 'deny' });
        const logs = repo.listAuditLogs({ result: 'deny' });
        assert.equal(logs.length, 1);
        assert.equal(logs[0]?.action, 'rpc.block');
        // File permission check (0600)
        const mode = fs.statSync(dbPath).mode & 0o777;
        assert.equal(mode, 0o600);
    }
    finally {
        repo.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('RPC guard & native remoteAccess policy enforce RBAC, session ACL, model whitelist, quota & redaction', async () => {
    const repo = new MultiuserRepository(':memory:');
    const quota = new QuotaGuard(repo);
    try {
        const pw = await hashPassword('UserPass123!');
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: pw,
            role: 'user',
            workspacePath: '/data/dsh-workspaces/u_alice',
            dailyTokenLimit: 500,
        });
        const bob = repo.createUser({
            id: 'u_bob',
            username: 'bob',
            passwordHash: pw,
            role: 'user',
            workspacePath: '/data/dsh-workspaces/u_bob',
        });
        repo.replaceModelGrants(alice.id, [{ providerId: 'deepseek-official', modelId: 'deepseek-chat', isDefault: true }]);
        repo.assignSessionOwner('sess_a', alice.id);
        repo.assignSessionOwner('sess_b', bob.id);
        const alicePeer = makeFakePeer({ kind: 'dsh-user', userId: alice.id, username: 'alice', role: 'user' });
        const adminPeer = makeFakePeer({ kind: 'owner' });
        // Admin allowed everywhere
        assert.equal(evaluateRpcAccess({ endpoint: 'pluginManager/install', payload: {}, peer: adminPeer, repo, quotaGuard: quota }).allow, true);
        // Regular user blocked from pluginManager, pluginMarket, settings mutate, credentials write, execHosts local
        for (const ep of ['pluginManager/install', 'pluginMarket/search', 'settings/mutate', 'credentials/get', 'credentials/set', 'credentials/unset', 'execHosts/switch']) {
            const r = evaluateRpcAccess({ endpoint: ep, payload: { host: 'local' }, peer: alicePeer, repo, quotaGuard: quota });
            assert.equal(r.allow, false, `expected ${ep} blocked`);
            assert.equal(r.status, 403);
        }
        // Safe read-only metadata check credentials/describe is allowed (returns no secrets)
        assert.equal(evaluateRpcAccess({ endpoint: 'credentials/describe', payload: { refs: [] }, peer: alicePeer, repo, quotaGuard: quota }).allow, true);
        // Session ACL: alice allowed own session, blocked from bob's session
        assert.equal(evaluateRpcAccess({ endpoint: 'session/get', payload: { sessionId: 'sess_a' }, peer: alicePeer, repo, quotaGuard: quota }).allow, true);
        assert.equal(evaluateRpcAccess({ endpoint: 'session/get', payload: { sessionId: 'sess_b' }, peer: alicePeer, repo, quotaGuard: quota }).allow, false);
        // Model whitelist secondary verification
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/send',
            payload: { sessionId: 'sess_a', providerId: 'deepseek-official', modelId: 'deepseek-chat' },
            peer: alicePeer, repo, quotaGuard: quota,
        }).allow, true);
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/send',
            payload: { sessionId: 'sess_a', providerId: 'openai', modelId: 'gpt-4o' },
            peer: alicePeer, repo, quotaGuard: quota,
        }).allow, false);
        // Quota circuit breaker
        repo.addTokenUsage(alice.id, 300, 300);
        const over = evaluateRpcAccess({
            endpoint: 'session/send',
            payload: { sessionId: 'sess_a', providerId: 'deepseek-official', modelId: 'deepseek-chat' },
            peer: alicePeer, repo, quotaGuard: quota,
        });
        assert.equal(over.allow, false);
        assert.equal(over.status, 429);
        // Secret redaction & filtering helpers
        const redacted = redactSecrets({ provider: 'openai', apiKey: 'sk-123', nested: { token: 'abc', safe: 'ok' } });
        assert.equal(redacted.apiKey, '***REDACTED***');
        assert.equal(redacted.nested.token, '***REDACTED***');
        assert.equal(redacted.nested.safe, 'ok');
        const catalog = filterModelCatalogForUser([
            { providerId: 'deepseek-official', modelId: 'deepseek-chat' },
            { providerId: 'openai', modelId: 'gpt-4o' },
        ], alice.id, repo);
        assert.equal(catalog.length, 1);
        const sessions = filterSessionsForUser([{ sessionId: 'sess_a' }, { sessionId: 'sess_b' }], alice.id, repo);
        assert.deepEqual(sessions, [{ sessionId: 'sess_a' }]);
        // Native remoteAccess policy binds only owned session & global role, including DSH 0.3.x base actions/events
        const policy = createMultiuserRemoteAccessPolicy(repo, quota);
        const bindings = policy.bindings(alicePeer.principal);
        assert.equal(bindings.length, 2); // global + sess_a
        assert.equal(bindings[1]?.resource.id, 'sess_a');
        assert.ok(bindings[0]?.role.actions.includes('models/catalog'));
        assert.ok(bindings[0]?.role.actions.includes('event:llm/models-updated'));
        assert.ok(bindings[0]?.role.actions.includes('llm/listProviders'));
        assert.ok(bindings[0]?.role.actions.includes('commands/list'));
        assert.ok(bindings[0]?.role.actions.includes('workspace/follow'));
        assert.ok(bindings[1]?.role.actions.includes('session/create'));
        assert.ok(bindings[1]?.role.actions.includes('session/prompt'));
        assert.ok(bindings[1]?.role.actions.includes('event:api-session/status'));
        assert.ok(bindings[1]?.role.actions.includes('userQuestions/answer'));
        assert.equal(bindings[0]?.role.actions.includes('pluginManager/install'), false);
        // Real DSH session/prompt respects quota and model whitelist
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/prompt',
            payload: { sessionId: 'sess_a', providerId: 'deepseek-official', modelId: 'deepseek-chat' },
            peer: alicePeer, repo, quotaGuard: quota,
        }).allow, false); // alice already exceeded quota above
        // Default base plugin grants helper
        ensureDefaultPluginGrants(repo, bob.id, false);
        const bobGrants = repo.listPluginGrants(bob.id).map((g) => g.pluginId);
        assert.deepEqual(bobGrants, DEFAULT_BASE_PLUGIN_GRANTS.map((g) => g.pluginId));
    }
    finally {
        repo.close();
    }
});
test('agent guard strips plugin_manager, blocks Phase 1 exec tools, and clamps danger-full-access', async () => {
    const repo = new MultiuserRepository(':memory:');
    try {
        const pw = await hashPassword('UserPass123!');
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: pw,
            role: 'user',
            workspacePath: '/data/dsh-workspaces/u_alice',
        });
        repo.assignSessionOwner('sess_1', alice.id);
        repo.replacePluginGrants(alice.id, [{ pluginId: 'kb-plugin', allowedTools: ['kb_search'] }]);
        const tools = [
            { name: 'plugin_manager', pluginId: 'core' },
            { name: 'bash', pluginId: 'core' },
            { name: 'read', pluginId: 'core' },
            { name: 'kb_search', pluginId: 'kb-plugin' },
            { name: 'kb_delete', pluginId: 'kb-plugin' },
            { name: 'todo', pluginId: 'core' },
        ];
        const removed = [];
        const appendedEvents = [];
        const res = await applyAgentGuard({
            sessionId: 'sess_1',
            session: {
                append(event, data) { appendedEvents.push({ event, data }); },
            },
            tools: {
                list: () => tools,
                unregister: (name) => removed.push(name),
            },
        }, { repo, sandboxEnabled: false });
        assert.equal(res.ownerUserId, alice.id);
        assert.ok(removed.includes('plugin_manager'));
        assert.ok(removed.includes('bash'));
        assert.ok(removed.includes('read'));
        assert.ok(removed.includes('kb_delete'));
        assert.equal(removed.includes('kb_search'), false);
        assert.equal(removed.includes('todo'), false);
        assert.equal(appendedEvents[0]?.event, 'sandbox/mode');
        assert.equal(appendedEvents[0]?.data.mode, 'read-only');
        // danger-full-access escalation always clamped
        assert.equal(clampSandboxModeForUser('danger-full-access'), 'read-only');
        assert.equal(clampSandboxModeForUser('workspace-write'), 'workspace-write');
        // With sandbox enabled, container-routed bash is allowed while plugin_manager remains stripped
        assert.equal(evaluateToolPermission({ name: 'bash', pluginId: 'core' }, alice.id, repo, true).allowed, true);
        assert.equal(evaluateToolPermission({ name: 'plugin_manager', pluginId: 'core' }, alice.id, repo, true).allowed, false);
    }
    finally {
        repo.close();
    }
});
test('sandbox manager generates hardened container args & handles lifecycle + idle reap', async () => {
    const dir = makeTempDir('dsh-mu-sbx-');
    const calls = [];
    let state = 'missing';
    const config = resolveConfig({
        dbPath: path.join(dir, 'auth.db'),
        workspacesDir: path.join(dir, 'ws'),
        sandboxRuntime: 'podman',
        sandboxNetworkMode: 'none',
        sandboxIdleTimeoutMin: 30,
    });
    const manager = new UserSandboxManager({
        config,
        runner: {
            async exec(binary, args) {
                calls.push({ binary, args });
                if (args[0] === 'inspect') {
                    if (state === 'missing')
                        throw new Error('no such container');
                    return { stdout: state === 'running' ? 'true\n' : 'false\n', stderr: '' };
                }
                if (args[0] === 'run')
                    state = 'running';
                if (args[0] === 'start')
                    state = 'running';
                if (args[0] === 'stop')
                    state = 'stopped';
                if (args[0] === 'rm')
                    state = 'missing';
                return { stdout: '', stderr: '' };
            },
        },
    });
    try {
        const args = buildHardenedContainerArgs({
            runtime: 'podman',
            containerName: containerNameForUser('u_alice'),
            image: 'dsh-user-sandbox:latest',
            workspacePath: '/data/dsh-workspaces/u_alice',
            networkMode: 'none',
        });
        for (const flag of [
            '--user', '1000:1000',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges:true',
            '--read-only',
            '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
            '--cpus=1',
            '--memory=1g',
            '--memory-swap=1g',
            '--pids-limit=128',
            '--network=none',
        ]) {
            assert.ok(args.includes(flag), `missing hardened flag: ${flag}`);
        }
        assert.ok(args.includes('/data/dsh-workspaces/u_alice:/workspace:rw,nosuid,nodev'));
        // Docker does not support `nosuid,nodev` in `-v` mount flags (returns `invalid mode`)
        const dockerArgs = buildHardenedContainerArgs({
            runtime: 'docker',
            containerName: containerNameForUser('u_alice'),
            image: 'node:22-bookworm-slim',
            workspacePath: '/data/dsh-workspaces/u_alice',
            networkMode: 'none',
        });
        assert.ok(dockerArgs.includes('/data/dsh-workspaces/u_alice:/workspace:rw'));
        assert.equal(dockerArgs.some((a) => a.includes('nosuid,nodev')), false);
        const name = await manager.ensureRunning('u_alice');
        assert.equal(name, 'dsh-sbx-u_alice');
        assert.equal(state, 'running');
        // Idle reap stops container after 31 minutes
        const stopped = await manager.reapIdleContainers(Date.now() + 31 * 60_000);
        assert.deepEqual(stopped, ['u_alice']);
        assert.equal(state, 'stopped');
        // Re-running restarts stopped container instead of recreating
        await manager.ensureRunning('u_alice');
        assert.equal(state, 'running');
        assert.ok(calls.some((c) => c.args[0] === 'start'));
        // Destroy removes container
        await manager.destroy('u_alice', false);
        assert.equal(state, 'missing');
    }
    finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('HTTP auth middleware: unauthenticated 401/redirect, login cookie, admin RBAC, upload safety & kick', async () => {
    const dir = makeTempDir('dsh-mu-http-');
    const dbPath = path.join(dir, 'auth.db');
    const wsDir = path.join(dir, 'ws');
    const config = resolveConfig({ dbPath, workspacesDir: wsDir, cookieSecure: 'false', sandboxEnabled: false });
    const repo = new MultiuserRepository(dbPath);
    const registry = new ActiveSessionRegistry();
    const rateLimiter = new LoginRateLimiter();
    const adminPw = await hashPassword('AdminPass_2026!');
    const userPw = await hashPassword('UserPass_2026!');
    repo.createUser({ id: 'u_admin', username: 'admin', passwordHash: adminPw, role: 'admin', workspacePath: path.join(wsDir, 'u_admin') });
    repo.createUser({ id: 'u_alice', username: 'alice', passwordHash: userPw, role: 'user', workspacePath: path.join(wsDir, 'u_alice') });
    const middleware = createHttpMiddleware({ config, repo, rateLimiter, registry, protocol: () => 'http:' });
    const server = http.createServer((req, res) => {
        void middleware(req, res, async () => {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('DSH_HOME_OK');
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const base = `http://127.0.0.1:${addr.port}`;
    try {
        // 1. Unauthenticated API returns 401
        const unauthApi = await fetch(`${base}/api/session/list`);
        assert.equal(unauthApi.status, 401);
        // 2. Unauthenticated page redirects to /auth/login
        const unauthPage = await fetch(`${base}/`, { redirect: 'manual' });
        assert.equal(unauthPage.status, 302);
        assert.match(unauthPage.headers.get('location') ?? '', /^\/auth\/login/);
        // 3. Login as alice sets HttpOnly Cookie
        const loginRes = await fetch(`${base}/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'alice', password: 'UserPass_2026!' }),
        });
        assert.equal(loginRes.status, 200);
        const setCookie = loginRes.headers.get('set-cookie') ?? '';
        assert.match(setCookie, /HttpOnly/i);
        assert.match(setCookie, /SameSite=Lax/i);
        const cookieVal = parseCookie(setCookie.split(';')[0], 'dsh_session');
        assert.ok(cookieVal);
        const aliceCookie = `dsh_session=${cookieVal}`;
        // 4. Alice blocked from /admin/api/* and /api/pluginManager/install
        assert.equal((await fetch(`${base}/admin/api/users`, { headers: { Cookie: aliceCookie } })).status, 403);
        assert.equal((await fetch(`${base}/api/pluginManager/install`, { method: 'POST', headers: { Cookie: aliceCookie } })).status, 403);
        // 5. Controlled upload & download
        const up = await fetch(`${base}/files/upload?filename=hello.txt`, {
            method: 'POST',
            headers: { Cookie: aliceCookie },
            body: 'hello sandbox',
        });
        assert.equal(up.status, 201);
        const dl = await fetch(`${base}/files/download?filename=hello.txt`, { headers: { Cookie: aliceCookie } });
        assert.equal(dl.status, 200);
        assert.equal(await dl.text(), 'hello sandbox');
        // Path traversal filename rejected
        assert.throws(() => sanitizeUploadFilename('../.credentials.yaml'));
        // 6. Login as admin and kick alice -> alice cookie immediately invalidated!
        const adminLogin = await fetch(`${base}/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'admin', password: 'AdminPass_2026!' }),
        });
        const adminSetCookie = adminLogin.headers.get('set-cookie') ?? '';
        const adminCookie = `dsh_session=${parseCookie(adminSetCookie.split(';')[0], 'dsh_session')}`;
        const kick = await fetch(`${base}/admin/api/users/u_alice/kick`, {
            method: 'POST',
            headers: { Cookie: adminCookie },
        });
        assert.equal(kick.status, 200);
        assert.equal((await fetch(`${base}/auth/me`, { headers: { Cookie: aliceCookie } })).status, 401);
        // 7. Admin creates regular user with default base plugins, then deletes it
        const createRes = await fetch(`${base}/admin/api/users`, {
            method: 'POST',
            headers: { Cookie: adminCookie, 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: 'charlie',
                password: 'CharliePass_2026!',
                role: 'user',
                defaultPlugins: ['tool-todo', 'user-questions'],
            }),
        });
        assert.equal(createRes.status, 201);
        const createdBody = (await createRes.json());
        assert.deepEqual(createdBody.pluginGrants.map((g) => g.pluginId).sort(), ['tool-todo', 'user-questions']);
        const delRes = await fetch(`${base}/admin/api/users/${createdBody.user.id}`, {
            method: 'DELETE',
            headers: { Cookie: adminCookie },
        });
        assert.equal(delRes.status, 200);
        assert.equal(repo.getUserById(createdBody.user.id), undefined);
        // Admin cannot delete self
        assert.equal((await fetch(`${base}/admin/api/users/u_admin`, { method: 'DELETE', headers: { Cookie: adminCookie } })).status, 400);
        // Cookie builder & plugin risk classifier checks
        assert.match(buildSessionCookie('dsh_session', 'tok', 60, true), /Secure/);
        const blockedPlugin = classifyPluginRisk({ id: 'plugin-manager', name: 'Plugin Manager' });
        assert.equal(blockedPlugin.layer, 'admin_only');
        assert.equal(blockedPlugin.riskLevel, 'forbidden');
        assert.equal(blockedPlugin.grantable, false);
        const basePlugin = classifyPluginRisk({ id: 'tool-todo', name: 'tool-todo' });
        assert.equal(basePlugin.layer, 'business');
        assert.equal(basePlugin.group, 'basic_chat');
        assert.equal(basePlugin.riskLevel, 'safe');
        assert.equal(basePlugin.recommended, true);
        const sbxPlugin = classifyPluginRisk({ id: 'tool-bash', name: 'tool-bash' });
        assert.equal(sbxPlugin.layer, 'business');
        assert.equal(sbxPlugin.group, 'sandbox_exec');
        assert.equal(sbxPlugin.riskLevel, 'safe');
        const internalPlugin = classifyPluginRisk({ id: 'ui-react', name: 'ui-react', moduleName: '@deepseek-ai/dsh-client-ui-react' });
        assert.equal(internalPlugin.layer, 'system_core');
        assert.equal(internalPlugin.grantable, false);
        const mcpPlugin = classifyPluginRisk({ id: 'dsh-mcp-local', name: 'Local MCP' });
        assert.equal(mcpPlugin.layer, 'business');
        assert.equal(mcpPlugin.group, 'third_party_mcp');
        assert.equal(mcpPlugin.riskLevel, 'unverified');
        const webPlugin = classifyPluginRisk({ id: 'web-search', name: 'Search' });
        assert.equal(webPlugin.layer, 'business');
        assert.equal(webPlugin.group, 'network_web');
        assert.equal(webPlugin.riskLevel, 'network');
        const unknownPlugin = classifyPluginRisk({ id: 'note-helper', name: 'Notes', moduleName: 'note-helper' });
        assert.equal(unknownPlugin.layer, 'business');
        assert.equal(unknownPlugin.group, 'unclassified');
        assert.equal(unknownPlugin.riskLevel, 'unverified');
        // Server-side hard-blocked plugin grant rejection (400)
        const blockGrantRes = await fetch(`${base}/admin/api/users/u_alice/plugins`, {
            method: 'PUT',
            headers: { Cookie: adminCookie, 'Content-Type': 'application/json' },
            body: JSON.stringify({ grants: [{ pluginId: 'plugin-manager', allowedTools: '*' }] }),
        });
        assert.equal(blockGrantRes.status, 400);
        // Preset grant application
        const presetRes = await fetch(`${base}/admin/api/users/u_alice/default-grants`, {
            method: 'POST',
            headers: { Cookie: adminCookie, 'Content-Type': 'application/json' },
            body: JSON.stringify({ preset: 'sandbox-dev' }),
        });
        assert.equal(presetRes.status, 200);
        const presetBody = (await presetRes.json());
        assert.ok(presetBody.grants.some((g) => g.pluginId === 'tool-bash'));
        assert.ok(presetBody.grants.some((g) => g.pluginId === 'tool-todo'));
    }
    finally {
        server.close();
        repo.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('client bundle registers via window.__ModuleLoader__.load and exposes apply/inject/name', () => {
    const bundlePath = path.resolve(process.cwd(), 'dist/client.bundle.js');
    const code = fs.readFileSync(bundlePath, 'utf8');
    let registered;
    const fakeWindow = {
        __ModuleLoader__: {
            load(reg) {
                registered = reg;
            },
        },
    };
    const fn = new Function('window', code);
    fn(fakeWindow);
    assert.ok(registered, 'bundle did not call __ModuleLoader__.load');
    assert.equal(registered.id, 'dsh-plugin-multiuser');
    const mod = registered.factory();
    assert.equal(mod.name, 'dsh-plugin-multiuser-client');
    assert.equal(typeof mod.apply, 'function');
    assert.ok(Array.isArray(mod.inject));
    assert.equal(typeof mod.openAdminPanel, 'function');
    assert.equal(typeof mod.openPasswordModal, 'function');
});
test('per-user cloud/sandbox workspace auto-provisioning, binding & session ACL auto-claim', async () => {
    const dir = makeTempDir('dsh-mu-ws-');
    const repo = new MultiuserRepository(':memory:');
    const quota = new QuotaGuard(repo);
    const wsService = new UserWorkspaceService(repo);
    const createdWorkspaces = new Map();
    wsService.attachRegistry({
        async create(dirPath, title) {
            const existing = [...createdWorkspaces.values()].find((w) => w.path === dirPath);
            if (existing)
                return existing;
            const ws = {
                id: `ws_${createdWorkspaces.size + 1}`,
                path: dirPath,
                title: title ?? path.basename(dirPath),
                sessionIds: [],
            };
            createdWorkspaces.set(ws.id, ws);
            return ws;
        },
        list() {
            return [...createdWorkspaces.values()];
        },
        get(id) {
            return createdWorkspaces.get(id);
        },
    });
    try {
        const pw = await hashPassword('UserPass123!');
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: pw,
            role: 'user',
            workspacePath: path.join(dir, 'ws', 'u_alice'),
        });
        const bob = repo.createUser({
            id: 'u_bob',
            username: 'bob',
            passwordHash: pw,
            role: 'user',
            workspacePath: path.join(dir, 'ws', 'u_bob'),
        });
        repo.replaceModelGrants(alice.id, [{ providerId: 'deepseek-official', modelId: 'deepseek-chat', isDefault: true }]);
        const count = await wsService.ensureAllUsers();
        assert.equal(count, 2);
        const aliceWsId = wsService.getWorkspaceId(alice.id);
        const bobWsId = wsService.getWorkspaceId(bob.id);
        assert.ok(aliceWsId && bobWsId && aliceWsId !== bobWsId);
        // RBAC policy binds ONLY alice's own cloud workspace and allows session/create + workspace/follow
        const policy = createMultiuserRemoteAccessPolicy(repo, quota, wsService);
        const alicePeer = makeFakePeer({ kind: 'dsh-user', userId: alice.id, username: 'alice', role: 'user' });
        const bindings = policy.bindings(alicePeer.principal);
        const wsBinding = bindings.find((b) => b.resource.kind === 'workspace');
        assert.ok(wsBinding);
        assert.equal(wsBinding.resource.id, aliceWsId);
        assert.ok(wsBinding.role.actions.includes('workspace/follow'));
        assert.ok(wsBinding.role.actions.includes('session/create'));
        assert.equal(wsBinding.role.actions.includes('workspace/create'), false);
        assert.equal(wsBinding.role.actions.includes('workspace/delete'), false);
        assert.equal(wsBinding.role.actions.includes('workspace/initializeDefault'), false);
        // Auto-claim newly created session by cwd inside alice's workspace
        const claimed = wsService.claimSessionIfOwnedByCwd('sess_new_a', path.join(dir, 'ws', 'u_alice'));
        assert.equal(claimed, alice.id);
        assert.equal(repo.getSessionOwner('sess_new_a'), alice.id);
        // applyAgentGuard also auto-claims & enforces session/selectModel whitelist
        let invalidatedUser = '';
        const res = await applyAgentGuard({
            sessionId: 'sess_new_a2',
            session: { meta: { cwd: path.join(dir, 'ws', 'u_alice', 'subdir') } },
            tools: { list: () => [{ name: 'plugin_manager', pluginId: 'core' }], unregister: () => { } },
        }, {
            repo,
            sandboxEnabled: false,
            resolveOwnerByCwd: (cwd) => wsService.findUserIdByCwd(cwd),
            onSessionClaimed: (uid) => { invalidatedUser = uid; },
        });
        assert.equal(res.ownerUserId, alice.id);
        assert.equal(invalidatedUser, alice.id);
        assert.equal(repo.getSessionOwner('sess_new_a2'), alice.id);
        // session/selectModel checks model whitelist
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/selectModel',
            payload: { sessionId: 'sess_new_a', providerId: 'openai', modelId: 'gpt-4o' },
            peer: alicePeer, repo, quotaGuard: quota,
        }).allow, false);
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/selectModel',
            payload: { sessionId: 'sess_new_a', providerId: 'deepseek-official', modelId: 'deepseek-chat' },
            peer: alicePeer, repo, quotaGuard: quota,
        }).allow, true);
    }
    finally {
        repo.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('tools/execute sandbox interceptor routes regular users strictly to container and blocks escapes', async () => {
    const repo = new MultiuserRepository(':memory:');
    try {
        const pw = await hashPassword('UserPass123!');
        const admin = repo.createUser({
            id: 'u_admin',
            username: 'admin',
            passwordHash: pw,
            role: 'admin',
            workspacePath: '/home/host/.dsh/multiuser/workspaces/u_admin',
        });
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: pw,
            role: 'user',
            workspacePath: '/home/host/.dsh/multiuser/workspaces/u_alice',
        });
        repo.assignSessionOwner('sess_admin', admin.id);
        repo.assignSessionOwner('sess_alice', alice.id);
        const execCalls = [];
        const fakeProvider = {
            handleForUser(userId) {
                return {
                    id: `sbx:${userId}`,
                    kind: 'container-sandbox',
                    userId,
                    containerName: `dsh-sbx-${userId}`,
                    runtime: 'docker',
                    daemonPath: '/opt/dsh-daemon/daemon.js',
                    async openStdio() { throw new Error('unused'); },
                    async execCommand(cmd, args) {
                        execCalls.push({ cmd, cwd: args?.cwd });
                        return { exitCode: 0, stdout: '/workspace\n', stderr: '' };
                    },
                    async readFile(containerPath) {
                        return `file:${containerPath}`;
                    },
                    async writeFile() { },
                };
            },
        };
        const config = resolveConfig({ sandboxEnabled: true, sandboxRuntime: 'docker' });
        const guards = createSandboxToolGuards({
            repo,
            config,
            execHostProvider: fakeProvider,
        });
        // 1. Path translation: host workspace -> /workspace, outside paths rejected
        assert.equal(translatePathToContainer('/home/host/.dsh/multiuser/workspaces/u_alice/a.txt', alice.workspacePath), '/workspace/a.txt');
        assert.throws(() => translatePathToContainer('/home/host/.dsh/.credentials.yaml', alice.workspacePath));
        assert.throws(() => translatePathToContainer('/home/host/.dsh/multiuser/workspaces/u_bob/x', alice.workspacePath));
        // 2. Regular user bash short-circuits next() and runs inside container with rewritten cwd
        let hostCalled = false;
        const bashRes = await guards.aroundExecute({
            name: 'bash',
            arguments: { command: 'pwd', workdir: '/home/host/.dsh/multiuser/workspaces/u_alice' },
            agent: { sessionId: 'sess_alice' },
        }, async () => {
            hostCalled = true;
            return { isError: false, content: [{ type: 'text', text: 'HOST_LEAK' }] };
        });
        assert.equal(hostCalled, false, 'host tool body MUST never execute for regular user');
        assert.equal(bashRes.isError, false);
        assert.match(bashRes.content[0]?.text ?? '', /\[sandbox:dsh-sbx-u_alice cwd=\/workspace exit=0\]/);
        assert.equal(execCalls[0]?.cwd, '/workspace');
        // Verify canonical DSH bash foreground output schema fields
        const bashVal = bashRes.value;
        assert.equal(bashVal.kind, 'foreground');
        assert.equal(bashVal.cwd, '/workspace');
        assert.equal(bashVal.exitCode, 0);
        assert.equal(bashVal.signal, null);
        assert.equal(bashVal.timedOut, false);
        assert.equal(bashVal.aborted, false);
        assert.equal(typeof bashVal.timeoutMs, 'number');
        // Verify canonical DSH read / write / glob output schema shapes
        const writeRes = await guards.aroundExecute({ name: 'write', arguments: { file_path: '/home/host/.dsh/multiuser/workspaces/u_alice/1.txt', content: 'hi' }, agent: { sessionId: 'sess_alice' } }, async () => { throw new Error('host leaked'); });
        const writeVal = writeRes.value;
        assert.equal(writeVal.path, '/workspace/1.txt');
        assert.equal(writeVal.operation, 'update'); // fake readFile always returns content
        assert.equal(writeVal.after, 'hi');
        const readRes = await guards.aroundExecute({ name: 'read', arguments: { file_path: '/workspace/1.txt' }, agent: { sessionId: 'sess_alice' } }, async () => { throw new Error('host leaked'); });
        const readVal = readRes.value;
        assert.equal(readVal.path, '/workspace/1.txt');
        assert.equal(readVal.offset, 1);
        assert.ok(Array.isArray(readVal.lines) && readVal.lines.length === 1);
        assert.equal(readVal.totalLines, 1);
        const globRes = await guards.aroundExecute({ name: 'glob', arguments: { pattern: '*.txt' }, agent: { sessionId: 'sess_alice' } }, async () => { throw new Error('host leaked'); });
        const globVal = globRes.value;
        assert.equal(globVal.root, '/workspace');
        assert.ok(Array.isArray(globVal.paths));
        // 3. Regular user attempting read on host credentials is denied without touching host
        const readCred = await guards.aroundExecute({
            name: 'read',
            arguments: { file_path: '/home/host/.dsh/.credentials.yaml' },
            agent: { sessionId: 'sess_alice' },
        }, async () => {
            hostCalled = true;
            return { isError: false, content: [{ type: 'text', text: 'SECRET' }] };
        });
        assert.equal(hostCalled, false);
        assert.equal(readCred.isError, true);
        assert.equal(readCred.error?.code, 'SANDBOX_ACCESS_DENIED');
        // 4. Escalation to danger-full-access blocked in pre-execute
        const esc = await guards.preExecute({
            name: 'bash',
            arguments: { command: 'id', sandbox_permissions: 'danger-full-access' },
            agent: { sessionId: 'sess_alice' },
        }, async () => ({ kind: 'allow' }));
        assert.equal(esc.kind, 'deny');
        // 5. Admin bypasses sandbox and calls host next()
        let adminHostCalled = false;
        const adminRes = await guards.aroundExecute({
            name: 'bash',
            arguments: { command: 'id' },
            agent: { sessionId: 'sess_admin' },
        }, async () => {
            adminHostCalled = true;
            return { isError: false, content: [{ type: 'text', text: 'ADMIN_HOST_OK' }] };
        });
        assert.equal(adminHostCalled, true);
        assert.equal(adminRes.content[0]?.text, 'ADMIN_HOST_OK');
        // 6. Fail-closed when sandbox is disabled or unavailable (never calls next())
        const lockedGuards = createSandboxToolGuards({
            repo,
            config: resolveConfig({ sandboxEnabled: false }),
            execHostProvider: undefined,
        });
        let leaked = false;
        const preLocked = await lockedGuards.preExecute({ name: 'bash', arguments: { command: 'id' }, agent: { sessionId: 'sess_alice' } }, async () => ({ kind: 'allow' }));
        assert.equal(preLocked.kind, 'deny');
        const execLocked = await lockedGuards.aroundExecute({ name: 'bash', arguments: { command: 'id' }, agent: { sessionId: 'sess_alice' } }, async () => {
            leaked = true;
            return { isError: false, content: [{ type: 'text', text: 'LEAKED' }] };
        });
        assert.equal(leaked, false);
        assert.equal(execLocked.isError, true);
        assert.equal(execLocked.error?.code, 'SANDBOX_UNAVAILABLE');
    }
    finally {
        repo.close();
    }
});
test('session key auto-generation, 0600 permissions, reuse, and env override', () => {
    const dir = makeTempDir('dsh-mu-key-');
    try {
        // 1. First call auto-generates 64-char hex key with 0600 mode
        const first = ensureSessionKey(dir);
        assert.equal(first.source, 'generated');
        assert.match(first.key, /^[0-9a-f]{64}$/);
        const expectedPath = path.join(dir, 'secrets', 'session.key');
        assert.equal(first.path, expectedPath);
        assert.equal(fs.statSync(expectedPath).mode & 0o777, 0o600);
        assert.equal(fs.statSync(path.dirname(expectedPath)).mode & 0o777, 0o700);
        // 2. Second call reuses the exact same persisted key
        const second = ensureSessionKey(dir);
        assert.equal(second.source, 'file');
        assert.equal(second.key, first.key);
        // 3. Explicit env override takes precedence without clobbering disk key
        const overridden = ensureSessionKey(dir, 'explicit-env-secret-key-12345');
        assert.equal(overridden.source, 'env');
        assert.equal(overridden.key, 'explicit-env-secret-key-12345');
        assert.equal(fs.readFileSync(expectedPath, 'utf8').trim(), first.key);
    }
    finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('user directory isolation, strict userId validation, path traversal and symlink blocking', () => {
    const dir = makeTempDir('dsh-mu-dirs-');
    const usersDir = path.join(dir, 'users');
    const outsideFile = path.join(dir, 'secret.txt');
    const outsideDir = path.join(dir, 'outside');
    fs.writeFileSync(outsideFile, 'TOP_SECRET', 'utf8');
    fs.mkdirSync(outsideDir, { recursive: true });
    try {
        // 1. Strict userId validation
        for (const badId of ['..', 'a/b', 'a\\b', 'ab', 'a'.repeat(33), 'bad user', 'u_1..2', 'u_1\0x']) {
            assert.throws(() => validateUserId(badId), `expected bad userId rejected: ${badId}`);
        }
        assert.equal(validateUserId('u_alice-01'), 'u_alice-01');
        // 2. ensureUserDirectories creates workspace/uploads/tmp with 0700 and lazy venv/
        const dirs = ensureUserDirectories(usersDir, 'u_alice');
        assert.equal(fs.existsSync(dirs.workspaceDir), true);
        assert.equal(fs.existsSync(dirs.uploadsDir), true);
        assert.equal(fs.existsSync(dirs.tmpDir), true);
        assert.equal(fs.existsSync(dirs.venvDir), false, 'venv should be created lazily');
        assert.equal(fs.statSync(dirs.workspaceDir).mode & 0o777, 0o700);
        assert.equal(fs.statSync(dirs.tmpDir).mode & 0o777, 0o700);
        // 3. Valid relative paths resolve safely inside workspace
        const safeNew = resolveSafeUserPath(usersDir, 'u_alice', 'notes/todo.md');
        const wsReal = fs.realpathSync(dirs.workspaceDir);
        assert.equal(safeNew, path.join(wsReal, 'notes', 'todo.md'));
        // 4. Block ../ traversal, absolute paths, and NUL bytes
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', '../tmp/x'));
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', 'a/../../secret.txt'));
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', outsideFile));
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', 'foo\0bar'));
        // 5. Block symlink file pointing outside workspace
        const badFileLink = path.join(dirs.workspaceDir, 'leak.txt');
        fs.symlinkSync(outsideFile, badFileLink);
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', 'leak.txt'));
        // 6. Block symlink directory pointing outside (both existing and non-existent target inside)
        const badDirLink = path.join(dirs.workspaceDir, 'escape_dir');
        fs.symlinkSync(outsideDir, badDirLink);
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', 'escape_dir/new_file.txt'));
        // 7. Block dangling symlink
        const danglingLink = path.join(dirs.workspaceDir, 'dangling');
        fs.symlinkSync(path.join(dir, 'does_not_exist'), danglingLink);
        assert.throws(() => resolveSafeUserPath(usersDir, 'u_alice', 'dangling/child.txt'));
        // 8. Explicit venv lookup lazily creates venv/
        const venvPath = resolveSafeUserPath(usersDir, 'u_alice', 'bin/python', 'venv');
        assert.equal(fs.existsSync(dirs.venvDir), true);
        assert.ok(venvPath.startsWith(fs.realpathSync(dirs.venvDir) + path.sep));
    }
    finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('first-run setup wizard initializes admin once and blocks replay', async () => {
    const dir = makeTempDir('dsh-mu-setup-');
    const config = resolveConfig({
        dataDir: dir,
        cookieSecure: 'false',
        sandboxEnabled: false,
    });
    const repo = new MultiuserRepository(config.dbPath);
    const setupManager = new FirstRunSetupManager(repo);
    const rateLimiter = new LoginRateLimiter();
    const registry = new ActiveSessionRegistry();
    const sessionKey = ensureSessionKey(config.dataDir).key;
    const middleware = createHttpMiddleware({
        config,
        repo,
        rateLimiter,
        registry,
        sessionKey,
        setupManager,
        protocol: () => 'http:',
    });
    const server = http.createServer((req, res) => {
        void middleware(req, res, async () => {
            res.writeHead(200);
            res.end('OK');
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const base = `http://127.0.0.1:${addr.port}`;
    try {
        // 1. Starts uninitialized with an 8-char setupCode in memory
        const code = setupManager.getSetupCode();
        assert.ok(code && code.length === 8);
        const statusBefore = await fetch(`${base}/api/setup/status`);
        assert.equal(statusBefore.status, 200);
        assert.deepEqual(await statusBefore.json(), { initialized: false });
        // 2. Unauthenticated root and /auth/login redirect to /setup
        const rootRes = await fetch(`${base}/`, { redirect: 'manual' });
        assert.equal(rootRes.status, 302);
        assert.equal(rootRes.headers.get('location'), '/setup');
        const loginRedirect = await fetch(`${base}/auth/login`, { redirect: 'manual' });
        assert.equal(loginRedirect.status, 302);
        assert.equal(loginRedirect.headers.get('location'), '/setup');
        // 3. Wrong setupCode returns 403
        const badCodeRes = await fetch(`${base}/api/setup/init`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ setupCode: 'WRONGCOD', username: 'rootadmin', password: 'StrongPassword123!' }),
        });
        assert.equal(badCodeRes.status, 403);
        // 4. Valid code + weak password returns 400 (code still valid)
        const weakPwRes = await fetch(`${base}/api/setup/init`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ setupCode: code, username: 'rootadmin', password: 'short' }),
        });
        assert.equal(weakPwRes.status, 400);
        // 5. Valid setup creates admin, initializes user dirs, issues cookie, destroys code
        const okRes = await fetch(`${base}/api/setup/init`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ setupCode: code, username: 'rootadmin', password: 'StrongPassword123!' }),
        });
        assert.equal(okRes.status, 201);
        const setCookie = okRes.headers.get('set-cookie') ?? '';
        assert.match(setCookie, /dsh_session=/);
        assert.equal(setupManager.getSetupCode(), null, 'setupCode MUST be wiped from memory');
        assert.equal(fs.existsSync(path.join(config.usersDir, 'u_admin', 'workspace')), true);
        assert.equal(fs.existsSync(path.join(config.usersDir, 'u_admin', 'tmp')), true);
        // 6. Status is now initialized and replay returns 403
        const statusAfter = await fetch(`${base}/api/setup/status`);
        assert.deepEqual(await statusAfter.json(), { initialized: true });
        const replayRes = await fetch(`${base}/api/setup/init`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ setupCode: code, username: 'eviladmin', password: 'EvilPassword123!' }),
        });
        assert.equal(replayRes.status, 403);
        // 7. Issued session cookie works on /auth/me (proving HMAC sessionKey wiring)
        const adminCookie = `dsh_session=${parseCookie(setCookie.split(';')[0], 'dsh_session')}`;
        const meRes = await fetch(`${base}/auth/me`, { headers: { Cookie: adminCookie } });
        assert.equal(meRes.status, 200);
    }
    finally {
        server.close();
        repo.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
//# sourceMappingURL=multiuser.test.js.map