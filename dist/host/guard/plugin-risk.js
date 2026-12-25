import { humanizePluginId, resolveLocalizedText, stripIncludePrefix } from '../../shared/localize.js';
import { lookupBuiltinPluginMeta } from './builtin-plugin-catalog.js';
/**
 * Plugins hard-blocked from EVER being granted to regular users (enforced both
 * in Admin UI and server-side on `PUT /admin/api/users/:id/plugins`).
 */
export const HARD_BLOCKED_PLUGINS = new Set([
    'plugin-manager',
    'tool-plugin-manager',
    'plugin-market',
    'tool-plugin-market',
    'config-editor',
    'settings',
    'settings-controller',
    'credentials',
    'multiuser-auth',
    'dsh-plugin-multiuser',
    'authentication-token',
    'directory-picker',
    'open-in-app',
    'terminal-controller',
    'cordis-host-runner',
    'cordis-client-runner',
    'tool-cordis',
    'tool-schedule',
    'persistent-bash',
    'persistent-pwsh',
    'builtin-browser',
    'cua',
    'desktop-host',
    'mcp-manager',
    'mcp-config',
]);
/** High-risk admin-only control-plane or host-bypass plugin patterns. */
const ADMIN_ONLY_PATTERNS = [
    /^(plugin-manager|tool-plugin-manager|plugin-market|tool-plugin-market)$/i,
    /^(config-editor|credentials|directory-picker|open-in-app|terminal-controller)$/i,
    /^(tool-cordis|cordis-host-runner|cordis-client-runner)$/i,
    /^(tool-schedule|persistent-bash|persistent-pwsh)$/i,
    /^builtin-browser$/i,
    /(^|-)cua($|-)/i,
    /desktop-host/i,
    /mcp-(manager|config|servers?)/i,
    /child_process/i,
    /dsh-plugin-multiuser/i,
    /dsh-host-authentication-token/i,
];
/** Official internal DSH runtime / framework / UI plumbing modules. */
const SYSTEM_CORE_PATTERNS = [
    /^ui-/,
    /^client-/,
    /^cordis-/,
    /^typert/,
    /^session(?!-control)/,
    /^storage/,
    /^llm($|-)/,
    /^preset-/,
    /^persona$/,
    /^preset$/,
    /^compaction/,
    /^spill-/,
    /^timeout-/,
    /^sandbox/,
    /^bash-sandbox/,
    /^pwsh-sandbox/,
    /^fs-sandbox/,
    /^fs-observation/,
    /^working-directory/,
    /^attachment-/,
    /^subagent-(spawn|fork|model)/,
    /^tool-registry-/,
    /^tool-result-pruner/,
    /^image-offload/,
    /^repeat-tool-reminder/,
    /^goal-round-driver/,
    /^command-/,
    /^commands$/,
    /^workflow-ptc$/,
    /^ptc-runtime$/,
    /^token-meter$/,
    /^plan-mode$/,
    /^system-prompt$/,
    /^agent$/,
    /^agent-/,
    /^approval$/,
    /^permission/,
    /^shell-env$/,
    /^subprocess$/,
    /^timer$/,
    /^hmr$/,
    /^otel$/,
    /^web$/,
    /^web-startup$/,
    /^web-runtime$/,
    /^webserver$/,
    /^connection$/,
    /^modules$/,
    /^script-realm/,
    /^file-upload$/,
    /^file-reference-local$/,
    /^api-remotes$/,
    /^remote-access$/,
    /^remote-connection$/,
    /^locale$/,
    /^shortcuts$/,
    /^resources$/,
    /^entry-customization$/,
    /^product-analytics$/,
    /^desktop-product-telemetry$/,
    /^message-feedback$/,
    /^shared-texture$/,
    /^workspace$/,
    /^workspace-controller$/,
    /^workspace-files$/,
    /^job-controller$/,
    /^jobs$/,
    /^plugin-inventory$/,
    /^plugin-package-inventory/,
    /^plugin-recommendations$/,
    /^deepseek-account$/,
    /^deepseek-auth$/,
    /^deepseek-llm-/,
    /^authorization$/,
    /^cli-account$/,
    /^harness-dev-context$/,
    /^skill$/,
    /^skill-filesystem$/,
    /-skills$/,
    /^upstream-skills$/,
    /^goal$/,
    /^subagent$/,
    /^pty$/,
    /^terminal-bash$/,
    /^time-context$/,
    /^http-proxy$/,
    /^logger$/,
    /^logging$/,
];
/** Explicit MCP third-party extension pattern. */
const THIRD_PARTY_MCP_PATTERN = /mcp/i;
/** Explicit web search / fetch / network retrieval patterns (strict, never a catch-all). */
const NETWORK_WEB_PATTERNS = [
    /^tool-web$/i,
    /^web-(search|fetch|deepseek)/i,
    /\b(web[-_]?search|web[-_]?fetch|crawler|rag|knowledge[-_]?base)\b/i,
];
export const PLUGIN_GRANT_PRESETS = Object.freeze({
    minimal: ['tool-todo', 'tool-goal', 'tool-ask-user', 'user-questions'],
    'sandbox-dev': [
        'tool-todo',
        'tool-goal',
        'tool-ask-user',
        'user-questions',
        'tool-skill',
        'tool-bash',
        'tool-fs',
        'tool-fs-search',
        'tool-jobs',
    ],
    'sandbox-full': [
        'tool-todo',
        'tool-goal',
        'tool-ask-user',
        'user-questions',
        'tool-skill',
        'tool-bash',
        'tool-fs',
        'tool-fs-search',
        'tool-jobs',
        'tool-web',
        'tool-document',
        'office-kit',
        'skill-office',
    ],
});
/**
 * Compute exact grantable business plugin IDs for a quick preset from the live catalog.
 * Falls back to static `PLUGIN_GRANT_PRESETS[preset]` if the catalog has no matching entries.
 */
export function resolvePresetPluginIds(preset, catalog) {
    if (!catalog || catalog.length === 0) {
        return [...(PLUGIN_GRANT_PRESETS[preset] ?? [])];
    }
    const allowedGroups = new Set(['basic_chat']);
    if (preset === 'sandbox-dev' || preset === 'sandbox-full') {
        allowedGroups.add('sandbox_exec');
    }
    if (preset === 'sandbox-full') {
        allowedGroups.add('network_web');
    }
    const matched = catalog
        .filter((p) => p.layer === 'business' && p.grantable && p.group && allowedGroups.has(p.group))
        .map((p) => p.id);
    if (matched.length > 0) {
        return Array.from(new Set(matched));
    }
    return [...(PLUGIN_GRANT_PRESETS[preset] ?? [])];
}
export function normalizePluginId(pluginId) {
    return stripIncludePrefix(pluginId);
}
function isOfficialCoreModule(moduleName) {
    return moduleName === '' || moduleName.startsWith('@deepseek-ai/') || moduleName.startsWith('cordis');
}
export function isHardBlockedPlugin(pluginId) {
    const raw = pluginId.trim();
    const norm = normalizePluginId(raw);
    if (HARD_BLOCKED_PLUGINS.has(raw) || HARD_BLOCKED_PLUGINS.has(norm))
        return true;
    return ADMIN_ONLY_PATTERNS.some((re) => re.test(raw) || re.test(norm));
}
function mergeTools(a, b) {
    const set = new Set();
    for (const item of a ?? []) {
        if (typeof item === 'string' && item.trim())
            set.add(item.trim());
    }
    for (const item of b ?? []) {
        if (typeof item === 'string' && item.trim())
            set.add(item.trim());
    }
    return [...set];
}
/**
 * Classify a plugin entry into the strict 3-layer architecture:
 * 1. `admin_only` (`riskLevel: 'forbidden'`, `grantable: false`)
 * 2. Curated `business` plugin from `builtin-plugin-catalog`
 * 3. `system_core` (ALL `include:*` entries + official DSH internal runtime modules)
 * 4. Explicit `third_party_mcp` (`riskLevel: 'unverified'`)
 * 5. Explicit `network_web` (`riskLevel: 'network'`)
 * 6. Fallback `business` / `unclassified` (`riskLevel: 'unverified'` — NEVER `safe` or `network_web`!)
 */
export function classifyPluginRisk(plugin, explicitDangerous = []) {
    const rawId = plugin.id.trim();
    const normId = normalizePluginId(rawId);
    const mod = (plugin.moduleName ?? '').trim();
    const isIncludeEntry = /^include:/i.test(rawId);
    const fallbackName = humanizePluginId(rawId) || normId || rawId;
    const resolvedName = resolveLocalizedText(plugin.title ?? plugin.name, fallbackName);
    const resolvedDesc = resolveLocalizedText(plugin.description, '');
    const runtimeTools = mergeTools(plugin.tools, undefined);
    // 1. Admin-only / hard-blocked control plane or host-bypass modules
    const isExplicitDanger = explicitDangerous.includes(rawId) ||
        explicitDangerous.includes(normId) ||
        (resolvedName ? explicitDangerous.includes(resolvedName) : false);
    if (isExplicitDanger ||
        isHardBlockedPlugin(rawId) ||
        isHardBlockedPlugin(normId) ||
        (mod !== '' && (isHardBlockedPlugin(mod) || ADMIN_ONLY_PATTERNS.some((re) => re.test(mod))))) {
        return {
            id: rawId,
            name: resolvedName,
            moduleName: mod || undefined,
            description: resolvedDesc || '仅限管理员使用的系统控制面或高危宿主组件',
            enabled: plugin.enabled,
            layer: 'admin_only',
            riskLevel: 'forbidden',
            riskReason: '可能绕过沙箱或影响宿主机全局配置，普通成员禁止授权',
            capabilities: ['仅限管理员'],
            tools: runtimeTools,
            grantable: false,
        };
    }
    // 2. Curated built-in business plugin dictionary (checked BEFORE system_core so
    //    included business tools & known third-party plugins like `include:db-advisor` always appear in `business`)
    const builtin = lookupBuiltinPluginMeta(normId, mod);
    if (builtin) {
        return {
            id: rawId,
            name: builtin.name,
            moduleName: mod || undefined,
            description: builtin.description || resolvedDesc,
            enabled: plugin.enabled,
            layer: 'business',
            group: builtin.group,
            riskLevel: builtin.riskLevel,
            riskReason: builtin.riskLevel === 'network'
                ? '涉及外部网络请求或网页抓取，建议配合出口代理/内网黑名单防止 SSRF'
                : undefined,
            capabilities: [...builtin.capabilities],
            tools: mergeTools(builtin.tools, runtimeTools),
            grantable: true,
            recommended: builtin.recommended,
        };
    }
    // 3. Official DSH internal runtime / framework / UI plumbing modules.
    //    NOTE: User-installed third-party bundles mounted via `cordis-plugin-include` ALSO carry
    //    the `include:` entryId prefix (e.g. `include:db-advisor` with `moduleName: 'dsh-plugin-db-advisor'`),
    //    so `system_core` MUST require an official core module specifier!
    const isOfficialCore = isOfficialCoreModule(mod);
    if (isOfficialCore && (isIncludeEntry || SYSTEM_CORE_PATTERNS.some((re) => re.test(normId)))) {
        return {
            id: rawId,
            name: resolvedName,
            moduleName: mod || undefined,
            description: resolvedDesc || '宿主运行时自动托管的底层系统组件（无需普通用户授权）',
            enabled: plugin.enabled,
            layer: 'system_core',
            riskLevel: 'safe',
            capabilities: ['宿主托管'],
            tools: runtimeTools,
            grantable: false,
        };
    }
    // 5. Explicit third-party MCP extension
    if (THIRD_PARTY_MCP_PATTERN.test(normId) || THIRD_PARTY_MCP_PATTERN.test(mod)) {
        return {
            id: rawId,
            name: resolvedName,
            moduleName: mod || undefined,
            description: resolvedDesc || '外部 MCP 扩展插件，请核实来源与工具权限后再开启',
            enabled: plugin.enabled,
            layer: 'business',
            group: 'third_party_mcp',
            riskLevel: 'unverified',
            riskReason: '第三方 MCP 扩展可能调用外部进程或远程服务，请审核后按需授权',
            capabilities: ['外部扩展'],
            tools: runtimeTools,
            grantable: true,
        };
    }
    // 6. Explicit network / web search / fetch plugins
    if (NETWORK_WEB_PATTERNS.some((re) => re.test(normId) || re.test(mod))) {
        return {
            id: rawId,
            name: resolvedName,
            moduleName: mod || undefined,
            description: resolvedDesc || '联网检索或网页抓取插件，会发起外部 HTTP/HTTPS 请求',
            enabled: plugin.enabled,
            layer: 'business',
            group: 'network_web',
            riskLevel: 'network',
            riskReason: '涉及外部网络请求或网页抓取，建议配合出口代理/内网黑名单防止 SSRF',
            capabilities: ['发起联网'],
            tools: runtimeTools,
            grantable: true,
        };
    }
    // 7. Strict fallback: unclassified & unverified (NEVER default to `safe` or `network_web`!)
    return {
        id: rawId,
        name: resolvedName,
        moduleName: mod || undefined,
        description: resolvedDesc || '未在内置字典中登记的外部插件',
        enabled: plugin.enabled,
        layer: 'business',
        group: 'unclassified',
        riskLevel: 'unverified',
        riskReason: '未在内置白名单中登记的外部插件，默认不开启，请管理员审核后按需授权',
        capabilities: ['待审核'],
        tools: runtimeTools,
        grantable: true,
    };
}
//# sourceMappingURL=plugin-risk.js.map