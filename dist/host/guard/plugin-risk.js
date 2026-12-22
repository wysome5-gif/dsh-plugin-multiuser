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
]);
/** Safe base chat plugins recommended for every regular user. */
const BASE_PLUGIN_META = {
    'tool-todo': { label: '任务清单 (Todo)', desc: '对话内待办列表追踪，纯会话态，无宿主机访问', recommended: true },
    'tool-goal': { label: '目标追踪 (Goal)', desc: '长任务目标拆解与进度管理，纯会话态', recommended: true },
    'user-questions': { label: '互动追问 (Ask User)', desc: '模型在信息不足时向用户发起选择题/澄清确认', recommended: true },
    'tool-session-control': { label: '会话控制 (Session Control)', desc: '管理当前用户本人会话的状态与摘要' },
    'tool-skill': { label: '技能调用 (Skills)', desc: '加载并调用已授权的只读技能说明' },
    'tool-present': { label: '结果展示 (Present)', desc: '结构化展示图表与卡片内容' },
};
/** Container-sandboxed execution & file tools (only active when sandboxEnabled=true). */
const SANDBOX_PLUGIN_META = {
    'tool-bash': { label: '终端命令 (Bash)', desc: '在用户专属隔离容器内执行 Shell 命令（Phase 1 自动禁用）' },
    'tool-pwsh': { label: 'PowerShell', desc: '在容器沙箱内执行 PowerShell（Phase 1 自动禁用）' },
    'tool-fs': { label: '文件读写 (FS)', desc: '在容器 `/workspace` 内读写与编辑文件（Phase 1 自动禁用）' },
    'tool-fs-search': { label: '文件搜索 (Glob/Grep)', desc: '在容器 `/workspace` 内检索代码与文件（Phase 1 自动禁用）' },
    'tool-jobs': { label: '后台任务 (Jobs)', desc: '管理容器内的后台长时运行进程' },
    'tool-workflow': { label: '工作流执行 (Workflow)', desc: '在沙箱内编排多步骤工具调用' },
    'tool-subagent': { label: '子智能体 (Subagent)', desc: '派生受同等权限约束的子智能体协作' },
    'tool-subagent-fork': { label: '子智能体分叉', desc: '在当前会话上下文上分叉只读/受限子任务' },
    'tool-subagent-control': { label: '子智能体控制', desc: '查看与终止本人会话派生的子智能体' },
    'tool-agent-team': { label: '智能体协作组', desc: '多智能体协作编排工具' },
    'tool-document': { label: '文档处理 (Document)', desc: '在工作区内解析与生成常见文档' },
    'office-kit': { label: '办公套件 (Office Kit)', desc: '处理 Word/Excel/PPT/PDF 等办公文件' },
    'skill-office': { label: '办公文档技能', desc: '内置办公文档处理提示与规范' },
    'workspace-dependencies': { label: '工作区依赖分析', desc: '检查当前沙箱工作区依赖' },
};
/** High-risk local plugins that touch host processes/browser/cron/MCP. */
const DANGEROUS_PLUGIN_PATTERNS = [
    /mcp/i,
    /child_process/i,
    /builtin-browser/i,
    /(^|-)cua($|-)/i,
    /(^|-)schedule($|-)/i,
    /open-in-app/i,
    /directory-picker/i,
    /terminal-controller/i,
    /plugin-manager/i,
    /plugin-market/i,
    /desktop-host/i,
];
/** Pure HTTP / network plugins running on Host. */
const HTTP_PLUGIN_PATTERNS = [
    /^tool-web$/,
    /^web-search/,
    /^web-fetch/,
    /^web-deepseek/,
    /knowledge/i,
    /rag/i,
    /http/i,
];
/** Internal framework / UI plumbing entries that admins normally don't grant manually. */
const SYSTEM_INTERNAL_PATTERNS = [
    /^ui-/,
    /^client-/,
    /^cordis-/,
    /^typert/,
    /^session-(?!control)/,
    /^storage/,
    /^llm-/,
    /^preset-/,
    /^compaction-/,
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
    /^permission$/,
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
    /^session-controller$/,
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
    /^upstream-skills$/,
    /^goal$/,
    /^subagent$/,
];
export const PLUGIN_GRANT_PRESETS = Object.freeze({
    minimal: ['tool-todo', 'tool-goal', 'user-questions'],
    'sandbox-dev': ['tool-todo', 'tool-goal', 'user-questions', 'tool-skill', 'tool-bash', 'tool-fs', 'tool-fs-search', 'tool-jobs'],
    'sandbox-full': [
        'tool-todo',
        'tool-goal',
        'user-questions',
        'tool-skill',
        'tool-bash',
        'tool-fs',
        'tool-fs-search',
        'tool-jobs',
        'tool-web',
        'office-kit',
        'skill-office',
    ],
});
export function isHardBlockedPlugin(pluginId) {
    const id = pluginId.trim();
    if (HARD_BLOCKED_PLUGINS.has(id))
        return true;
    if (/^(plugin-manager|tool-plugin-manager|plugin-market|tool-plugin-market|credentials|config-editor|directory-picker)$/i.test(id)) {
        return true;
    }
    return false;
}
export function classifyPluginRisk(plugin, explicitDangerous = []) {
    const id = plugin.id.trim();
    const mod = plugin.moduleName ?? '';
    // 1. Hard-blocked system/control-plane plugins
    if (isHardBlockedPlugin(id) || isHardBlockedPlugin(mod)) {
        return {
            ...plugin,
            category: 'dangerous',
            riskLevel: 'blocked',
            riskReason: '系统控制面核心组件，硬编码禁止向普通用户开放',
            grantable: false,
        };
    }
    // 2. Known safe base chat plugins
    const baseMeta = BASE_PLUGIN_META[id];
    if (baseMeta) {
        return {
            ...plugin,
            name: baseMeta.label,
            description: baseMeta.desc,
            category: 'base',
            riskLevel: 'safe',
            grantable: true,
            recommended: baseMeta.recommended,
        };
    }
    // 3. Known sandboxed execution/file plugins
    const sbxMeta = SANDBOX_PLUGIN_META[id];
    if (sbxMeta) {
        return {
            ...plugin,
            name: sbxMeta.label,
            description: sbxMeta.desc,
            category: 'sandbox',
            riskLevel: 'sandbox',
            riskReason: '依赖 Per-User 容器沙箱隔离执行；未开启沙箱时会被自动禁用',
            grantable: true,
        };
    }
    // 4. High-risk local plugins (MCP, browser, CUA, cron, host process)
    if (explicitDangerous.includes(id) ||
        explicitDangerous.includes(plugin.name) ||
        DANGEROUS_PLUGIN_PATTERNS.some((re) => re.test(id) || re.test(plugin.name) || re.test(mod))) {
        return {
            ...plugin,
            category: 'dangerous',
            riskLevel: 'dangerous-local',
            riskReason: '可能直接调用宿主机进程、浏览器或本地 MCP，极不建议授权给普通用户',
            grantable: true,
        };
    }
    // 5. Pure HTTP / web search plugins
    if (HTTP_PLUGIN_PATTERNS.some((re) => re.test(id) || re.test(plugin.name) || re.test(mod))) {
        return {
            ...plugin,
            category: 'extension',
            riskLevel: 'http',
            riskReason: '运行于 Host 的网络/检索类插件，建议配合内网黑名单代理使用',
            grantable: true,
        };
    }
    // 6. Internal DSH framework / UI plumbing (hidden by default in Admin UI)
    const isOfficialCore = mod.startsWith('@deepseek-ai/') || mod === '';
    if (isOfficialCore && SYSTEM_INTERNAL_PATTERNS.some((re) => re.test(id))) {
        return {
            ...plugin,
            category: 'system-internal',
            riskLevel: 'safe',
            description: plugin.description ?? 'DSH 框架底层或界面组件（一般无需单独授权）',
            grantable: false,
        };
    }
    // 7. Third-party / marketplace / custom user plugins
    const category = 'extension';
    const riskLevel = 'safe';
    return {
        ...plugin,
        category,
        riskLevel,
        grantable: true,
    };
}
//# sourceMappingURL=plugin-risk.js.map