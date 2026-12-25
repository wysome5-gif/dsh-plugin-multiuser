import { humanizePluginId, resolveLocalizedText } from '../../shared/localize.js';
async function apiJson(url, init) {
    const res = await fetch(url, {
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
        ...init,
    });
    const data = (await res.json().catch(() => ({})));
    if (!res.ok) {
        throw new Error(data.error ?? `HTTP ${res.status}`);
    }
    return data;
}
function el(tag, styles, text) {
    const node = document.createElement(tag);
    if (styles)
        node.style.cssText = styles;
    if (text !== undefined)
        node.textContent = text;
    return node;
}
function makeBtn(label, variant = 'default') {
    const bg = variant === 'primary' ? '#2563eb' : variant === 'danger' ? '#dc2626' : '#f1f5f9';
    const fg = variant === 'default' ? '#0f172a' : '#fff';
    return el('button', `padding:6px 12px;border-radius:7px;border:none;background:${bg};color:${fg};font-size:12px;font-weight:500;cursor:pointer;white-space:nowrap;`, label);
}
/**
 * Full 4-tab Admin Management Panel:
 * 1. 用户管理 (CRUD / 禁用 / 重置密码 / 配额 / 强制下线 / 重置沙箱)
 * 2. 插件授权 (自动标红高危本地插件)
 * 3. 模型授权 (勾选授权 + 设置默认模型)
 * 4. 用量与审计 (每日 Token 排行 + 越权拦截日志)
 */
export function openAdminPanel() {
    const prev = document.getElementById('dsh-mu-admin-modal');
    if (prev)
        prev.remove();
    let activeTab = 'users';
    let users = [];
    let plugins = [];
    let models = [];
    let selectedUserId = '';
    const overlay = el('div', 'position:fixed;inset:0;z-index:2147482900;background:rgba(15,23,42,.6);display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;');
    overlay.id = 'dsh-mu-admin-modal';
    const shell = el('div', 'width:100%;max-width:1020px;height:82vh;background:#fff;color:#0f172a;border-radius:16px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 24px 60px rgba(15,23,42,.3);');
    // Header
    const header = el('div', 'display:flex;align-items:center;justify-content:space-between;padding:16px 22px;border-bottom:1px solid #e2e8f0;');
    const title = el('h2', 'margin:0;font-size:17px;font-weight:600;', '用户与权限管理 (DSH Multi-User)');
    const closeBtn = makeBtn('关闭', 'default');
    closeBtn.addEventListener('click', () => overlay.remove());
    header.append(title, closeBtn);
    // Tabs
    const tabsBar = el('div', 'display:flex;gap:6px;padding:10px 22px;background:#f8fafc;border-bottom:1px solid #e2e8f0;');
    const tabDefs = [
        { id: 'users', label: '用户管理' },
        { id: 'plugins', label: '插件授权' },
        { id: 'models', label: '模型授权' },
        { id: 'audit', label: '用量与审计' },
    ];
    const tabButtons = new Map();
    const statusBar = el('div', 'display:none;padding:8px 22px;font-size:12px;background:#eff6ff;color:#1d4ed8;');
    const content = el('div', 'flex:1;overflow:auto;padding:20px 22px;');
    const notify = (msg, isError = false) => {
        statusBar.style.display = 'block';
        statusBar.style.background = isError ? '#fef2f2' : '#ecfdf5';
        statusBar.style.color = isError ? '#b91c1c' : '#047857';
        statusBar.textContent = msg;
        window.setTimeout(() => {
            statusBar.style.display = 'none';
        }, 3500);
    };
    const refreshTabsUi = () => {
        for (const [id, btn] of tabButtons) {
            btn.style.background = id === activeTab ? '#2563eb' : 'transparent';
            btn.style.color = id === activeTab ? '#fff' : '#475569';
        }
    };
    const loadUsers = async () => {
        const res = await apiJson('/admin/api/users');
        users = res.users;
        if (!selectedUserId || !users.some((u) => u.id === selectedUserId)) {
            selectedUserId = users.find((u) => u.role === 'user')?.id ?? users[0]?.id ?? '';
        }
    };
    const renderUserPicker = (onChange) => {
        const row = el('div', 'display:flex;align-items:center;gap:10px;margin-bottom:16px;');
        row.appendChild(el('span', 'font-size:13px;font-weight:500;', '选择用户：'));
        const select = el('select', 'padding:6px 10px;border-radius:8px;border:1px solid #cbd5e1;font-size:13px;');
        for (const u of users) {
            const opt = el('option', '', `${u.username} (${u.role === 'admin' ? '管理员' : '普通用户'})`);
            opt.value = u.id;
            opt.selected = u.id === selectedUserId;
            select.appendChild(opt);
        }
        select.addEventListener('change', () => {
            selectedUserId = select.value;
            onChange(selectedUserId);
        });
        row.appendChild(select);
        return row;
    };
    const renderUsersTab = async () => {
        await loadUsers();
        content.replaceChildren();
        // Create user form
        const formBox = el('form', 'display:flex;flex-direction:column;gap:10px;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:16px;');
        const fieldsRow = el('div', 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;');
        const inUser = el('input', 'padding:6px 10px;border-radius:7px;border:1px solid #cbd5e1;font-size:13px;width:140px;');
        inUser.placeholder = '用户名';
        inUser.required = true;
        const inPass = el('input', 'padding:6px 10px;border-radius:7px;border:1px solid #cbd5e1;font-size:13px;width:160px;');
        inPass.type = 'password';
        inPass.placeholder = '初始密码 (>=8位)';
        inPass.required = true;
        const inRole = el('select', 'padding:6px 10px;border-radius:7px;border:1px solid #cbd5e1;font-size:13px;');
        inRole.append(new Option('普通用户', 'user'), new Option('管理员', 'admin'));
        const inQuota = el('input', 'padding:6px 10px;border-radius:7px;border:1px solid #cbd5e1;font-size:13px;width:130px;');
        inQuota.type = 'number';
        inQuota.min = '0';
        inQuota.placeholder = '日配额 (0不限)';
        const createBtn = makeBtn('+ 新增用户', 'primary');
        createBtn.type = 'submit';
        fieldsRow.append(inUser, inPass, inRole, inQuota, createBtn);
        // Pre-selected default base plugins for new regular users
        const defaultPluginDefs = [
            { id: 'tool-todo', label: '任务清单 (tool-todo)' },
            { id: 'tool-goal', label: '目标追踪 (tool-goal)' },
            { id: 'user-questions', label: '互动追问 (user-questions)' },
        ];
        const defaultsRow = el('div', 'display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12px;color:#334155;');
        defaultsRow.appendChild(el('span', 'font-weight:500;', '默认分配基础插件：'));
        const defaultPluginChecks = new Map();
        for (const def of defaultPluginDefs) {
            const lbl = el('label', 'display:inline-flex;align-items:center;gap:4px;cursor:pointer;');
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = true;
            defaultPluginChecks.set(def.id, cb);
            lbl.append(cb, el('span', '', def.label));
            defaultsRow.appendChild(lbl);
        }
        inRole.addEventListener('change', () => {
            defaultsRow.style.display = inRole.value === 'user' ? 'flex' : 'none';
        });
        formBox.append(fieldsRow, defaultsRow);
        formBox.addEventListener('submit', async (ev) => {
            ev.preventDefault();
            try {
                const defaultPlugins = inRole.value === 'user'
                    ? [...defaultPluginChecks.entries()].filter(([, cb]) => cb.checked).map(([id]) => id)
                    : undefined;
                await apiJson('/admin/api/users', {
                    method: 'POST',
                    body: JSON.stringify({
                        username: inUser.value.trim(),
                        password: inPass.value,
                        role: inRole.value,
                        dailyTokenLimit: Number.parseInt(inQuota.value || '0', 10) || 0,
                        defaultPlugins,
                    }),
                });
                notify(inRole.value === 'user'
                    ? '用户已创建并分配基础插件（请继续在「模型授权」中分配至少一个模型）'
                    : '管理员账号已创建');
                await renderUsersTab();
            }
            catch (e) {
                notify(e.message, true);
            }
        });
        content.appendChild(formBox);
        const table = el('table', 'width:100%;border-collapse:collapse;font-size:13px;');
        const thead = el('thead');
        const hr = el('tr', 'background:#f8fafc;text-align:left;');
        for (const h of ['用户名', '角色', '状态', '已授权', '今日 Token', '沙箱状态', '操作']) {
            hr.appendChild(el('th', 'padding:9px 10px;border-bottom:1px solid #e2e8f0;font-weight:600;', h));
        }
        thead.appendChild(hr);
        const tbody = el('tbody');
        for (const u of users) {
            const tr = el('tr', 'border-bottom:1px solid #f1f5f9;');
            tr.appendChild(el('td', 'padding:9px 10px;font-weight:500;', u.username));
            tr.appendChild(el('td', 'padding:9px 10px;', u.role === 'admin' ? '管理员' : '普通用户'));
            tr.appendChild(el('td', 'padding:9px 10px;', u.status === 'active' ? '正常' : '已禁用'));
            const grantSummary = u.role === 'admin'
                ? '全部'
                : `插件 ${u.pluginGrants.length} · 模型 ${u.modelGrants.length}${u.modelGrants.length === 0 ? ' ⚠' : ''}`;
            tr.appendChild(el('td', `padding:9px 10px;font-size:12px;color:${u.role === 'user' && u.modelGrants.length === 0 ? '#d97706' : '#475569'};`, grantSummary));
            tr.appendChild(el('td', 'padding:9px 10px;', `${u.usageToday.totalTokens} / ${u.dailyTokenLimit === 0 ? '∞' : u.dailyTokenLimit}`));
            tr.appendChild(el('td', 'padding:9px 10px;color:#64748b;', u.sandbox?.state ?? '未启用'));
            const ops = el('td', 'padding:9px 10px;display:flex;gap:6px;flex-wrap:wrap;');
            const toggleBtn = makeBtn(u.status === 'active' ? '禁用' : '启用', 'default');
            toggleBtn.addEventListener('click', async () => {
                try {
                    await apiJson(`/admin/api/users/${u.id}`, {
                        method: 'PATCH',
                        body: JSON.stringify({ status: u.status === 'active' ? 'disabled' : 'active' }),
                    });
                    notify('账号状态已更新');
                    await renderUsersTab();
                }
                catch (e) {
                    notify(e.message, true);
                }
            });
            const kickBtn = makeBtn('踢下线', 'default');
            kickBtn.addEventListener('click', async () => {
                try {
                    await apiJson(`/admin/api/users/${u.id}/kick`, { method: 'POST' });
                    notify(`已强制下线 ${u.username}`);
                }
                catch (e) {
                    notify(e.message, true);
                }
            });
            const resetSbxBtn = makeBtn('重置沙箱', 'default');
            resetSbxBtn.addEventListener('click', async () => {
                if (!confirm(`确定销毁并重置 ${u.username} 的容器沙箱？（工作区文件将保留）`))
                    return;
                try {
                    await apiJson(`/admin/api/users/${u.id}/reset-sandbox`, {
                        method: 'POST',
                        body: JSON.stringify({ wipeWorkspace: false }),
                    });
                    notify(`已重置 ${u.username} 的容器沙箱`);
                    await renderUsersTab();
                }
                catch (e) {
                    notify(e.message, true);
                }
            });
            const deleteBtn = makeBtn('删除', 'danger');
            deleteBtn.addEventListener('click', async () => {
                if (!confirm(`确定永久删除用户 "${u.username}"？该用户的会话令牌、授权记录和沙箱容器将被立即清理（不能删除当前登录的管理员）。`)) {
                    return;
                }
                try {
                    await apiJson(`/admin/api/users/${u.id}`, { method: 'DELETE' });
                    notify(`已删除用户 ${u.username}`);
                    if (selectedUserId === u.id)
                        selectedUserId = '';
                    await renderUsersTab();
                }
                catch (e) {
                    notify(e.message, true);
                }
            });
            ops.append(toggleBtn, kickBtn, resetSbxBtn, deleteBtn);
            tr.appendChild(ops);
            tbody.appendChild(tr);
        }
        table.append(thead, tbody);
        content.appendChild(table);
    };
    const renderPluginsTab = async () => {
        await loadUsers();
        const res = await apiJson('/admin/api/catalog/plugins');
        plugins = res.plugins;
        content.replaceChildren();
        const targetUser = users.find((u) => u.id === selectedUserId);
        if (!targetUser) {
            content.appendChild(el('p', 'color:#64748b;font-size:13px;', '请先在「用户管理」中创建普通用户。'));
            return;
        }
        const safeText = (input, fallback = '') => resolveLocalizedText(input, fallback);
        const makeBadge = (text, bg, fg) => el('span', `font-size:11px;padding:2px 7px;border-radius:999px;background:${bg};color:${fg};font-weight:500;white-space:nowrap;`, text);
        // ---- 1. Admin Role Friendly View (never show "已授权 0 项" or unchecked list) ----
        if (targetUser.role === 'admin') {
            const topBar = el('div', 'display:flex;align-items:center;gap:10px;margin-bottom:18px;');
            const picker = renderUserPicker(() => { void renderPluginsTab(); });
            picker.style.marginBottom = '0';
            topBar.appendChild(picker);
            const adminCard = el('div', 'padding:24px;border-radius:12px;border:1px solid #bfdbfe;background:#eff6ff;display:flex;flex-direction:column;gap:10px;');
            adminCard.appendChild(el('div', 'font-size:16px;font-weight:600;color:#1e3a8a;', '管理员默认拥有全部业务与系统权限，无需单独配置授权'));
            adminCard.appendChild(el('div', 'font-size:13px;color:#334155;line-height:1.6;', `当前选中的用户「${targetUser.username}」为管理员角色（admin），自动具备所有业务插件、联网工具与宿主机管理权限。请切换至普通成员以配置插件与能力权限。`));
            const firstMember = users.find((u) => u.role === 'user');
            if (firstMember) {
                const jumpBtn = makeBtn(`切换至普通成员：${firstMember.username}`, 'primary');
                jumpBtn.style.alignSelf = 'flex-start';
                jumpBtn.addEventListener('click', () => {
                    selectedUserId = firstMember.id;
                    void renderPluginsTab();
                });
                adminCard.appendChild(jumpBtn);
            }
            content.append(topBar, adminCard);
            return;
        }
        // ---- 2. Separate plugins into strict 3 layers ----
        const businessPlugins = plugins.filter((p) => p.layer === 'business');
        const adminOnlyPlugins = plugins.filter((p) => p.layer === 'admin_only');
        const systemCorePlugins = plugins.filter((p) => p.layer === 'system_core');
        const unclassifiedPlugins = businessPlugins.filter((p) => p.group === 'unclassified');
        // Working copy of grants for this user (pluginId -> '*' | string[])
        const workingGrants = new Map();
        for (const g of targetUser.pluginGrants) {
            workingGrants.set(g.pluginId, g.allowedTools === '*' ? '*' : [...g.allowedTools]);
        }
        const groupDefs = [
            {
                id: 'basic_chat',
                title: '基础对话能力',
                desc: '待办清单、目标追踪、互动追问与只读技能调用（纯会话态）',
                badge: '低风险',
                badgeBg: '#dcfce7',
                badgeFg: '#166534',
            },
            {
                id: 'sandbox_exec',
                title: '沙箱文件与脚本执行',
                desc: '在用户隔离沙箱（Bubblewrap / Landlock）内读写文件、搜索代码、运行脚本',
                badge: '沙箱内隔离',
                badgeBg: '#dbeafe',
                badgeFg: '#1e40af',
            },
            {
                id: 'network_web',
                title: '联网检索与网页访问',
                desc: '公网搜索、网页抓取及外部在线文档查询',
                badge: '联网风险',
                badgeBg: '#fef3c7',
                badgeFg: '#92400e',
                warning: '提示：会发起外部 HTTP/HTTPS 请求，建议配合出口代理与内网黑名单防止 SSRF。',
            },
            {
                id: 'third_party_mcp',
                title: '第三方扩展与 MCP',
                desc: '经管理员确认后的外部 MCP 服务与第三方扩展插件',
                badge: '待确认',
                badgeBg: '#ffedd5',
                badgeFg: '#9a3412',
            },
        ];
        let searchQuery = '';
        let activeFilter = 'all';
        let advancedOpen = false;
        let dirty = false;
        const getGrantableInGroup = (group) => businessPlugins.filter((p) => p.group === group && p.grantable);
        const riskBadgeFor = (risk) => {
            if (risk === 'safe')
                return makeBadge('低风险', '#dcfce7', '#166534');
            if (risk === 'network')
                return makeBadge('联网风险', '#fef3c7', '#92400e');
            if (risk === 'forbidden')
                return makeBadge('高危禁授', '#fee2e2', '#991b1b');
            return makeBadge('待确认', '#ffedd5', '#9a3412');
        };
        const openSystemCoreModal = () => {
            const prevModal = document.getElementById('dsh-mu-syscore-modal');
            if (prevModal)
                prevModal.remove();
            const modalOverlay = el('div', 'position:fixed;inset:0;z-index:2147482950;background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center;padding:24px;');
            modalOverlay.id = 'dsh-mu-syscore-modal';
            const box = el('div', 'width:100%;max-width:760px;max-height:78vh;background:#fff;border-radius:14px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 20px 50px rgba(15,23,42,.3);');
            const head = el('div', 'display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid #e2e8f0;');
            head.appendChild(el('div', 'font-size:15px;font-weight:600;color:#0f172a;', `宿主自动托管的底层系统组件（只读，共 ${systemCorePlugins.length} 项）`));
            const xBtn = makeBtn('关闭', 'default');
            xBtn.addEventListener('click', () => modalOverlay.remove());
            head.appendChild(xBtn);
            const searchRow = el('div', 'padding:10px 18px;border-bottom:1px solid #f1f5f9;background:#f8fafc;');
            const sysSearch = el('input', 'width:100%;box-sizing:border-box;padding:7px 10px;border-radius:8px;border:1px solid #cbd5e1;font-size:13px;');
            sysSearch.placeholder = '按名称、ID 或模块名排查底层组件...';
            searchRow.appendChild(sysSearch);
            const body = el('div', 'flex:1;overflow:auto;padding:12px 18px;display:flex;flex-direction:column;gap:8px;');
            const renderSysRows = () => {
                body.replaceChildren();
                const q = sysSearch.value.trim().toLowerCase();
                const matched = systemCorePlugins.filter((p) => {
                    if (!q)
                        return true;
                    return `${p.id} ${p.name} ${p.moduleName ?? ''} ${p.description ?? ''}`.toLowerCase().includes(q);
                });
                if (matched.length === 0) {
                    body.appendChild(el('p', 'font-size:13px;color:#64748b;', '未找到匹配的底层系统组件。'));
                    return;
                }
                for (const p of matched) {
                    const r = el('div', 'display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 10px;border:1px solid #e2e8f0;border-radius:8px;background:#f8fafc;');
                    const l = el('div', 'min-width:0;flex:1;');
                    const titleLine = el('div', 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;font-weight:500;color:#0f172a;');
                    titleLine.appendChild(el('span', '', safeText(p.name, humanizePluginId(p.id) || p.id)));
                    titleLine.appendChild(el('code', 'font-size:11px;color:#64748b;background:#e2e8f0;padding:1px 5px;border-radius:4px;', p.id));
                    l.appendChild(titleLine);
                    const desc = safeText(p.description, p.moduleName ?? '');
                    if (desc) {
                        l.appendChild(el('div', 'font-size:11px;color:#64748b;margin-top:2px;', desc));
                    }
                    r.append(l, makeBadge(p.enabled === false ? '已禁用' : '宿主托管', '#e2e8f0', '#334155'));
                    body.appendChild(r);
                }
            };
            sysSearch.addEventListener('input', renderSysRows);
            renderSysRows();
            box.append(head, searchRow, body);
            modalOverlay.appendChild(box);
            modalOverlay.addEventListener('click', (ev) => {
                if (ev.target === modalOverlay)
                    modalOverlay.remove();
            });
            document.body.appendChild(modalOverlay);
        };
        // ---- Top Header ----
        const topBar = el('div', 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;');
        const leftTop = el('div', 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;');
        const picker = renderUserPicker(() => { void renderPluginsTab(); });
        picker.style.marginBottom = '0';
        const countBadge = el('span', 'font-size:12px;padding:3px 10px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-weight:600;');
        const dirtyBadge = el('span', 'display:none;font-size:12px;padding:3px 10px;border-radius:999px;background:#fef3c7;color:#b45309;font-weight:500;', '有未保存修改');
        leftTop.append(picker, countBadge, dirtyBadge);
        const clearBtn = makeBtn('清空授权', 'default');
        clearBtn.addEventListener('click', () => {
            workingGrants.clear();
            dirty = true;
            renderAll();
        });
        topBar.append(leftTop, clearBtn);
        // ---- Quick Preset Cards ----
        const presetRow = el('div', 'display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-bottom:16px;');
        const presetDefs = [
            { id: 'minimal', title: '纯对话基础包', desc: '仅开启基础对话能力，适合纯问答成员' },
            { id: 'sandbox-dev', title: '沙箱开发包', desc: '基础对话 + 沙箱文件与脚本执行' },
            { id: 'sandbox-full', title: '沙箱 + 联网办公', desc: '基础对话 + 沙箱执行 + 联网检索' },
        ];
        const applyPreset = async (preset, label) => {
            try {
                await apiJson(`/admin/api/users/${targetUser.id}/default-grants`, {
                    method: 'POST',
                    body: JSON.stringify({ preset }),
                });
                notify(`已应用「${label}」`);
                await renderPluginsTab();
            }
            catch (e) {
                notify(e.message, true);
            }
        };
        for (const def of presetDefs) {
            const pCard = el('button', 'text-align:left;padding:12px 14px;border-radius:10px;border:1px solid #cbd5e1;background:#f8fafc;cursor:pointer;display:flex;flex-direction:column;gap:4px;');
            pCard.type = 'button';
            pCard.append(el('span', 'font-size:13px;font-weight:600;color:#0f172a;', def.title), el('span', 'font-size:11px;color:#64748b;line-height:1.4;', def.desc));
            pCard.addEventListener('mouseenter', () => {
                pCard.style.borderColor = '#2563eb';
                pCard.style.background = '#eff6ff';
            });
            pCard.addEventListener('mouseleave', () => {
                pCard.style.borderColor = '#cbd5e1';
                pCard.style.background = '#f8fafc';
            });
            pCard.addEventListener('click', () => { void applyPreset(def.id, def.title); });
            presetRow.appendChild(pCard);
        }
        // ---- 4 Capability Switch Cards Container ----
        const capsGrid = el('div', 'display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-bottom:18px;');
        // ---- Collapsible Advanced Section ----
        const advToggleBtn = el('button', 'width:100%;text-align:left;padding:11px 14px;border-radius:10px;border:1px solid #cbd5e1;background:#f8fafc;color:#0f172a;font-size:13px;font-weight:600;cursor:pointer;display:flex;align-items:center;justify-content:space-between;');
        advToggleBtn.type = 'button';
        const advSection = el('div', 'display:none;flex-direction:column;gap:12px;margin-top:12px;padding-bottom:76px;');
        const advToolbar = el('div', 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;');
        const searchInput = el('input', 'padding:6px 11px;border-radius:8px;border:1px solid #cbd5e1;font-size:13px;width:270px;');
        searchInput.placeholder = '搜索中文名 / 插件 ID / 说明 / Tool...';
        const pillGroup = el('div', 'display:flex;flex-wrap:wrap;gap:6px;');
        const pillDefs = [
            { id: 'all', label: '全部业务插件' },
            { id: 'basic_chat', label: '基础对话' },
            { id: 'sandbox_exec', label: '沙箱执行' },
            { id: 'network_web', label: '联网访问' },
            { id: 'third_party_mcp', label: '第三方扩展' },
            { id: 'unclassified', label: `待审核 (${unclassifiedPlugins.length})` },
            { id: 'admin_only', label: `高危禁授 (${adminOnlyPlugins.length})` },
        ];
        const pillButtons = new Map();
        for (const def of pillDefs) {
            const b = el('button', 'padding:5px 11px;border-radius:999px;border:1px solid #cbd5e1;font-size:12px;cursor:pointer;', def.label);
            b.type = 'button';
            b.addEventListener('click', () => {
                activeFilter = def.id;
                renderAdvancedList();
            });
            pillButtons.set(def.id, b);
            pillGroup.appendChild(b);
        }
        advToolbar.append(pillGroup, searchInput);
        const listContainer = el('div', 'display:flex;flex-direction:column;gap:8px;');
        const sysCoreLinkWrap = el('div', 'padding-top:10px;border-top:1px dashed #cbd5e1;display:flex;justify-content:flex-start;');
        const sysCoreBtn = el('button', 'background:none;border:none;color:#64748b;font-size:12px;cursor:pointer;text-decoration:underline;padding:4px 0;', `查看宿主自动托管的底层系统组件 (${systemCorePlugins.length})`);
        sysCoreBtn.type = 'button';
        sysCoreBtn.addEventListener('click', openSystemCoreModal);
        sysCoreLinkWrap.appendChild(sysCoreBtn);
        advSection.append(advToolbar, listContainer, sysCoreLinkWrap);
        advToggleBtn.addEventListener('click', () => {
            advancedOpen = !advancedOpen;
            advSection.style.display = advancedOpen ? 'flex' : 'none';
            advToggleBtn.textContent = `${advancedOpen ? '▼' : '▶'} 高级：按具体插件微调（共 ${businessPlugins.length} 个业务插件）`;
            if (advancedOpen)
                renderAdvancedList();
        });
        // ---- Sticky Bottom Save Bar ----
        const stickyBar = el('div', 'position:sticky;bottom:0;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;background:rgba(255,255,255,.96);border-top:1px solid #e2e8f0;backdrop-filter:blur(6px);margin:14px -22px -20px;');
        const stickyInfo = el('span', 'font-size:12px;color:#475569;');
        const stickyActions = el('div', 'display:flex;gap:8px;');
        const resetLocalBtn = makeBtn('撤销修改', 'default');
        resetLocalBtn.addEventListener('click', () => { void renderPluginsTab(); });
        const saveBtn = makeBtn('保存插件授权', 'primary');
        saveBtn.addEventListener('click', async () => {
            const grants = [...workingGrants.entries()].map(([pluginId, allowedTools]) => ({
                pluginId,
                allowedTools,
            }));
            try {
                await apiJson(`/admin/api/users/${targetUser.id}/plugins`, {
                    method: 'PUT',
                    body: JSON.stringify({ grants }),
                });
                dirty = false;
                notify(`已保存 ${targetUser.username} 的 ${grants.length} 项插件授权`);
                await renderPluginsTab();
            }
            catch (e) {
                notify(e.message, true);
            }
        });
        stickyActions.append(resetLocalBtn, saveBtn);
        stickyBar.append(stickyInfo, stickyActions);
        const updateHeaderState = () => {
            countBadge.textContent = `已开启 ${workingGrants.size} 项业务插件`;
            dirtyBadge.style.display = dirty ? 'inline-block' : 'none';
            stickyInfo.textContent = `当前为 ${targetUser.username} 勾选了 ${workingGrants.size} 项插件${dirty ? '（未保存）' : ''}`;
            advToggleBtn.textContent = `${advancedOpen ? '▼' : '▶'} 高级：按具体插件微调（共 ${businessPlugins.length} 个业务插件）`;
            for (const [id, btn] of pillButtons) {
                btn.style.background = id === activeFilter ? '#2563eb' : '#fff';
                btn.style.color = id === activeFilter ? '#fff' : '#334155';
                btn.style.borderColor = id === activeFilter ? '#2563eb' : '#cbd5e1';
            }
        };
        const renderCapabilityCards = () => {
            capsGrid.replaceChildren();
            for (const def of groupDefs) {
                const items = getGrantableInGroup(def.id);
                const enabledCount = items.filter((p) => workingGrants.has(p.id)).length;
                const isAll = items.length > 0 && enabledCount === items.length;
                const isPartial = enabledCount > 0 && enabledCount < items.length;
                const borderColor = isAll ? '#60a5fa' : isPartial ? '#fbbf24' : '#e2e8f0';
                const bgColor = isAll ? '#f0f7ff' : isPartial ? '#fffbeb' : '#fff';
                const card = el('div', `padding:14px 16px;border-radius:12px;border:1px solid ${borderColor};background:${bgColor};display:flex;flex-direction:column;gap:8px;`);
                const headRow = el('div', 'display:flex;align-items:flex-start;justify-content:space-between;gap:10px;');
                const titleWrap = el('div', 'display:flex;flex-direction:column;gap:4px;flex:1;');
                const titleLine = el('div', 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;');
                titleLine.append(el('span', 'font-size:14px;font-weight:600;color:#0f172a;', def.title), makeBadge(def.badge, def.badgeBg, def.badgeFg));
                if (isPartial) {
                    titleLine.appendChild(makeBadge('部分开启', '#fef3c7', '#b45309'));
                }
                titleWrap.append(titleLine, el('div', 'font-size:12px;color:#475569;line-height:1.45;', def.desc));
                const switchLabel = el('label', `display:inline-flex;align-items:center;gap:6px;cursor:${items.length === 0 ? 'not-allowed' : 'pointer'};flex-shrink:0;font-size:12px;color:#334155;`);
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = isAll;
                cb.indeterminate = isPartial;
                cb.disabled = items.length === 0;
                cb.style.width = '16px';
                cb.style.height = '16px';
                cb.addEventListener('change', () => {
                    if (cb.checked) {
                        for (const item of items)
                            workingGrants.set(item.id, '*');
                    }
                    else {
                        for (const item of items)
                            workingGrants.delete(item.id);
                    }
                    dirty = true;
                    renderAll();
                });
                switchLabel.append(cb, el('span', 'font-variant-numeric:tabular-nums;font-weight:600;', `${enabledCount} / ${items.length}`));
                headRow.append(titleWrap, switchLabel);
                card.appendChild(headRow);
                if (def.warning) {
                    card.appendChild(el('div', 'font-size:11px;color:#92400e;background:#fef3c7;padding:5px 8px;border-radius:6px;line-height:1.4;', def.warning));
                }
                if (def.id === 'third_party_mcp' && unclassifiedPlugins.length > 0) {
                    const uncCount = unclassifiedPlugins.length;
                    const uncEnabled = unclassifiedPlugins.filter((p) => workingGrants.has(p.id)).length;
                    const noteBtn = el('button', 'text-align:left;font-size:11px;color:#9a3412;background:#ffedd5;border:1px solid #fdba74;padding:5px 8px;border-radius:6px;cursor:pointer;line-height:1.4;', `另有 ${uncCount} 个待审核外部插件（已开启 ${uncEnabled} 个，默认不随总开关开启，点击展开确认）`);
                    noteBtn.type = 'button';
                    noteBtn.addEventListener('click', () => {
                        advancedOpen = true;
                        activeFilter = 'unclassified';
                        advSection.style.display = 'flex';
                        renderAll();
                    });
                    card.appendChild(noteBtn);
                }
                capsGrid.appendChild(card);
            }
        };
        const renderAdvancedList = () => {
            updateHeaderState();
            listContainer.replaceChildren();
            const q = searchQuery.trim().toLowerCase();
            const sourcePool = activeFilter === 'admin_only'
                ? adminOnlyPlugins
                : activeFilter === 'all'
                    ? businessPlugins
                    : businessPlugins.filter((p) => p.group === activeFilter);
            const filtered = sourcePool.filter((p) => {
                if (!q)
                    return true;
                const toolsStr = (p.tools ?? []).join(' ');
                const hay = `${p.id} ${p.name} ${p.moduleName ?? ''} ${p.description ?? ''} ${p.riskReason ?? ''} ${toolsStr}`.toLowerCase();
                return hay.includes(q);
            });
            if (filtered.length === 0) {
                listContainer.appendChild(el('p', 'color:#64748b;font-size:13px;padding:12px 0;', '当前筛选条件下没有匹配的插件。'));
                return;
            }
            for (const p of filtered) {
                const isChecked = workingGrants.has(p.id);
                const isBlocked = !p.grantable || p.riskLevel === 'forbidden' || p.layer === 'admin_only';
                const border = p.riskLevel === 'forbidden'
                    ? '#fca5a5'
                    : p.riskLevel === 'unverified'
                        ? '#fdba74'
                        : isChecked
                            ? '#93c5fd'
                            : '#e2e8f0';
                const bg = p.riskLevel === 'forbidden'
                    ? '#fef2f2'
                    : isChecked
                        ? '#f0f7ff'
                        : '#fff';
                const card = el('div', `display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:10px 12px;border-radius:9px;border:1px solid ${border};background:${bg};opacity:${isBlocked ? '0.78' : '1'};`);
                const left = el('label', `display:flex;align-items:flex-start;gap:9px;flex:1;cursor:${isBlocked ? 'not-allowed' : 'pointer'};`);
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = isChecked;
                cb.disabled = isBlocked;
                cb.style.marginTop = '3px';
                cb.addEventListener('change', () => {
                    if (cb.checked && p.riskLevel === 'unverified') {
                        if (!confirm(`确认授权未验证插件「${safeText(p.name, humanizePluginId(p.id) || p.id)}」(${p.id}) 给 ${targetUser.username}？`)) {
                            cb.checked = false;
                            return;
                        }
                    }
                    if (cb.checked)
                        workingGrants.set(p.id, '*');
                    else
                        workingGrants.delete(p.id);
                    dirty = true;
                    renderAll();
                });
                const info = el('div', 'flex:1;min-width:0;');
                const titleRow = el('div', 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;font-weight:600;');
                titleRow.appendChild(el('span', '', safeText(p.name, humanizePluginId(p.id) || p.id)));
                titleRow.appendChild(el('code', 'font-size:11px;font-weight:400;color:#64748b;background:#f1f5f9;padding:1px 5px;border-radius:4px;', p.id));
                if (p.recommended)
                    titleRow.appendChild(makeBadge('推荐', '#dbeafe', '#1d4ed8'));
                titleRow.appendChild(riskBadgeFor(p.riskLevel));
                for (const cap of p.capabilities ?? []) {
                    titleRow.appendChild(makeBadge(cap, '#f1f5f9', '#475569'));
                }
                info.appendChild(titleRow);
                const descText = safeText(p.description, '');
                if (descText) {
                    info.appendChild(el('div', 'font-size:12px;color:#475569;margin-top:3px;line-height:1.4;', descText));
                }
                if (p.riskReason) {
                    info.appendChild(el('div', 'font-size:11px;color:#9a3412;margin-top:2px;line-height:1.4;', p.riskReason));
                }
                const toolsList = Array.isArray(p.tools) ? p.tools : [];
                if (toolsList.length > 0) {
                    const toolsRow = el('div', 'display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin-top:5px;');
                    toolsRow.appendChild(el('span', 'font-size:11px;color:#64748b;', 'Tools:'));
                    for (const t of toolsList.slice(0, 5)) {
                        toolsRow.appendChild(el('code', 'font-size:10px;color:#334155;background:#e2e8f0;padding:1px 5px;border-radius:4px;', t));
                    }
                    if (toolsList.length > 5) {
                        toolsRow.appendChild(makeBadge(`+${toolsList.length - 5}`, '#e2e8f0', '#475569'));
                    }
                    info.appendChild(toolsRow);
                }
                left.append(cb, info);
                card.appendChild(left);
                if (isChecked && !isBlocked) {
                    const currentTools = workingGrants.get(p.id);
                    const toolsBox = el('div', 'display:flex;flex-direction:column;align-items:flex-end;gap:3px;flex-shrink:0;');
                    toolsBox.appendChild(el('span', 'font-size:11px;color:#64748b;', '允许工具 (* 或逗号分隔)'));
                    const toolsInput = el('input', 'width:155px;padding:4px 7px;border-radius:6px;border:1px solid #cbd5e1;font-size:11px;font-family:monospace;');
                    toolsInput.value = currentTools === '*' || !currentTools ? '*' : currentTools.join(', ');
                    toolsInput.addEventListener('change', () => {
                        const raw = toolsInput.value.trim();
                        if (!raw || raw === '*') {
                            workingGrants.set(p.id, '*');
                        }
                        else {
                            const parsed = raw.split(',').map((s) => s.trim()).filter(Boolean);
                            workingGrants.set(p.id, parsed.length > 0 ? parsed : '*');
                        }
                        dirty = true;
                        updateHeaderState();
                    });
                    toolsBox.appendChild(toolsInput);
                    card.appendChild(toolsBox);
                }
                listContainer.appendChild(card);
            }
        };
        const renderAll = () => {
            updateHeaderState();
            renderCapabilityCards();
            if (advancedOpen)
                renderAdvancedList();
        };
        searchInput.addEventListener('input', () => {
            searchQuery = searchInput.value;
            renderAdvancedList();
        });
        content.append(topBar, presetRow, capsGrid, advToggleBtn, advSection, stickyBar);
        renderAll();
    };
    const renderModelsTab = async () => {
        await loadUsers();
        const res = await apiJson('/admin/api/catalog/models');
        models = res.models;
        content.replaceChildren();
        content.appendChild(renderUserPicker(() => { void renderModelsTab(); }));
        const targetUser = users.find((u) => u.id === selectedUserId);
        if (!targetUser)
            return;
        const grantKeys = new Set(targetUser.modelGrants.map((g) => `${g.providerId}::${g.modelId}`));
        const defaultKey = targetUser.modelGrants.find((g) => g.isDefault);
        let currentDefault = defaultKey ? `${defaultKey.providerId}::${defaultKey.modelId}` : '';
        const list = el('div', 'display:flex;flex-direction:column;gap:8px;margin-bottom:14px;');
        const checks = new Map();
        if (models.length === 0) {
            list.appendChild(el('p', 'color:#64748b;font-size:13px;', '暂无已发现的模型目录，可先在系统设置中配置 Provider。'));
        }
        for (const m of models) {
            const key = `${m.providerId}::${m.modelId}`;
            const row = el('div', 'display:flex;align-items:center;justify-content:space-between;padding:9px 12px;border:1px solid #e2e8f0;border-radius:9px;');
            const left = el('label', 'display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;');
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = grantKeys.has(key);
            checks.set(key, cb);
            left.append(cb, el('span', '', `${m.providerId} / ${m.displayName || m.modelId}`));
            const defLabel = el('label', 'display:flex;align-items:center;gap:4px;font-size:12px;color:#475569;cursor:pointer;');
            const radio = document.createElement('input');
            radio.type = 'radio';
            radio.name = 'dsh-mu-default-model';
            radio.checked = currentDefault === key;
            radio.addEventListener('change', () => { currentDefault = key; });
            defLabel.append(radio, el('span', '', '设为默认'));
            row.append(left, defLabel);
            list.appendChild(row);
        }
        const saveBtn = makeBtn('保存模型授权', 'primary');
        saveBtn.addEventListener('click', async () => {
            const grants = [...checks.entries()]
                .filter(([, cb]) => cb.checked)
                .map(([key]) => {
                const [providerId = '', modelId = ''] = key.split('::');
                return { providerId, modelId, isDefault: currentDefault === key };
            });
            try {
                await apiJson(`/admin/api/users/${targetUser.id}/models`, {
                    method: 'PUT',
                    body: JSON.stringify({ grants }),
                });
                notify('模型授权已保存');
            }
            catch (e) {
                notify(e.message, true);
            }
        });
        content.append(list, saveBtn);
    };
    const renderAuditTab = async () => {
        const [usageRes, auditRes] = await Promise.all([
            apiJson('/admin/api/usage'),
            apiJson('/admin/api/audit?limit=100'),
        ]);
        content.replaceChildren();
        content.appendChild(el('h3', 'margin:0 0 8px;font-size:14px;', `今日 Token 消耗排行 (${usageRes.date})`));
        const uTable = el('table', 'width:100%;border-collapse:collapse;font-size:12px;margin-bottom:20px;');
        const uBody = el('tbody');
        if (usageRes.ranking.length === 0) {
            const tr = el('tr');
            tr.appendChild(el('td', 'padding:8px;color:#64748b;', '今日暂无用量记录'));
            uBody.appendChild(tr);
        }
        else {
            for (const r of usageRes.ranking) {
                const tr = el('tr', 'border-bottom:1px solid #f1f5f9;');
                tr.append(el('td', 'padding:7px 8px;font-weight:500;', r.username ?? r.userId), el('td', 'padding:7px 8px;', `Prompt: ${r.promptTokens}`), el('td', 'padding:7px 8px;', `Completion: ${r.completionTokens}`), el('td', 'padding:7px 8px;font-weight:600;', `Total: ${r.totalTokens}`));
                uBody.appendChild(tr);
            }
        }
        uTable.appendChild(uBody);
        content.appendChild(uTable);
        content.appendChild(el('h3', 'margin:0 0 8px;font-size:14px;', '最近安全审计日志'));
        const aTable = el('table', 'width:100%;border-collapse:collapse;font-size:12px;');
        const aBody = el('tbody');
        for (const log of auditRes.logs) {
            const tr = el('tr', 'border-bottom:1px solid #f1f5f9;');
            const color = log.result === 'deny' ? '#dc2626' : log.result === 'error' ? '#d97706' : '#059669';
            tr.append(el('td', 'padding:6px 8px;color:#64748b;white-space:nowrap;', new Date(log.timestamp).toLocaleString()), el('td', 'padding:6px 8px;', log.userId ?? '-'), el('td', 'padding:6px 8px;font-family:monospace;', log.action), el('td', 'padding:6px 8px;font-family:monospace;color:#475569;', log.target ?? '-'), el('td', `padding:6px 8px;font-weight:600;color:${color};`, log.result.toUpperCase()));
            aBody.appendChild(tr);
        }
        aTable.appendChild(aBody);
        content.appendChild(aTable);
    };
    const renderActive = async () => {
        refreshTabsUi();
        content.replaceChildren(el('p', 'color:#64748b;font-size:13px;', '加载中...'));
        try {
            if (activeTab === 'users')
                await renderUsersTab();
            else if (activeTab === 'plugins')
                await renderPluginsTab();
            else if (activeTab === 'models')
                await renderModelsTab();
            else
                await renderAuditTab();
        }
        catch (e) {
            content.replaceChildren(el('p', 'color:#dc2626;font-size:13px;', `加载失败：${e.message}`));
        }
    };
    for (const def of tabDefs) {
        const btn = el('button', 'padding:7px 14px;border-radius:8px;border:none;font-size:13px;font-weight:500;cursor:pointer;', def.label);
        btn.addEventListener('click', () => {
            activeTab = def.id;
            void renderActive();
        });
        tabButtons.set(def.id, btn);
        tabsBar.appendChild(btn);
    }
    shell.append(header, tabsBar, statusBar, content);
    overlay.appendChild(shell);
    document.body.appendChild(overlay);
    void renderActive();
}
//# sourceMappingURL=panel.js.map