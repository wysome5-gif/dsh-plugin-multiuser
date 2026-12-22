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
        // Working copy of grants for this user (pluginId -> '*' | string[])
        const workingGrants = new Map();
        for (const g of targetUser.pluginGrants) {
            workingGrants.set(g.pluginId, g.allowedTools === '*' ? '*' : [...g.allowedTools]);
        }
        let searchQuery = '';
        let categoryFilter = 'all';
        let showSystemInternal = false;
        let dirty = false;
        const categoryMeta = {
            base: { title: '基础对话工具', desc: '安全无宿主机访问，推荐默认授予普通用户' },
            sandbox: { title: '沙箱执行与文件工具', desc: '依赖 Per-User 容器沙箱；Phase 1 关闭沙箱时自动剥离' },
            extension: { title: '联网检索与第三方扩展', desc: '按需授权；HTTP 类插件建议配合出口代理防止内网 SSRF' },
            dangerous: { title: '高危本地与系统控制面', desc: '高危本地插件勾选需二次确认；系统控制面组件硬编码禁授' },
            'system-internal': { title: '系统底层框架 / UI 组件', desc: 'DSH 内部基础设施组件，默认隐藏且无需单独授权' },
        };
        const internalCount = plugins.filter((p) => p.category === 'system-internal').length;
        // 1. Top Bar: user picker + live stats + search
        const topBar = el('div', 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;');
        const leftTop = el('div', 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;');
        const picker = renderUserPicker(() => { void renderPluginsTab(); });
        picker.style.marginBottom = '0';
        const countBadge = el('span', 'font-size:12px;padding:3px 9px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-weight:600;');
        const dirtyBadge = el('span', 'display:none;font-size:12px;padding:3px 9px;border-radius:999px;background:#fef3c7;color:#b45309;font-weight:500;', '有未保存修改');
        leftTop.append(picker, countBadge, dirtyBadge);
        const searchInput = el('input', 'padding:6px 11px;border-radius:8px;border:1px solid #cbd5e1;font-size:13px;width:230px;');
        searchInput.placeholder = '搜索插件名 / ID / 说明...';
        topBar.append(leftTop, searchInput);
        // 2. Preset Bar
        const presetBar = el('div', 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:12px;');
        presetBar.appendChild(el('span', 'font-size:12px;font-weight:600;color:#334155;', '快捷授权模板：'));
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
        const pMinBtn = makeBtn('纯对话基础包 (3)', 'default');
        pMinBtn.addEventListener('click', () => { void applyPreset('minimal', '纯对话基础包'); });
        const pDevBtn = makeBtn('沙箱开发包 (8)', 'default');
        pDevBtn.addEventListener('click', () => { void applyPreset('sandbox-dev', '沙箱开发包'); });
        const pFullBtn = makeBtn('沙箱 + 联网办公 (11)', 'default');
        pFullBtn.addEventListener('click', () => { void applyPreset('sandbox-full', '沙箱 + 联网办公'); });
        const clearBtn = makeBtn('清空勾选', 'default');
        clearBtn.addEventListener('click', () => {
            workingGrants.clear();
            dirty = true;
            renderList();
        });
        presetBar.append(pMinBtn, pDevBtn, pFullBtn, clearBtn);
        // 3. Category Filter Pills + Toggle System Internal
        const filterRow = el('div', 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px;');
        const pillGroup = el('div', 'display:flex;flex-wrap:wrap;gap:6px;');
        const pillDefs = [
            { id: 'all', label: '全部业务插件' },
            { id: 'base', label: '基础对话' },
            { id: 'sandbox', label: '沙箱执行' },
            { id: 'extension', label: '联网与第三方' },
            { id: 'dangerous', label: '高危与禁授' },
        ];
        const pillButtons = new Map();
        for (const def of pillDefs) {
            const b = el('button', 'padding:5px 11px;border-radius:999px;border:1px solid #cbd5e1;font-size:12px;cursor:pointer;', def.label);
            b.type = 'button';
            b.addEventListener('click', () => {
                categoryFilter = def.id;
                renderList();
            });
            pillButtons.set(def.id, b);
            pillGroup.appendChild(b);
        }
        const sysToggleLbl = el('label', 'display:inline-flex;align-items:center;gap:5px;font-size:12px;color:#64748b;cursor:pointer;');
        const sysCb = document.createElement('input');
        sysCb.type = 'checkbox';
        sysCb.checked = showSystemInternal;
        sysCb.addEventListener('change', () => {
            showSystemInternal = sysCb.checked;
            renderList();
        });
        sysToggleLbl.append(sysCb, el('span', '', `显示底层系统组件 (${internalCount})`));
        filterRow.append(pillGroup, sysToggleLbl);
        // 4. List Container + Sticky Bottom Save Bar
        const listContainer = el('div', 'display:flex;flex-direction:column;gap:14px;padding-bottom:68px;');
        const stickyBar = el('div', 'position:sticky;bottom:0;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;background:rgba(255,255,255,.95);border-top:1px solid #e2e8f0;backdrop-filter:blur(6px);margin:0 -22px -20px;');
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
        const makeBadge = (text, bg, fg) => el('span', `font-size:11px;padding:1px 7px;border-radius:999px;background:${bg};color:${fg};font-weight:500;`, text);
        const updateHeaderState = () => {
            countBadge.textContent = `已授权 ${workingGrants.size} 项`;
            dirtyBadge.style.display = dirty ? 'inline-block' : 'none';
            stickyInfo.textContent =
                targetUser.role === 'admin'
                    ? '管理员默认拥有全部权限，此授权配置仅对普通用户生效。'
                    : `当前为 ${targetUser.username} 勾选了 ${workingGrants.size} 项插件${dirty ? '（未保存）' : ''}`;
            for (const [id, btn] of pillButtons) {
                btn.style.background = id === categoryFilter ? '#2563eb' : '#fff';
                btn.style.color = id === categoryFilter ? '#fff' : '#334155';
                btn.style.borderColor = id === categoryFilter ? '#2563eb' : '#cbd5e1';
            }
        };
        const renderList = () => {
            updateHeaderState();
            listContainer.replaceChildren();
            const q = searchQuery.trim().toLowerCase();
            const filtered = plugins.filter((p) => {
                if (p.category === 'system-internal' && !showSystemInternal)
                    return false;
                if (categoryFilter !== 'all' && p.category !== categoryFilter)
                    return false;
                if (q) {
                    const hay = `${p.id} ${p.name} ${p.moduleName ?? ''} ${p.description ?? ''} ${p.riskReason ?? ''}`.toLowerCase();
                    if (!hay.includes(q))
                        return false;
                }
                return true;
            });
            if (filtered.length === 0) {
                listContainer.appendChild(el('p', 'color:#64748b;font-size:13px;padding:12px 0;', '当前筛选条件下没有匹配的插件。'));
                return;
            }
            const groupOrder = ['base', 'sandbox', 'extension', 'dangerous', 'system-internal'];
            for (const cat of groupOrder) {
                const items = filtered.filter((p) => p.category === cat);
                if (items.length === 0)
                    continue;
                const section = el('div', 'display:flex;flex-direction:column;gap:7px;');
                const checkedInGroup = items.filter((p) => workingGrants.has(p.id)).length;
                const secHead = el('div', 'display:flex;align-items:baseline;justify-content:space-between;padding-bottom:4px;border-bottom:1px solid #f1f5f9;');
                secHead.append(el('div', 'font-size:13px;font-weight:600;color:#0f172a;', `${categoryMeta[cat].title} (${checkedInGroup}/${items.length})`), el('div', 'font-size:11px;color:#64748b;', categoryMeta[cat].desc));
                section.appendChild(secHead);
                for (const p of items) {
                    const isChecked = workingGrants.has(p.id);
                    const isBlocked = !p.grantable || p.riskLevel === 'blocked';
                    const border = p.riskLevel === 'blocked' || p.riskLevel === 'dangerous-local'
                        ? '#fca5a5'
                        : isChecked
                            ? '#93c5fd'
                            : '#e2e8f0';
                    const bg = p.riskLevel === 'blocked'
                        ? '#f8fafc'
                        : p.riskLevel === 'dangerous-local'
                            ? '#fef2f2'
                            : isChecked
                                ? '#f0f7ff'
                                : '#fff';
                    const card = el('div', `display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:9px 12px;border-radius:9px;border:1px solid ${border};background:${bg};opacity:${isBlocked ? '0.72' : '1'};`);
                    const left = el('label', `display:flex;align-items:flex-start;gap:9px;flex:1;cursor:${isBlocked ? 'not-allowed' : 'pointer'};`);
                    const cb = document.createElement('input');
                    cb.type = 'checkbox';
                    cb.checked = isChecked;
                    cb.disabled = isBlocked;
                    cb.style.marginTop = '2px';
                    cb.addEventListener('change', () => {
                        if (cb.checked && p.riskLevel === 'dangerous-local') {
                            if (!confirm(`⚠️ "${p.name}" 属于高危本地插件，可能访问宿主机进程或本地资源，确定授权给 ${targetUser.username}？`)) {
                                cb.checked = false;
                                return;
                            }
                        }
                        if (cb.checked)
                            workingGrants.set(p.id, '*');
                        else
                            workingGrants.delete(p.id);
                        dirty = true;
                        renderList();
                    });
                    const info = el('div', 'flex:1;min-width:0;');
                    const titleRow = el('div', 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;font-weight:600;');
                    titleRow.appendChild(el('span', '', p.name || p.id));
                    titleRow.appendChild(el('code', 'font-size:11px;font-weight:400;color:#64748b;background:#f1f5f9;padding:1px 5px;border-radius:4px;', p.id));
                    if (p.recommended)
                        titleRow.appendChild(makeBadge('推荐', '#dbeafe', '#1d4ed8'));
                    if (p.riskLevel === 'blocked')
                        titleRow.appendChild(makeBadge('系统禁授', '#475569', '#fff'));
                    else if (p.riskLevel === 'dangerous-local')
                        titleRow.appendChild(makeBadge('高危本地', '#dc2626', '#fff'));
                    else if (p.riskLevel === 'http')
                        titleRow.appendChild(makeBadge('HTTP/Host', '#f59e0b', '#fff'));
                    else if (p.riskLevel === 'sandbox')
                        titleRow.appendChild(makeBadge('容器沙箱', '#0ea5e9', '#fff'));
                    else if (p.category !== 'system-internal')
                        titleRow.appendChild(makeBadge('安全', '#10b981', '#fff'));
                    info.appendChild(titleRow);
                    const subText = p.riskReason ?? p.description;
                    if (subText) {
                        info.appendChild(el('div', 'font-size:12px;color:#64748b;margin-top:3px;line-height:1.4;', subText));
                    }
                    left.append(cb, info);
                    card.appendChild(left);
                    // Fine-grained tool whitelist input when checked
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
                    section.appendChild(card);
                }
                listContainer.appendChild(section);
            }
        };
        searchInput.addEventListener('input', () => {
            searchQuery = searchInput.value;
            renderList();
        });
        content.append(topBar, presetBar, filterRow, listContainer, stickyBar);
        renderList();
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