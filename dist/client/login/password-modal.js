/**
 * Change-password modal dialog mounted inside the DSH Web UI.
 * Calls POST /auth/password with credentials: 'same-origin'.
 */
export function openPasswordModal(options = {}) {
    const existing = document.getElementById('dsh-mu-password-modal');
    if (existing)
        existing.remove();
    const overlay = document.createElement('div');
    overlay.id = 'dsh-mu-password-modal';
    overlay.style.cssText =
        'position:fixed;inset:0;z-index:2147483000;background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center;padding:16px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;';
    const card = document.createElement('div');
    card.style.cssText =
        'width:100%;max-width:400px;background:#fff;color:#0f172a;border-radius:14px;padding:24px;box-shadow:0 20px 45px rgba(15,23,42,.25);';
    const title = document.createElement('h2');
    title.textContent = options.mandatory ? '首次登录请修改密码' : '修改登录密码';
    title.style.cssText = 'margin:0 0 6px;font-size:18px;font-weight:600;';
    const desc = document.createElement('p');
    desc.textContent = '新密码至少 8 位，需包含大小写字母、数字、特殊字符中的两类。';
    desc.style.cssText = 'margin:0 0 16px;font-size:13px;color:#64748b;line-height:1.5;';
    const errBox = document.createElement('div');
    errBox.style.cssText =
        'display:none;margin-bottom:12px;padding:9px 12px;border-radius:8px;background:#fef2f2;color:#dc2626;font-size:13px;border:1px solid #fecaca;';
    const makeField = (labelText, id) => {
        const label = document.createElement('label');
        label.htmlFor = id;
        label.textContent = labelText;
        label.style.cssText = 'display:block;font-size:13px;font-weight:500;margin-bottom:4px;';
        const input = document.createElement('input');
        input.id = id;
        input.type = 'password';
        input.required = true;
        input.style.cssText =
            'width:100%;box-sizing:border-box;padding:9px 11px;border-radius:8px;border:1px solid #cbd5e1;font-size:14px;margin-bottom:12px;';
        return { label, input };
    };
    const form = document.createElement('form');
    const fCur = makeField('当前密码', 'dsh-mu-pw-cur');
    const fNew = makeField('新密码', 'dsh-mu-pw-new');
    const fCfm = makeField('确认新密码', 'dsh-mu-pw-cfm');
    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;justify-content:flex-end;gap:8px;margin-top:8px;';
    if (!options.mandatory) {
        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.textContent = '取消';
        cancelBtn.style.cssText =
            'padding:8px 14px;border-radius:8px;border:1px solid #cbd5e1;background:#fff;color:#334155;font-size:13px;cursor:pointer;';
        cancelBtn.addEventListener('click', () => overlay.remove());
        actions.appendChild(cancelBtn);
    }
    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    submitBtn.textContent = '确认修改';
    submitBtn.style.cssText =
        'padding:8px 16px;border-radius:8px;border:none;background:#2563eb;color:#fff;font-size:13px;font-weight:600;cursor:pointer;';
    actions.appendChild(submitBtn);
    form.append(errBox, fCur.label, fCur.input, fNew.label, fNew.input, fCfm.label, fCfm.input, actions);
    card.append(title, desc, form);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
    const showError = (msg) => {
        errBox.textContent = msg;
        errBox.style.display = 'block';
    };
    form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        errBox.style.display = 'none';
        if (fNew.input.value !== fCfm.input.value) {
            showError('两次输入的新密码不一致');
            return;
        }
        submitBtn.disabled = true;
        try {
            const res = await fetch('/auth/password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({
                    currentPassword: fCur.input.value,
                    newPassword: fNew.input.value,
                }),
            });
            const data = (await res.json().catch(() => ({})));
            if (!res.ok) {
                showError(data.error ?? '修改密码失败');
                submitBtn.disabled = false;
                return;
            }
            overlay.remove();
            options.onDone?.();
        }
        catch {
            showError('网络异常，请稍后重试');
            submitBtn.disabled = false;
        }
    });
}
//# sourceMappingURL=password-modal.js.map