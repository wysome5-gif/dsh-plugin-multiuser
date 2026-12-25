/**
 * Self-contained HTML first-run admin setup page served at `/setup`.
 * Zero external asset dependencies; adapts to system dark/light preference.
 */
export function renderSetupPageHtml() {
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>初始化管理员 · DeepSeek Harness</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f4f6fb;
      --card: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --danger: #dc2626;
      --danger-bg: #fef2f2;
      --input-bg: #ffffff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1120;
        --card: #111827;
        --border: #1f2937;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #3b82f6;
        --accent-hover: #2563eb;
        --danger: #f87171;
        --danger-bg: rgba(220, 38, 38, 0.14);
        --input-bg: #0f172a;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 36px 32px;
      box-shadow: 0 18px 40px rgba(15, 23, 42, 0.08);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .dot {
      width: 12px;
      height: 12px;
      border-radius: 999px;
      background: var(--accent);
      box-shadow: 0 0 0 4px rgba(59, 130, 246, 0.18);
    }
    h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 600;
    }
    .subtitle {
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.5;
    }
    label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      margin-bottom: 6px;
    }
    input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
      margin-bottom: 14px;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18);
    }
    .code-input {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      letter-spacing: 0.16em;
      text-transform: uppercase;
    }
    button {
      width: 100%;
      padding: 11px 16px;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #ffffff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      margin-top: 4px;
    }
    button:hover { background: var(--accent-hover); }
    button:disabled { opacity: 0.65; cursor: not-allowed; }
    .error {
      display: none;
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid rgba(220, 38, 38, 0.25);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 13px;
      margin-bottom: 14px;
      line-height: 1.4;
    }
    .footer {
      margin-top: 18px;
      text-align: center;
      font-size: 12px;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">
      <span class="dot"></span>
      <h1>首次启动初始化</h1>
    </div>
    <p class="subtitle">请输入服务端启动终端日志中打印的 8 位一次性初始化口令（Setup Code），并创建首个超级管理员账号。</p>
    <div id="error" class="error" role="alert"></div>
    <form id="setupForm" autocomplete="off">
      <label for="setupCode">初始化口令（Setup Code）</label>
      <input id="setupCode" name="setupCode" class="code-input" type="text" maxlength="16" placeholder="例如：A7K9M2PX" required autofocus />
      <label for="username">管理员用户名</label>
      <input id="username" name="username" type="text" autocomplete="username" placeholder="例如：admin" required />
      <label for="password">管理员密码（至少 8 位，含两类字符）</label>
      <input id="password" name="password" type="password" autocomplete="new-password" required />
      <label for="confirmPassword">确认密码</label>
      <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required />
      <button id="submitBtn" type="submit">完成初始化并进入系统</button>
    </form>
    <div class="footer">初始化完成后，口令将立即在内存中销毁且不可复用</div>
  </main>
  <script>
    (function () {
      const form = document.getElementById('setupForm');
      const errBox = document.getElementById('error');
      const btn = document.getElementById('submitBtn');

      function showError(msg) {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      }

      form.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        errBox.style.display = 'none';
        const setupCode = document.getElementById('setupCode').value.trim();
        const username = document.getElementById('username').value.trim();
        const password = document.getElementById('password').value;
        const confirmPassword = document.getElementById('confirmPassword').value;

        if (password !== confirmPassword) {
          showError('两次输入的密码不一致');
          return;
        }

        btn.disabled = true;
        btn.textContent = '正在初始化...';
        try {
          const res = await fetch('/api/setup/init', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ setupCode, username, password }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showError(data.error || '初始化失败，请检查口令与密码要求');
            btn.disabled = false;
            btn.textContent = '完成初始化并进入系统';
            return;
          }
          window.location.assign('/');
        } catch (e) {
          showError('网络异常，请稍后重试');
          btn.disabled = false;
          btn.textContent = '完成初始化并进入系统';
        }
      });
    })();
  </script>
</body>
</html>`;
}
//# sourceMappingURL=setup-page.js.map