/**
 * Self-contained HTML login page served at `/auth/login`.
 * Zero external asset dependencies; adapts to system dark/light preference.
 */
export function renderLoginPageHtml(options = {}) {
    const safeNext = sanitizeRedirectTarget(options.next);
    const initialError = options.error ? escapeHtml(options.error) : '';
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>登录 · DeepSeek Harness</title>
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
      max-width: 400px;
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
      letter-spacing: -0.01em;
    }
    .subtitle {
      margin: 0 0 24px;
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
    input[type="text"], input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
      margin-bottom: 16px;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18);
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
      transition: background 0.15s ease, opacity 0.15s ease;
    }
    button:hover { background: var(--accent-hover); }
    button:disabled { opacity: 0.65; cursor: not-allowed; }
    .error {
      display: ${initialError ? 'block' : 'none'};
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid rgba(220, 38, 38, 0.25);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 13px;
      margin-bottom: 16px;
      line-height: 1.4;
    }
    .footer {
      margin-top: 20px;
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
      <h1>DeepSeek Harness</h1>
    </div>
    <p class="subtitle">团队多用户安全工作台 · 请使用管理员分配的账号登录</p>
    <div id="error" class="error" role="alert">${initialError}</div>
    <form id="loginForm" autocomplete="on">
      <label for="username">用户名</label>
      <input id="username" name="username" type="text" autocomplete="username" required autofocus />
      <label for="password">密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button id="submitBtn" type="submit">登录</button>
    </form>
    <div class="footer">会话受服务端控制 · 权限与执行沙箱强制隔离</div>
  </main>
  <script>
    (function () {
      const form = document.getElementById('loginForm');
      const errBox = document.getElementById('error');
      const btn = document.getElementById('submitBtn');
      const nextUrl = ${JSON.stringify(safeNext)};

      function showError(msg) {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      }

      form.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = '登录中...';
        try {
          const username = document.getElementById('username').value.trim();
          const password = document.getElementById('password').value;
          const res = await fetch('/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ username, password }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showError(data.error || '登录失败，请检查用户名或密码');
            btn.disabled = false;
            btn.textContent = '登录';
            return;
          }
          window.location.assign(nextUrl);
        } catch (e) {
          showError('网络异常，请稍后重试');
          btn.disabled = false;
          btn.textContent = '登录';
        }
      });
    })();
  </script>
</body>
</html>`;
}
export function sanitizeRedirectTarget(raw) {
    if (!raw || typeof raw !== 'string')
        return '/';
    const trimmed = raw.trim();
    if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\'))
        return '/';
    if (trimmed.startsWith('/auth/login') || trimmed.startsWith('/auth/logout'))
        return '/';
    return trimmed;
}
function escapeHtml(text) {
    return text
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}
//# sourceMappingURL=login-page.js.map