import type { MultiuserSnapshot } from '../shared/types.js';
import { openAdminPanel } from './admin/panel.js';
import { openPasswordModal } from './login/password-modal.js';

export const name = 'dsh-plugin-multiuser-client';

function readSnapshot(): MultiuserSnapshot | undefined {
  const globalObj = globalThis as unknown as { __DSH_MULTIUSER__?: MultiuserSnapshot };
  return globalObj.__DSH_MULTIUSER__;
}

async function fetchSnapshotFallback(): Promise<MultiuserSnapshot | undefined> {
  try {
    const res = await fetch('/auth/me', { credentials: 'same-origin' });
    if (!res.ok) return undefined;
    const data = (await res.json()) as {
      user?: { id: string; username: string; role: 'admin' | 'user'; mustChangePassword?: boolean; dailyTokenLimit?: number };
      uiFlags?: MultiuserSnapshot['uiFlags'];
    };
    if (!data.user || !data.uiFlags) return undefined;
    return {
      userId: data.user.id,
      username: data.user.username,
      role: data.user.role,
      mustChangePassword: Boolean(data.user.mustChangePassword),
      dailyTokenLimit: data.user.dailyTokenLimit ?? 0,
      uiFlags: data.uiFlags,
    };
  } catch {
    return undefined;
  }
}

/**
 * Inject CSS projection rules to hide admin-only navigation entries for regular users.
 * Note: this is strictly a presentation-layer projection; real enforcement runs on the Host!
 */
function injectProjectionStyles(snapshot: MultiuserSnapshot): HTMLStyleElement | undefined {
  if (snapshot.role === 'admin') return undefined;
  const style = document.createElement('style');
  style.id = 'dsh-mu-projection-style';
  style.textContent = `
    [data-plugin-id="ui-plugin-manager"],
    [data-plugin-id="ui-plugin-market"],
    [data-settings-section="models"],
    [data-settings-section="credentials"],
    [data-testid="nav-plugins"],
    [data-testid="nav-plugin-market"],
    [data-testid="settings-models"],
    [data-testid="exec-host-selector"],
    a[href*="/plugins"],
    a[href*="/settings/models"] {
      display: none !important;
    }
  `;
  document.head.appendChild(style);
  return style;
}

/** Mount compact top-right user menu badge (username, admin button, change password, logout). */
function mountUserBar(snapshot: MultiuserSnapshot): HTMLElement {
  const existing = document.getElementById('dsh-mu-user-bar');
  if (existing) existing.remove();

  const bar = document.createElement('div');
  bar.id = 'dsh-mu-user-bar';
  bar.style.cssText =
    'position:fixed;top:10px;right:14px;z-index:2147482000;display:flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;background:rgba(15,23,42,.86);color:#f8fafc;font-size:12px;box-shadow:0 6px 18px rgba(15,23,42,.22);backdrop-filter:blur(8px);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;';

  const label = document.createElement('span');
  label.textContent = `${snapshot.username}${snapshot.role === 'admin' ? ' · 管理员' : ''}`;
  label.style.cssText = 'font-weight:600;padding:0 4px;';
  bar.appendChild(label);

  const chipBtn = (text: string, onClick: () => void): HTMLButtonElement => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = text;
    b.style.cssText =
      'padding:3px 8px;border-radius:999px;border:1px solid rgba(255,255,255,.22);background:transparent;color:#f8fafc;font-size:11px;cursor:pointer;';
    b.addEventListener('click', onClick);
    return b;
  };

  if (snapshot.uiFlags.showAdminPanel) {
    bar.appendChild(chipBtn('权限管理', () => openAdminPanel()));
  }
  bar.appendChild(chipBtn('改密', () => openPasswordModal()));
  bar.appendChild(
    chipBtn('退出', async () => {
      await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
      window.location.assign('/auth/login');
    }),
  );

  document.body.appendChild(bar);
  return bar;
}

export function apply(ctx?: { effect?: (fn: () => () => void, label?: string) => void }): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;

  let disposed = false;
  let cleanup: (() => void) | undefined;

  const mountWithSnapshot = (snapshot: MultiuserSnapshot): void => {
    if (disposed) return;
    cleanup?.();
    const styleEl = injectProjectionStyles(snapshot);
    const barEl = mountUserBar(snapshot);
    if (snapshot.mustChangePassword) {
      openPasswordModal({ mandatory: true });
    }
    cleanup = () => {
      styleEl?.remove();
      barEl.remove();
    };
  };

  const boot = (): void => {
    const injected = readSnapshot();
    if (injected) {
      mountWithSnapshot(injected);
      return;
    }
    void fetchSnapshotFallback().then((fetched) => {
      if (fetched) mountWithSnapshot(fetched);
    });
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }

  ctx?.effect?.(() => () => {
    disposed = true;
    cleanup?.();
  }, 'dsh-plugin-multiuser: client ui');
}

export const inject: readonly string[] = [];
export default { name, inject, apply };
export { openAdminPanel, openPasswordModal };
