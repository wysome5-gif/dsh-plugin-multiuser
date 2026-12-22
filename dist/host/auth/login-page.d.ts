/**
 * Self-contained HTML login page served at `/auth/login`.
 * Zero external asset dependencies; adapts to system dark/light preference.
 */
export declare function renderLoginPageHtml(options?: {
    error?: string;
    next?: string;
}): string;
export declare function sanitizeRedirectTarget(raw: string | undefined | null): string;
