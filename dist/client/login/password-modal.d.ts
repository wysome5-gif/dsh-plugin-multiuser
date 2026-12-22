/**
 * Change-password modal dialog mounted inside the DSH Web UI.
 * Calls POST /auth/password with credentials: 'same-origin'.
 */
export declare function openPasswordModal(options?: {
    mandatory?: boolean;
    onDone?: () => void;
}): void;
