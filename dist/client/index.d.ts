import { openAdminPanel } from './admin/panel.js';
import { openPasswordModal } from './login/password-modal.js';
export declare const name = "dsh-plugin-multiuser-client";
export declare function apply(ctx?: {
    effect?: (fn: () => () => void, label?: string) => void;
}): void;
export declare const inject: readonly string[];
declare const _default: {
    name: string;
    inject: readonly string[];
    apply: typeof apply;
};
export default _default;
export { openAdminPanel, openPasswordModal };
