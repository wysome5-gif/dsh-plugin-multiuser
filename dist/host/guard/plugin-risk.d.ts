import type { InstalledPluginInfo } from '../../shared/types.js';
/**
 * Plugins hard-blocked from EVER being granted to regular users (enforced both
 * in Admin UI and server-side on `PUT /admin/api/users/:id/plugins`).
 */
export declare const HARD_BLOCKED_PLUGINS: ReadonlySet<string>;
export type PluginGrantPresetId = 'minimal' | 'sandbox-dev' | 'sandbox-full';
export declare const PLUGIN_GRANT_PRESETS: Readonly<Record<PluginGrantPresetId, readonly string[]>>;
export declare function isHardBlockedPlugin(pluginId: string): boolean;
export declare function classifyPluginRisk(plugin: {
    id: string;
    name: string;
    moduleName?: string;
    description?: string;
    enabled?: boolean;
}, explicitDangerous?: readonly string[]): InstalledPluginInfo;
