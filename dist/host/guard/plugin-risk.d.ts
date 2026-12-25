import type { InstalledPluginInfo } from '../../shared/types.js';
/**
 * Plugins hard-blocked from EVER being granted to regular users (enforced both
 * in Admin UI and server-side on `PUT /admin/api/users/:id/plugins`).
 */
export declare const HARD_BLOCKED_PLUGINS: ReadonlySet<string>;
export type PluginGrantPresetId = 'minimal' | 'sandbox-dev' | 'sandbox-full';
export declare const PLUGIN_GRANT_PRESETS: Readonly<Record<PluginGrantPresetId, readonly string[]>>;
/**
 * Compute exact grantable business plugin IDs for a quick preset from the live catalog.
 * Falls back to static `PLUGIN_GRANT_PRESETS[preset]` if the catalog has no matching entries.
 */
export declare function resolvePresetPluginIds(preset: PluginGrantPresetId, catalog?: readonly InstalledPluginInfo[]): string[];
export declare function normalizePluginId(pluginId: string): string;
export declare function isHardBlockedPlugin(pluginId: string): boolean;
export interface RawPluginInput {
    readonly id: string;
    readonly name?: unknown;
    readonly title?: unknown;
    readonly moduleName?: string;
    readonly description?: unknown;
    readonly enabled?: boolean;
    readonly tools?: readonly string[];
}
/**
 * Classify a plugin entry into the strict 3-layer architecture:
 * 1. `admin_only` (`riskLevel: 'forbidden'`, `grantable: false`)
 * 2. Curated `business` plugin from `builtin-plugin-catalog`
 * 3. `system_core` (ALL `include:*` entries + official DSH internal runtime modules)
 * 4. Explicit `third_party_mcp` (`riskLevel: 'unverified'`)
 * 5. Explicit `network_web` (`riskLevel: 'network'`)
 * 6. Fallback `business` / `unclassified` (`riskLevel: 'unverified'` — NEVER `safe` or `network_web`!)
 */
export declare function classifyPluginRisk(plugin: RawPluginInput, explicitDangerous?: readonly string[]): InstalledPluginInfo;
