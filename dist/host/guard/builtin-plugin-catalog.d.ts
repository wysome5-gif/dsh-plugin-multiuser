import type { BusinessPluginGroup, PluginRiskLevel } from '../../shared/types.js';
export interface BuiltinPluginMeta {
    readonly name: string;
    readonly description: string;
    readonly group: BusinessPluginGroup;
    readonly riskLevel: Exclude<PluginRiskLevel, 'forbidden'>;
    readonly capabilities: readonly string[];
    readonly tools: readonly string[];
    readonly recommended?: boolean;
}
/**
 * Curated Chinese metadata dictionary for known business plugins.
 * Keys are normalized plugin IDs (with any leading `include:` prefix stripped).
 */
export declare const BUILTIN_PLUGIN_CATALOG: Readonly<Record<string, BuiltinPluginMeta>>;
/** Look up curated Chinese metadata by normalized plugin ID or exact official module name. */
export declare function lookupBuiltinPluginMeta(normalizedId: string, moduleName?: string): BuiltinPluginMeta | undefined;
