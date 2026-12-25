/**
 * Shared text localization unwrapping and plugin ID formatting helpers.
 * Safe to bundle into both Host (ESM) and Client (`__ModuleLoader__`).
 */
/**
 * Safely unwrap a localized string / multilingual object / nested label object into plain text.
 * NEVER calls `String(obj)` on objects, completely preventing `[object Object]`.
 */
export declare function resolveLocalizedText(input: unknown, fallback?: string): string;
/**
 * Strip leading `include:` prefix(es) added by `cordis-plugin-include`
 * (e.g. `include:timer` -> `timer`, `include:deepseek-llm-api-extensions` -> `deepseek-llm-api-extensions`).
 */
export declare function stripIncludePrefix(id: string): string;
/**
 * Convert a raw plugin ID into a human-friendly fallback title
 * (e.g. `include:acme-data-sync` -> `Acme Data Sync`).
 */
export declare function humanizePluginId(id: string): string;
