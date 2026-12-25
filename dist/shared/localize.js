/**
 * Shared text localization unwrapping and plugin ID formatting helpers.
 * Safe to bundle into both Host (ESM) and Client (`__ModuleLoader__`).
 */
const PREFERRED_LOCALE_KEYS = [
    'zh-CN',
    'zh-cn',
    'zh',
    'zh-Hans',
    'zh-hans',
    'zh_CN',
    'en',
    'en-US',
    'en-us',
    'default',
    'text',
    'label',
    'title',
    'name',
    'description',
    'message',
];
function extractLocalized(input, seen, depth) {
    if (input === null || input === undefined)
        return '';
    if (typeof input === 'string')
        return input.trim();
    if (typeof input !== 'object' || Array.isArray(input))
        return '';
    if (depth > 4 || seen.has(input))
        return '';
    seen.add(input);
    const record = input;
    for (const key of PREFERRED_LOCALE_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(record, key))
            continue;
        const val = extractLocalized(record[key], seen, depth + 1);
        if (val)
            return val;
    }
    // Fallback: first non-empty string value (or 1-level nested object)
    for (const value of Object.values(record)) {
        if (typeof value === 'string') {
            const trimmed = value.trim();
            if (trimmed)
                return trimmed;
        }
        else if (value && typeof value === 'object' && !Array.isArray(value) && depth < 1) {
            const nested = extractLocalized(value, seen, depth + 1);
            if (nested)
                return nested;
        }
    }
    return '';
}
/**
 * Safely unwrap a localized string / multilingual object / nested label object into plain text.
 * NEVER calls `String(obj)` on objects, completely preventing `[object Object]`.
 */
export function resolveLocalizedText(input, fallback = '') {
    const extracted = extractLocalized(input, new Set(), 0);
    return extracted || fallback;
}
/**
 * Strip leading `include:` prefix(es) added by `cordis-plugin-include`
 * (e.g. `include:timer` -> `timer`, `include:deepseek-llm-api-extensions` -> `deepseek-llm-api-extensions`).
 */
export function stripIncludePrefix(id) {
    return id.trim().replace(/^(?:include:)+/i, '');
}
/**
 * Convert a raw plugin ID into a human-friendly fallback title
 * (e.g. `include:acme-data-sync` -> `Acme Data Sync`).
 */
export function humanizePluginId(id) {
    const cleaned = stripIncludePrefix(id);
    if (!cleaned)
        return '';
    const words = cleaned
        .split(/[-_/:]+/)
        .map((w) => w.trim())
        .filter(Boolean)
        .map((w) => (w.length <= 3 && /^[a-z0-9]+$/i.test(w) && /^(api|llm|mcp|rpc|sql|pdf|cli|ui|fs|io|id|url|db)$/i.test(w)
        ? w.toUpperCase()
        : w.charAt(0).toUpperCase() + w.slice(1)));
    return words.join(' ') || cleaned;
}
//# sourceMappingURL=localize.js.map