/**
 * Shared types for dsh-plugin-multiuser (Host + Client).
 */
export function buildUiFlags(role, sandboxEnabled) {
    if (role === 'admin') {
        return {
            showPluginManager: true,
            showPluginMarket: true,
            showModelSettings: true,
            showCredentialsSettings: true,
            showAdminPanel: true,
            showExecHostSelector: true,
            sandboxEnabled,
        };
    }
    return {
        showPluginManager: false,
        showPluginMarket: false,
        showModelSettings: false,
        showCredentialsSettings: false,
        showAdminPanel: false,
        showExecHostSelector: false,
        sandboxEnabled,
    };
}
//# sourceMappingURL=types.js.map