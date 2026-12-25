import { BwrapSandboxProvider } from './bwrap-provider.js';
import { LandlockSandboxProvider } from './landlock-provider.js';
import { SandboxUnavailableError, } from './provider.js';
import { UnsafeLocalSandboxProvider } from './unsafe-local-provider.js';
/**
 * Resolve the active `SandboxProvider` using strict Fail-Closed semantics:
 * - `'auto'` (default): `bwrap` -> `landlock` -> (optional dev `unsafe-local` ONLY if
 *   `ALLOW_UNSAFE_LOCAL_EXEC=true`) -> Fail-Closed (`SandboxUnavailableError`).
 *   Legacy `docker` / `podman` are NEVER auto-selected.
 * - Explicit `'bwrap' | 'landlock' | 'docker' | 'podman'`: probe only that provider;
 *   never silently fall back to bare host execution.
 * - Explicit `'unsafe-local'`: requires `allowUnsafeLocalExec === true`.
 */
export async function resolveSandboxProvider(options) {
    const { preference, allowUnsafeLocalExec, candidates, logger } = options;
    if (preference === 'auto') {
        if (candidates.bwrap && (await candidates.bwrap.isAvailable())) {
            return candidates.bwrap;
        }
        if (candidates.landlock && (await candidates.landlock.isAvailable())) {
            return candidates.landlock;
        }
        if (allowUnsafeLocalExec && candidates.unsafeLocal && (await candidates.unsafeLocal.isAvailable())) {
            logger?.warn('[multiuser] WARNING: ALLOW_UNSAFE_LOCAL_EXEC=true is active — commands run WITHOUT kernel sandbox isolation. Do NOT use in production!');
            return candidates.unsafeLocal;
        }
        throw new SandboxUnavailableError('no bwrap or landlock available');
    }
    if (preference === 'unsafe-local') {
        if (!allowUnsafeLocalExec || !candidates.unsafeLocal || !(await candidates.unsafeLocal.isAvailable())) {
            throw new SandboxUnavailableError('unsafe-local requires ALLOW_UNSAFE_LOCAL_EXEC=true');
        }
        logger?.warn('[multiuser] WARNING: sandboxProvider=unsafe-local is active — commands run WITHOUT kernel sandbox isolation. Do NOT use in production!');
        return candidates.unsafeLocal;
    }
    const chosen = candidates[preference];
    if (chosen && (await chosen.isAvailable())) {
        return chosen;
    }
    throw new SandboxUnavailableError(`configured sandboxProvider "${preference}" is unavailable`);
}
/**
 * Cached runtime resolver that probes available sandbox backends once and
 * enforces Fail-Closed behavior on every execution request.
 */
export class SandboxProviderResolver {
    options;
    resolved;
    lastError;
    inflight;
    constructor(options) {
        this.options = options;
    }
    static fromConfig(config, extra = {}) {
        const candidates = {
            bwrap: BwrapSandboxProvider.fromConfig(config),
            landlock: LandlockSandboxProvider.fromConfig(config),
            docker: config.sandboxProvider === 'docker' && extra.dockerProvider
                ? extra.dockerProvider
                : undefined,
            podman: config.sandboxProvider === 'podman' && extra.dockerProvider
                ? extra.dockerProvider
                : undefined,
            unsafeLocal: config.allowUnsafeLocalExec
                ? UnsafeLocalSandboxProvider.fromConfig(config)
                : undefined,
        };
        return new SandboxProviderResolver({
            preference: config.sandboxProvider,
            allowUnsafeLocalExec: config.allowUnsafeLocalExec,
            candidates,
            logger: extra.logger,
        });
    }
    async requireProvider() {
        if (this.resolved)
            return this.resolved;
        if (this.lastError)
            throw this.lastError;
        if (!this.inflight) {
            this.inflight = resolveSandboxProvider(this.options)
                .then((provider) => {
                this.resolved = provider;
                return provider;
            })
                .catch((err) => {
                const wrapped = err instanceof SandboxUnavailableError
                    ? err
                    : new SandboxUnavailableError(err instanceof Error ? err.message : String(err));
                this.lastError = wrapped;
                throw wrapped;
            })
                .finally(() => {
                this.inflight = undefined;
            });
        }
        return this.inflight;
    }
    async tryResolve() {
        try {
            const provider = await this.requireProvider();
            return { provider };
        }
        catch (err) {
            return {
                provider: null,
                error: err instanceof SandboxUnavailableError
                    ? err
                    : new SandboxUnavailableError(err instanceof Error ? err.message : String(err)),
            };
        }
    }
    getCachedName() {
        return this.resolved?.name;
    }
    resetCache() {
        this.resolved = undefined;
        this.lastError = undefined;
    }
}
//# sourceMappingURL=resolver.js.map