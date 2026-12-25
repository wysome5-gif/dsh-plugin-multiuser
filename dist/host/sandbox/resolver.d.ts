import type { ResolvedMultiuserConfig, SandboxProviderPreference } from '../../shared/types.js';
import { DockerSandboxProvider } from './docker-provider.js';
import { SandboxUnavailableError, type SandboxProvider } from './provider.js';
export interface SandboxProviderCandidates {
    readonly bwrap?: SandboxProvider;
    readonly landlock?: SandboxProvider;
    readonly docker?: SandboxProvider;
    readonly podman?: SandboxProvider;
    readonly unsafeLocal?: SandboxProvider;
}
export interface ResolveSandboxProviderOptions {
    readonly preference: SandboxProviderPreference;
    readonly allowUnsafeLocalExec: boolean;
    readonly candidates: SandboxProviderCandidates;
    readonly logger?: {
        warn(...args: unknown[]): void;
        info?(...args: unknown[]): void;
    };
}
/**
 * Resolve the active `SandboxProvider` using strict Fail-Closed semantics:
 * - `'auto'` (default): `bwrap` -> `landlock` -> (optional dev `unsafe-local` ONLY if
 *   `ALLOW_UNSAFE_LOCAL_EXEC=true`) -> Fail-Closed (`SandboxUnavailableError`).
 *   Legacy `docker` / `podman` are NEVER auto-selected.
 * - Explicit `'bwrap' | 'landlock' | 'docker' | 'podman'`: probe only that provider;
 *   never silently fall back to bare host execution.
 * - Explicit `'unsafe-local'`: requires `allowUnsafeLocalExec === true`.
 */
export declare function resolveSandboxProvider(options: ResolveSandboxProviderOptions): Promise<SandboxProvider>;
/**
 * Cached runtime resolver that probes available sandbox backends once and
 * enforces Fail-Closed behavior on every execution request.
 */
export declare class SandboxProviderResolver {
    private readonly options;
    private resolved;
    private lastError;
    private inflight;
    constructor(options: ResolveSandboxProviderOptions);
    static fromConfig(config: ResolvedMultiuserConfig, extra?: {
        dockerProvider?: DockerSandboxProvider;
        logger?: {
            warn(...args: unknown[]): void;
            info?(...args: unknown[]): void;
        };
    }): SandboxProviderResolver;
    requireProvider(): Promise<SandboxProvider>;
    tryResolve(): Promise<{
        provider: SandboxProvider | null;
        error?: SandboxUnavailableError;
    }>;
    getCachedName(): string | undefined;
    resetCache(): void;
}
