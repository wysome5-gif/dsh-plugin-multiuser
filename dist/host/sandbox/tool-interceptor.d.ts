import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshAgentLike } from '../types/dsh-ambient.js';
import type { ContainerExecHandle, ContainerExecHostProvider } from './exec-host.js';
import { type SandboxProvider } from './provider.js';
import type { SandboxProviderResolver } from './resolver.js';
export interface DshToolExecutionInputLike {
    readonly name: string;
    readonly arguments: unknown;
    readonly agent?: DshAgentLike;
    readonly signal?: AbortSignal;
}
export type DshPreToolDecision = {
    readonly kind: 'allow';
} | {
    readonly kind: 'deny';
    readonly reason: string;
};
export interface DshToolExecutionResult {
    readonly isError: boolean;
    readonly value?: unknown;
    readonly error?: {
        readonly message: string;
        readonly code: string;
    };
    readonly content: Array<{
        readonly type: 'text';
        readonly text: string;
    }>;
}
/** Tools routed directly into the user's isolated sandbox (`bwrap` / `landlock` / optional container). */
export declare const SANDBOX_ROUTED_TOOLS: ReadonlySet<string>;
/**
 * Translate a model-supplied path into a strict container `/workspace/...` path.
 * - Relative paths resolve under `/workspace`.
 * - Paths matching the user's host `workspacePath` (e.g. advertised by DSH's system prompt)
 *   are transparently rewritten to `/workspace/...`.
 * - Paths pointing outside `/workspace` (e.g. `/etc/passwd`, `~/.dsh/.credentials.yaml`,
 *   another user's workspace) throw an explicit access-denied error for file tools.
 */
export declare function translatePathToContainer(rawPath: string | undefined, hostWorkspacePath: string): string;
/**
 * Translate a model-supplied path into a strict path inside `sandboxWsRoot`.
 * Handles both mount-namespaced providers (`bwrap`/`docker`/`podman` using `'/workspace'`)
 * and host-path providers (`landlock`/`unsafe-local` using the user's real workspace dir).
 */
export declare function translatePathForSandbox(rawPath: string | undefined, hostWorkspacePath: string, sandboxMountPath?: string): string;
/**
 * Execute a single tool call strictly inside the user's isolated sandbox.
 * Accepts either a pluggable `SandboxProvider` (preferred: `bwrap` / `landlock`)
 * or a legacy `ContainerExecHandle`. NEVER touches host files directly or spawns host shells.
 */
export declare function executeToolInSandbox(options: {
    name: string;
    args: unknown;
    hostWorkspacePath: string;
    userId?: string;
    provider?: SandboxProvider;
    handle?: ContainerExecHandle;
    signal?: AbortSignal;
}): Promise<DshToolExecutionResult>;
export interface SandboxToolGuardDeps {
    repo: MultiuserRepository;
    config: ResolvedMultiuserConfig;
    sandboxResolver?: SandboxProviderResolver;
    execHostProvider?: ContainerExecHostProvider;
    resolveOwnerByCwd?: (cwd: string | undefined) => string | undefined;
}
/**
 * Create official DSH `tools/pre-execute` and `tools/execute` waterfall guards
 * that guarantee:
 * 1. Mandatory blacklist & `danger-full-access` escalation are always blocked.
 * 2. Phase 1 (`sandboxEnabled === false`): all exec/fs tools are denied for regular users.
 * 3. Phase 2 (`sandboxEnabled === true`): all exec/fs tools are intercepted BEFORE the host
 *    tool body runs and executed strictly inside the resolved `SandboxProvider` (fail-closed!).
 */
export declare function createSandboxToolGuards(deps: SandboxToolGuardDeps): {
    preExecute: (exec: DshToolExecutionInputLike, next: () => Promise<DshPreToolDecision>) => Promise<DshPreToolDecision>;
    aroundExecute: (exec: DshToolExecutionInputLike, next: () => Promise<DshToolExecutionResult>) => Promise<DshToolExecutionResult>;
};
