import type { MultiuserRepository } from '../db/repository.js';
import type { DshPeerScope, DshRpcHandlerResult } from '../types/dsh-ambient.js';
import type { QuotaGuard } from './quota-guard.js';
export interface RpcGuardResult {
    readonly allow: boolean;
    readonly status?: 403 | 429;
    readonly code?: string;
    readonly message?: string;
}
/** Recursively redact sensitive credential/API key fields from settings payloads. */
export declare function redactSecrets<T>(value: T): T;
/** Filter a model catalog list down to models granted to the given user. */
export declare function filterModelCatalogForUser<T>(catalog: T, userId: string, repo: MultiuserRepository): T;
/** Filter a session list down to sessions owned by the given user in `sessions_acl`. */
export declare function filterSessionsForUser<T>(payload: T, userId: string, repo: MultiuserRepository): T;
/** Normalize RPC endpoint names (`foo.bar` or `foo/bar` -> `foo/bar`). */
export declare function normalizeEndpoint(endpoint: string): string;
/**
 * Evaluate a single RPC call for authorization (used by `connection.rpc.intercept`
 * and directly testable in unit/integration tests).
 */
export declare function evaluateRpcAccess(options: {
    endpoint: string;
    payload: unknown;
    peer: DshPeerScope;
    repo: MultiuserRepository;
    quotaGuard: QuotaGuard;
}): RpcGuardResult;
/** Match endpoints that the defense-in-depth `connection.rpc.intercept('/api', ...)` should guard. */
export declare function shouldInterceptRpcEndpoint(endpoint: string): boolean;
export declare function toRpcFailure(result: RpcGuardResult): DshRpcHandlerResult;
