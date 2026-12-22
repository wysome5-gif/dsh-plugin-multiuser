/**
 * Minimal ambient contracts matching DeepSeek Harness 0.3.0-rc.4 runtime APIs.
 * Verified directly against /Applications/DeepSeek Harness.app/Contents/Resources/app.asar.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';

export interface DshOwnerPrincipal {
  readonly kind: 'owner';
}

export interface DshCustomPrincipal {
  readonly kind: string;
  readonly [key: string]: unknown;
}

export type DshPrincipal = DshOwnerPrincipal | DshCustomPrincipal;

export interface DshPeerScope {
  readonly id: string;
  readonly ctx: DshContext;
  readonly principal: DshPrincipal;
  readonly interactions: 'answer' | 'none';
  readonly signal: AbortSignal;
  dispose(): Promise<void>;
}

export interface DshTrustRequest {
  readonly headers: Headers | Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly signal?: AbortSignal | undefined;
  readonly socket?: { readonly destroyed: boolean } | undefined;
  readonly method?: string | undefined;
  readonly url?: string | undefined;
}

export interface DshAuthenticationProvider {
  authenticate(request: DshTrustRequest): DshPeerScope | undefined;
}

export interface DshConnectionAuthentication {
  register(provider: DshAuthenticationProvider): () => Promise<void>;
  authenticate(request: DshTrustRequest): { readonly peer: DshPeerScope } | { readonly rejection: 401 | 403 | 503 };
}

export interface DshRpcFailure {
  readonly code: string;
  readonly message: string;
  readonly details: object;
}

export type DshRpcHandlerResult =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: DshRpcFailure };

export type DshRpcHandler = (
  endpoint: string,
  payload: unknown,
  signal: AbortSignal,
  peer: DshPeerScope,
) => Promise<DshRpcHandlerResult>;

export interface DshConnectionRpc {
  handle(channel: string, handler: DshRpcHandler): () => Promise<void>;
  intercept(
    channel: '/api',
    matches: (endpoint: string) => boolean,
    handler: DshRpcHandler,
  ): () => Promise<void>;
}

export interface DshConnectionService {
  readonly authentication: DshConnectionAuthentication;
  readonly rpc: DshConnectionRpc;
  createPeer(options: { readonly principal: DshPrincipal; readonly interactions?: 'answer' | 'none' }): DshPeerScope;
}

export type DshIndexInjection =
  | { kind: 'global'; name: string; value: unknown }
  | { kind: 'script'; placement: 'head' | 'body'; text: string }
  | { kind: 'script-src'; placement: 'head' | 'body'; src: string }
  | { kind: 'script-preload'; src: string }
  | { kind: 'style'; text: string }
  | { kind: 'html'; placement: 'head' | 'body'; html: string };

export interface DshWebRoute {
  kind: 'exact' | 'prefix';
  path: string;
  auth?: 'anonymous' | 'required' | 'deny';
  handler: (req: IncomingMessage, res: ServerResponse, peer?: DshPeerScope) => void | Promise<void>;
}

export interface DshWebServerService {
  readonly protocol: string;
  readonly port?: number;
  register(route: DshWebRoute): () => void;
}

export type DshRemoteAccessDecision =
  | { readonly kind: 'allow' }
  | { readonly kind: 'deny'; readonly reason: string };

export interface DshRemoteAccessResource {
  readonly kind: string;
  readonly id?: string;
}

export interface DshRemoteAccessRole {
  readonly name: string;
  readonly resource: string;
  readonly actions: readonly string[];
}

export interface DshRemoteAccessBinding {
  readonly role: DshRemoteAccessRole;
  readonly resource: DshRemoteAccessResource;
  condition?(request: {
    readonly action: string;
    readonly resource: DshRemoteAccessResource;
    readonly args?: Readonly<Record<string, unknown>>;
  }): DshRemoteAccessDecision;
}

export interface DshRemoteAccessRequest {
  readonly principal: DshPrincipal;
  readonly action: string;
  readonly resources: readonly DshRemoteAccessResource[];
  readonly args?: Readonly<Record<string, unknown>>;
}

export interface DshRemoteAccessPolicy {
  bindings(principal: DshPrincipal): readonly DshRemoteAccessBinding[];
  explain?(request: DshRemoteAccessRequest): string | undefined;
}

export interface DshRemoteAccessService {
  registerPolicy(kind: string, policy: DshRemoteAccessPolicy): () => void;
  invalidate(principal?: DshPrincipal): void;
  decide(request: DshRemoteAccessRequest): DshRemoteAccessDecision;
  allows(resource: DshRemoteAccessResource): boolean;
}

export interface DshToolEntry {
  readonly name: string;
  readonly pluginId?: string;
  readonly source?: string;
  readonly execute?: (...args: unknown[]) => Promise<unknown>;
}

export interface DshAgentLike {
  readonly id?: string;
  readonly sessionId?: string;
  readonly session?: {
    readonly id?: string;
    readonly meta?: Record<string, unknown>;
    append?(event: string, data: Record<string, unknown>): void;
  };
  readonly ctx?: DshContext;
  readonly model?: {
    readonly provider?: string;
    readonly model?: string;
  };
  tools?: {
    list?(): readonly DshToolEntry[];
    unregister?(name: string): void;
    delete?(name: string): void;
    restrict?(allowed: readonly string[]): void;
  };
  skills?: {
    list?(): readonly { readonly name: string; readonly pluginId?: string }[];
    unregister?(name: string): void;
    delete?(name: string): void;
  };
}

export interface DshLogger {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
  debug(...args: unknown[]): void;
}

export interface DshContext {
  readonly logger: DshLogger;
  readonly connection?: DshConnectionService;
  readonly 'connection.authentication'?: DshConnectionAuthentication;
  readonly webServer?: DshWebServerService;
  readonly remoteAccess?: DshRemoteAccessService;
  readonly sandboxPolicy?: {
    resolve?(req: unknown): { mode: string; workspaceRoot: string };
    [key: string]: unknown;
  };
  readonly toolExecHosts?: {
    register?(provider: unknown): () => void;
    bind?(sessionId: string, handle: unknown): void;
    [key: string]: unknown;
  };
  get<T = unknown>(name: string): T | undefined;
  effect(fn: () => (() => void | Promise<void>) | void, label?: string): () => Promise<void>;
  inject(deps: readonly string[], fn: (scope: DshContext) => void | Promise<void>): void;
  on(event: 'webserver/request', listener: (req: IncomingMessage, res: ServerResponse, next: () => Promise<void>) => Promise<void>): () => void;
  on(event: 'webserver/upgrade', listener: (req: IncomingMessage, socket: Duplex, head: Buffer, peer: DshPeerScope | undefined, next: () => Promise<void>) => Promise<void>): () => void;
  on(event: 'webserver/index-inject', listener: (table: DshIndexInjection[], peer: DshPeerScope) => void): () => void;
  on(event: 'agent/created', listener: (payload: DshAgentLike | { readonly agent: DshAgentLike }) => void | Promise<void>, options?: { prepend?: boolean } | boolean): () => void;
  on(event: 'agent/pre-step', listener: (agent: DshAgentLike, step?: unknown) => void | Promise<void>): () => void;
  on(event: 'agent/request', listener: (agent: DshAgentLike, req?: unknown) => void | Promise<void>): () => void;
  on(event: 'agent/disposed', listener: (agent: DshAgentLike) => void | Promise<void>): () => void;
  on(event: string, listener: (...args: any[]) => any, options?: { prepend?: boolean } | boolean): () => void;
}
