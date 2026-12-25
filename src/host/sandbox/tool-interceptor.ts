import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import {
  HOST_EXEC_TOOLS,
  MANDATORY_DENY_TOOLS,
  evaluateToolPermission,
} from '../guard/agent-guard.js';
import type { DshAgentLike } from '../types/dsh-ambient.js';
import type { ContainerExecHandle, ContainerExecHostProvider } from './exec-host.js';
import {
  SandboxUnavailableError,
  type SandboxProvider,
} from './provider.js';
import type { SandboxProviderResolver } from './resolver.js';

export interface DshToolExecutionInputLike {
  readonly name: string;
  readonly arguments: unknown;
  readonly agent?: DshAgentLike;
  readonly signal?: AbortSignal;
}

export type DshPreToolDecision =
  | { readonly kind: 'allow' }
  | { readonly kind: 'deny'; readonly reason: string };

export interface DshToolExecutionResult {
  readonly isError: boolean;
  readonly value?: unknown;
  readonly error?: { readonly message: string; readonly code: string };
  readonly content: Array<{ readonly type: 'text'; readonly text: string }>;
}

/** Tools routed directly into the user's isolated sandbox (`bwrap` / `landlock` / optional container). */
export const SANDBOX_ROUTED_TOOLS: ReadonlySet<string> = new Set([
  'bash',
  'sh',
  'shell',
  'exec',
  'pwsh',
  'powershell',
  'terminal',
  'read',
  'fs_read',
  'write',
  'fs_write',
  'edit',
  'fs_edit',
  'apply_patch',
  'glob',
  'grep',
  'ls',
]);

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function safeRealpath(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/**
 * Translate a model-supplied path into a strict container `/workspace/...` path.
 * - Relative paths resolve under `/workspace`.
 * - Paths matching the user's host `workspacePath` (e.g. advertised by DSH's system prompt)
 *   are transparently rewritten to `/workspace/...`.
 * - Paths pointing outside `/workspace` (e.g. `/etc/passwd`, `~/.dsh/.credentials.yaml`,
 *   another user's workspace) throw an explicit access-denied error for file tools.
 */
export function translatePathToContainer(
  rawPath: string | undefined,
  hostWorkspacePath: string,
): string {
  if (!rawPath || !rawPath.trim()) return '/workspace';
  const trimmed = rawPath.trim();
  if (trimmed.includes('\0')) {
    throw new Error('sandbox: invalid path containing NUL byte');
  }

  // Transparently map host workspace prefix -> /workspace
  const hostWs = path.resolve(hostWorkspacePath);
  const hostWsReal = safeRealpath(hostWs);
  for (const prefix of new Set([hostWs, hostWsReal])) {
    if (trimmed === prefix) return '/workspace';
    if (trimmed.startsWith(prefix + path.sep)) {
      const rel = trimmed.slice(prefix.length + 1).split(path.sep).join('/');
      const norm = path.posix.normalize(`/workspace/${rel}`);
      if (norm !== '/workspace' && !norm.startsWith('/workspace/')) {
        throw new Error(`sandbox: access denied outside /workspace (${rawPath})`);
      }
      return norm;
    }
  }

  const candidate = trimmed.startsWith('/')
    ? path.posix.normalize(trimmed)
    : path.posix.normalize(`/workspace/${trimmed}`);
  if (candidate !== '/workspace' && !candidate.startsWith('/workspace/')) {
    throw new Error(`sandbox: access denied outside /workspace (${rawPath})`);
  }
  return candidate;
}

/**
 * Translate a model-supplied path into a strict path inside `sandboxWsRoot`.
 * Handles both mount-namespaced providers (`bwrap`/`docker`/`podman` using `'/workspace'`)
 * and host-path providers (`landlock`/`unsafe-local` using the user's real workspace dir).
 */
export function translatePathForSandbox(
  rawPath: string | undefined,
  hostWorkspacePath: string,
  sandboxMountPath?: string,
): string {
  if (sandboxMountPath === '/workspace') {
    return translatePathToContainer(rawPath, hostWorkspacePath);
  }
  const root = safeRealpath(hostWorkspacePath);
  if (!rawPath || !rawPath.trim()) return root;
  const trimmed = rawPath.trim();
  if (trimmed.includes('\0')) {
    throw new Error('sandbox: invalid path containing NUL byte');
  }
  if (trimmed === '/workspace') return root;
  if (trimmed.startsWith('/workspace/')) {
    const rel = trimmed.slice('/workspace/'.length);
    const norm = path.resolve(root, rel);
    if (norm !== root && !norm.startsWith(root + path.sep)) {
      throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
    }
    return norm;
  }
  const hostWs = path.resolve(hostWorkspacePath);
  for (const prefix of new Set([hostWs, root])) {
    if (trimmed === prefix) return root;
    if (trimmed.startsWith(prefix + path.sep)) {
      const rel = trimmed.slice(prefix.length + 1);
      const norm = path.resolve(root, rel);
      if (norm !== root && !norm.startsWith(root + path.sep)) {
        throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
      }
      return norm;
    }
  }
  const candidate = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(root, trimmed);
  if (candidate !== root && !candidate.startsWith(root + path.sep)) {
    throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
  }
  return candidate;
}

/** Rewrite occurrences of the user's host workspace path inside shell commands to `sandboxMountPath`. */
function rewriteHostWorkspaceInCommand(
  cmd: string,
  hostWorkspacePath: string,
  sandboxMountPath?: string,
): string {
  if (!sandboxMountPath) return cmd;
  const hostWs = path.resolve(hostWorkspacePath);
  const hostWsReal = safeRealpath(hostWs);
  let out = cmd;
  for (const prefix of new Set([hostWs, hostWsReal])) {
    if (prefix && prefix !== sandboxMountPath && out.includes(prefix)) {
      out = out.replaceAll(prefix, sandboxMountPath);
    }
  }
  return out;
}

function okResult(text: string, value?: unknown): DshToolExecutionResult {
  const val = value ?? text;
  return {
    isError: false,
    value: val,
    content: [{ type: 'text', text }],
  };
}

function errResult(message: string, code = 'SANDBOX_ERROR'): DshToolExecutionResult {
  return {
    isError: true,
    error: { message, code },
    content: [{ type: 'text', text: message }],
  };
}

function shellQuote(arg: string): string {
  return `'${arg.replaceAll("'", "'\\''")}'`;
}

interface UnifiedSandboxExecutor {
  readonly label: string;
  readonly sandboxMountPath?: string;
  readonly sandboxWsRoot: string;
  execCommand(
    cmd: string,
    opts?: { cwd?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<{
    exitCode: number;
    signal: NodeJS.Signals | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
    aborted: boolean;
    truncatedStdout: boolean;
    truncatedStderr: boolean;
  }>;
  readFile(targetPath: string): Promise<string>;
  writeFile(targetPath: string, content: string): Promise<void>;
}

function createProviderExecutor(
  provider: SandboxProvider,
  userId: string,
  hostWorkspacePath: string,
): UnifiedSandboxExecutor {
  const sandboxMountPath = provider.workspaceMountPath;
  const sandboxWsRoot = sandboxMountPath ?? safeRealpath(hostWorkspacePath);

  const checkReadScript =
    'rp=$(realpath -- "$2") || exit 1; case "$rp" in "$1"|"$1"/*) cat -- "$rp" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac';
  const checkWriteScript =
    'mkdir -p -- "$2" && rp=$(realpath -- "$2") || exit 1; case "$rp" in "$1"|"$1"/*) cat > "$rp/$3" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac';

  return {
    label: provider.name,
    sandboxMountPath,
    sandboxWsRoot,
    async execCommand(cmd, opts = {}) {
      const cwd = opts.cwd ?? sandboxWsRoot;
      const res = await provider.execute({
        userId,
        command: cmd,
        cwd,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
      });
      return {
        exitCode: res.exitCode,
        signal: res.signal,
        stdout: res.stdout,
        stderr: res.stderr,
        timedOut: res.timedOut,
        aborted: res.aborted,
        truncatedStdout: res.truncatedStdout,
        truncatedStderr: res.truncatedStderr,
      };
    },
    async readFile(targetPath) {
      const res = await provider.execute({
        userId,
        argv: ['/bin/sh', '-c', checkReadScript, '--', sandboxWsRoot, targetPath],
        cwd: sandboxWsRoot,
      });
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `sandbox: readFile failed (${res.exitCode})`);
      }
      return res.stdout;
    },
    async writeFile(targetPath, content) {
      const dir = path.posix.dirname(targetPath);
      const base = path.posix.basename(targetPath);
      const res = await provider.execute({
        userId,
        argv: ['/bin/sh', '-c', checkWriteScript, '--', sandboxWsRoot, dir, base],
        cwd: sandboxWsRoot,
        stdin: content,
      });
      if (res.exitCode !== 0) {
        throw new Error(res.stderr.trim() || `sandbox: writeFile failed (${res.exitCode})`);
      }
    },
  };
}

function createLegacyHandleExecutor(handle: ContainerExecHandle): UnifiedSandboxExecutor {
  return {
    label: handle.containerName,
    sandboxMountPath: '/workspace',
    sandboxWsRoot: '/workspace',
    async execCommand(cmd, opts = {}) {
      const res = await handle.execCommand(cmd, {
        cwd: opts.cwd,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
      });
      return {
        exitCode: res.exitCode,
        signal: null,
        stdout: res.stdout,
        stderr: res.stderr,
        timedOut: false,
        aborted: false,
        truncatedStdout: false,
        truncatedStderr: false,
      };
    },
    readFile: (p) => handle.readFile(p),
    writeFile: (p, c) => handle.writeFile(p, c),
  };
}

/**
 * Execute a single tool call strictly inside the user's isolated sandbox.
 * Accepts either a pluggable `SandboxProvider` (preferred: `bwrap` / `landlock`)
 * or a legacy `ContainerExecHandle`. NEVER touches host files directly or spawns host shells.
 */
export async function executeToolInSandbox(options: {
  name: string;
  args: unknown;
  hostWorkspacePath: string;
  userId?: string;
  provider?: SandboxProvider;
  handle?: ContainerExecHandle;
  signal?: AbortSignal;
}): Promise<DshToolExecutionResult> {
  const { name, args, hostWorkspacePath, signal } = options;
  const executor = options.provider
    ? createProviderExecutor(options.provider, options.userId ?? 'unknown', hostWorkspacePath)
    : options.handle
      ? createLegacyHandleExecutor(options.handle)
      : undefined;

  if (!executor) {
    return errResult('sandbox: no sandbox executor configured', 'SANDBOX_UNAVAILABLE');
  }

  const rec = isRecord(args) ? args : {};

  try {
    // ---- Shell execution tools ----
    if (name === 'bash' || name === 'sh' || name === 'shell' || name === 'exec' || name === 'pwsh' || name === 'powershell') {
      const rawCmd = typeof rec.command === 'string' ? rec.command : typeof rec.cmd === 'string' ? rec.cmd : '';
      if (!rawCmd.trim()) return errResult('sandbox: empty command', 'INVALID_ARGS');
      if (rec.run_in_background === true) {
        return errResult('sandbox: run_in_background is not supported in sandbox mode yet', 'SANDBOX_UNSUPPORTED');
      }
      const rawWorkdir = typeof rec.workdir === 'string' ? rec.workdir : typeof rec.cwd === 'string' ? rec.cwd : undefined;
      const cwd = rawWorkdir
        ? translatePathForSandbox(rawWorkdir, hostWorkspacePath, executor.sandboxMountPath)
        : executor.sandboxWsRoot;
      const cmd = rewriteHostWorkspaceInCommand(rawCmd, hostWorkspacePath, executor.sandboxMountPath);
      const timeoutMs =
        typeof rec.timeoutMs === 'number' && Number.isFinite(rec.timeoutMs) && rec.timeoutMs > 0
          ? Math.min(rec.timeoutMs, 300_000)
          : 30_000;

      const res = await executor.execCommand(cmd, { cwd, timeoutMs, signal });
      const parts: string[] = [`[sandbox:${executor.label} cwd=${cwd} exit=${res.exitCode}${res.timedOut ? ' timedOut' : ''}]`];
      if (res.stdout) parts.push(res.stdout.replace(/\n$/, ''));
      if (res.stderr) parts.push(`[stderr]\n${res.stderr.replace(/\n$/, '')}`);
      const combined = parts.join('\n');
      return okResult(combined, {
        kind: 'foreground',
        cwd,
        exitCode: Number.isInteger(res.exitCode) ? res.exitCode : 1,
        signal: res.signal,
        timedOut: res.timedOut,
        aborted: res.aborted,
        timeoutMs,
        stdout: { text: res.stdout, truncated: res.truncatedStdout },
        stderr: { text: res.stderr, truncated: res.truncatedStderr },
      });
    }

    // ---- File Read ----
    if (name === 'read' || name === 'fs_read') {
      const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
      if (!rawPath) return errResult('sandbox: file_path is required', 'INVALID_ARGS');
      const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
      const content = await executor.readFile(targetPath);
      const lines = content.split('\n');
      const offset = typeof rec.offset === 'number' && rec.offset > 0 ? Math.floor(rec.offset) : 1;
      const limit = typeof rec.limit === 'number' && rec.limit > 0 ? Math.floor(rec.limit) : lines.length;
      const slice = lines.slice(offset - 1, offset - 1 + limit);
      const numbered = slice.map((l, idx) => `${offset + idx}\t${l}`).join('\n');
      return okResult(numbered, {
        path: targetPath,
        offset,
        lines: slice.map((text, idx) => ({ number: offset + idx, text })),
        totalLines: lines.length,
      });
    }

    // ---- File Write ----
    if (name === 'write' || name === 'fs_write') {
      const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
      const content = typeof rec.content === 'string' ? rec.content : '';
      if (!rawPath) return errResult('sandbox: file_path is required', 'INVALID_ARGS');
      const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
      let before: string | null = null;
      try {
        before = await executor.readFile(targetPath);
      } catch {
        before = null;
      }
      await executor.writeFile(targetPath, content);
      const operation: 'create' | 'update' = before === null ? 'create' : 'update';
      return okResult(`Wrote ${Buffer.byteLength(content, 'utf8')} bytes to ${targetPath} (sandbox:${executor.label})`, {
        path: targetPath,
        operation,
        before,
        after: content,
      });
    }

    // ---- File Edit ----
    if (name === 'edit' || name === 'fs_edit') {
      const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
      const oldStr = typeof rec.old_string === 'string' ? rec.old_string : '';
      const newStr = typeof rec.new_string === 'string' ? rec.new_string : '';
      const replaceAll = rec.replace_all === true;
      if (!rawPath || !oldStr) return errResult('sandbox: file_path and old_string are required', 'INVALID_ARGS');
      const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
      const existing = await executor.readFile(targetPath);
      if (!existing.includes(oldStr)) {
        return errResult(`sandbox: old_string not found in ${targetPath}`, 'EDIT_NOT_FOUND');
      }
      const next = replaceAll ? existing.replaceAll(oldStr, newStr) : existing.replace(oldStr, newStr);
      await executor.writeFile(targetPath, next);
      return okResult(`Updated ${targetPath} (sandbox:${executor.label})`, {
        path: targetPath,
        before: existing,
        after: next,
      });
    }

    // ---- Glob ----
    if (name === 'glob') {
      const pattern = typeof rec.pattern === 'string' ? rec.pattern : '*';
      const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
      const cwd = rawPath
        ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
        : executor.sandboxWsRoot;
      const cmd = `if command -v rg >/dev/null 2>&1; then rg --files --hidden --glob '!.git' --glob ${shellQuote(pattern)} .; else find . -maxdepth 6 -not -path '*/.git*' -name ${shellQuote(pattern)}; fi | head -n 200`;
      const res = await executor.execCommand(cmd, { cwd, signal });
      const paths = res.stdout
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && line !== '.')
        .map((line) => (line.startsWith('./') ? line.slice(2) : line));
      return okResult(paths.join('\n') || '(no matches)', {
        root: cwd,
        paths,
      });
    }

    // ---- Grep ----
    if (name === 'grep') {
      const pattern = typeof rec.pattern === 'string' ? rec.pattern : '';
      if (!pattern) return errResult('sandbox: pattern is required', 'INVALID_ARGS');
      const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
      const cwd = rawPath
        ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
        : executor.sandboxWsRoot;
      const cmd = `if command -v rg >/dev/null 2>&1; then rg -n --no-heading --color=never -- ${shellQuote(pattern)} .; else grep -rn -- ${shellQuote(pattern)} .; fi | head -n 250`;
      const res = await executor.execCommand(cmd, { cwd, signal });
      const matches: Array<{ path: string; lineNumber: number; line: string }> = [];
      for (const rawLine of res.stdout.split('\n')) {
        if (!rawLine) continue;
        const m = /^(.*?):(\d+):(.*)$/.exec(rawLine);
        if (!m) continue;
        const file = m[1]!.startsWith('./') ? m[1]!.slice(2) : m[1]!;
        const lineNumber = Number.parseInt(m[2]!, 10);
        if (!Number.isFinite(lineNumber)) continue;
        matches.push({ path: file, lineNumber, line: m[3]! });
      }
      return okResult(res.stdout.trim() || '(no matches)', { matches });
    }

    // ---- ls ----
    if (name === 'ls') {
      const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
      const cwd = rawPath
        ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
        : executor.sandboxWsRoot;
      const res = await executor.execCommand('ls -la', { cwd, signal });
      return okResult(res.stdout.trim());
    }

    // ---- Fail closed for unsupported host-local tools (apply_patch, terminal) ----
    return errResult(
      `sandbox: tool "${name}" is disabled in isolated sandbox mode; please use bash/read/write/edit/glob/grep inside your workspace`,
      'SANDBOX_UNSUPPORTED_TOOL',
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const code = /access denied/i.test(msg) ? 'SANDBOX_ACCESS_DENIED' : 'SANDBOX_UNAVAILABLE';
    return errResult(msg, code);
  }
}

export interface SandboxToolGuardDeps {
  repo: MultiuserRepository;
  config: ResolvedMultiuserConfig;
  sandboxResolver?: SandboxProviderResolver;
  execHostProvider?: ContainerExecHostProvider;
  resolveOwnerByCwd?: (cwd: string | undefined) => string | undefined;
}

function resolveRegularUserForAgent(
  agent: DshAgentLike | undefined,
  deps: SandboxToolGuardDeps,
): { userId: string; workspacePath: string } | undefined {
  if (!agent) return undefined;
  const sid = agent.sessionId || agent.id || agent.session?.id;
  if (!sid) return undefined;

  let ownerId = deps.repo.getSessionOwner(sid);
  if (!ownerId && deps.resolveOwnerByCwd) {
    const cwd = typeof agent.session?.meta?.cwd === 'string' ? agent.session.meta.cwd : undefined;
    ownerId = deps.resolveOwnerByCwd(cwd);
  }
  if (!ownerId) return undefined;

  const user = deps.repo.getUserById(ownerId);
  if (!user || user.role === 'admin' || user.status !== 'active') return undefined;
  return { userId: user.id, workspacePath: user.workspacePath };
}

/**
 * Create official DSH `tools/pre-execute` and `tools/execute` waterfall guards
 * that guarantee:
 * 1. Mandatory blacklist & `danger-full-access` escalation are always blocked.
 * 2. Phase 1 (`sandboxEnabled === false`): all exec/fs tools are denied for regular users.
 * 3. Phase 2 (`sandboxEnabled === true`): all exec/fs tools are intercepted BEFORE the host
 *    tool body runs and executed strictly inside the resolved `SandboxProvider` (fail-closed!).
 */
export function createSandboxToolGuards(deps: SandboxToolGuardDeps) {
  const preExecute = async (
    exec: DshToolExecutionInputLike,
    next: () => Promise<DshPreToolDecision>,
  ): Promise<DshPreToolDecision> => {
    const owner = resolveRegularUserForAgent(exec.agent, deps);
    if (!owner) return next();

    const name = exec.name.trim();
    if (MANDATORY_DENY_TOOLS.has(name)) {
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'tool.deny',
        target: name,
        result: 'deny',
        meta: { reason: 'mandatory-blacklist' },
      });
      return { kind: 'deny', reason: `普通用户禁止调用系统管理类工具 "${name}"` };
    }

    // Block any escalation attempt to `danger-full-access` without popping approval dialog
    if (isRecord(exec.arguments) && exec.arguments.sandbox_permissions === 'danger-full-access') {
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'sandbox.escalation.block',
        target: name,
        result: 'deny',
        meta: { requested: 'danger-full-access' },
      });
      return {
        kind: 'deny',
        reason: '普通用户已锁定在隔离沙箱中，禁止申请 danger-full-access 提权',
      };
    }

    // Phase 1 lockdown when sandbox is disabled
    if (!deps.config.sandboxEnabled && (HOST_EXEC_TOOLS.has(name) || SANDBOX_ROUTED_TOOLS.has(name))) {
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'tool.deny',
        target: name,
        result: 'deny',
        meta: { reason: 'sandbox-disabled-phase1' },
      });
      return {
        kind: 'deny',
        reason: `当前未启用沙箱，普通用户禁止调用 "${name}"`,
      };
    }

    // Check per-user plugin/tool grant for non-sandboxed custom tools
    if (!SANDBOX_ROUTED_TOOLS.has(name) && !HOST_EXEC_TOOLS.has(name)) {
      const verdict = evaluateToolPermission(
        { name, pluginId: undefined },
        owner.userId,
        deps.repo,
        deps.config.sandboxEnabled,
      );
      if (!verdict.allowed && verdict.reason === 'mandatory-blacklist') {
        return { kind: 'deny', reason: `普通用户无权调用 "${name}"` };
      }
    }

    return next();
  };

  const aroundExecute = async (
    exec: DshToolExecutionInputLike,
    next: () => Promise<DshToolExecutionResult>,
  ): Promise<DshToolExecutionResult> => {
    const owner = resolveRegularUserForAgent(exec.agent, deps);
    if (!owner) return next();

    const name = exec.name.trim();
    if (!SANDBOX_ROUTED_TOOLS.has(name) && !HOST_EXEC_TOOLS.has(name)) {
      return next();
    }

    // Fail closed if sandbox is disabled — NEVER fall through to host!
    if (!deps.config.sandboxEnabled) {
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'sandbox.exec.block',
        target: name,
        result: 'deny',
        meta: { reason: 'sandbox-disabled' },
      });
      return errResult(`sandbox: sandbox disabled; host execution blocked for "${name}"`, 'SANDBOX_UNAVAILABLE');
    }

    // Prefer pluggable SandboxProviderResolver (`bwrap` -> `landlock` -> explicit legacy container -> Fail-Closed)
    if (deps.sandboxResolver) {
      let provider: SandboxProvider;
      try {
        provider = await deps.sandboxResolver.requireProvider();
      } catch (err) {
        const message =
          err instanceof SandboxUnavailableError
            ? err.message
            : `sandbox: unavailable (${err instanceof Error ? err.message : String(err)})`;
        deps.repo.writeAuditLog({
          userId: owner.userId,
          action: 'sandbox.exec.block',
          target: name,
          result: 'deny',
          meta: { reason: 'sandbox-not-available' },
        });
        return errResult(message, 'SANDBOX_UNAVAILABLE');
      }

      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'sandbox.exec',
        target: name,
        result: 'allow',
        meta: { provider: provider.name },
      });

      // Short-circuit `next()` completely: host tool body NEVER runs!
      return executeToolInSandbox({
        name,
        args: exec.arguments,
        userId: owner.userId,
        hostWorkspacePath: owner.workspacePath,
        provider,
        signal: exec.signal,
      });
    }

    // Backwards-compatible legacy handle path (only when caller explicitly passes execHostProvider)
    if (deps.execHostProvider) {
      const handle = deps.execHostProvider.handleForUser(owner.userId);
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'sandbox.exec',
        target: name,
        result: 'allow',
        meta: { container: handle.containerName },
      });
      return executeToolInSandbox({
        name,
        args: exec.arguments,
        hostWorkspacePath: owner.workspacePath,
        handle,
        signal: exec.signal,
      });
    }

    // Final Fail-Closed safety net
    deps.repo.writeAuditLog({
      userId: owner.userId,
      action: 'sandbox.exec.block',
      target: name,
      result: 'deny',
      meta: { reason: 'no-provider-configured' },
    });
    return errResult(`sandbox: sandbox unavailable; host execution blocked for "${name}"`, 'SANDBOX_UNAVAILABLE');
  };

  return { preExecute, aroundExecute };
}
