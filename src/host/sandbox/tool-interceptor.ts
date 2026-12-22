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

/** Tools routed directly into the user's isolated container sandbox (`dsh-sbx-<userId>`). */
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

/** Rewrite occurrences of the user's host workspace path inside shell commands to `/workspace`. */
function rewriteHostWorkspaceInCommand(cmd: string, hostWorkspacePath: string): string {
  const hostWs = path.resolve(hostWorkspacePath);
  const hostWsReal = safeRealpath(hostWs);
  let out = cmd;
  for (const prefix of new Set([hostWs, hostWsReal])) {
    if (prefix && prefix !== '/workspace' && out.includes(prefix)) {
      out = out.replaceAll(prefix, '/workspace');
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

/**
 * Execute a single tool call strictly inside the user's container sandbox.
 * NEVER touches the host filesystem or spawns host shells.
 */
export async function executeToolInSandbox(options: {
  name: string;
  args: unknown;
  hostWorkspacePath: string;
  handle: ContainerExecHandle;
  signal?: AbortSignal;
}): Promise<DshToolExecutionResult> {
  const { name, args, hostWorkspacePath, handle, signal } = options;
  const rec = isRecord(args) ? args : {};

  try {
    // ---- Shell execution tools ----
    if (name === 'bash' || name === 'sh' || name === 'shell' || name === 'exec' || name === 'pwsh' || name === 'powershell') {
      const rawCmd = typeof rec.command === 'string' ? rec.command : typeof rec.cmd === 'string' ? rec.cmd : '';
      if (!rawCmd.trim()) return errResult('sandbox: empty command', 'INVALID_ARGS');
      if (rec.run_in_background === true) {
        return errResult('sandbox: run_in_background is not supported in container sandbox mode yet', 'SANDBOX_UNSUPPORTED');
      }
      const rawWorkdir = typeof rec.workdir === 'string' ? rec.workdir : typeof rec.cwd === 'string' ? rec.cwd : undefined;
      const cwd = rawWorkdir ? translatePathToContainer(rawWorkdir, hostWorkspacePath) : '/workspace';
      const cmd = rewriteHostWorkspaceInCommand(rawCmd, hostWorkspacePath);
      const timeoutMs =
        typeof rec.timeoutMs === 'number' && Number.isFinite(rec.timeoutMs) && rec.timeoutMs > 0
          ? Math.min(rec.timeoutMs, 300_000)
          : 60_000;

      const res = await handle.execCommand(cmd, { cwd, timeoutMs, signal });
      const parts: string[] = [`[sandbox:${handle.containerName} cwd=${cwd} exit=${res.exitCode}]`];
      if (res.stdout) parts.push(res.stdout.replace(/\n$/, ''));
      if (res.stderr) parts.push(`[stderr]\n${res.stderr.replace(/\n$/, '')}`);
      const combined = parts.join('\n');
      return okResult(combined, {
        kind: 'foreground',
        cwd,
        exitCode: Number.isInteger(res.exitCode) ? res.exitCode : 1,
        signal: null,
        timedOut: false,
        aborted: false,
        timeoutMs,
        stdout: { text: res.stdout, truncated: false },
        stderr: { text: res.stderr, truncated: false },
      });
    }

    // ---- File Read ----
    if (name === 'read' || name === 'fs_read') {
      const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
      if (!rawPath) return errResult('sandbox: file_path is required', 'INVALID_ARGS');
      const containerPath = translatePathToContainer(rawPath, hostWorkspacePath);
      const content = await handle.readFile(containerPath);
      const lines = content.split('\n');
      const offset = typeof rec.offset === 'number' && rec.offset > 0 ? Math.floor(rec.offset) : 1;
      const limit = typeof rec.limit === 'number' && rec.limit > 0 ? Math.floor(rec.limit) : lines.length;
      const slice = lines.slice(offset - 1, offset - 1 + limit);
      const numbered = slice.map((l, idx) => `${offset + idx}\t${l}`).join('\n');
      return okResult(numbered, {
        path: containerPath,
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
      const containerPath = translatePathToContainer(rawPath, hostWorkspacePath);
      let before: string | null = null;
      try {
        before = await handle.readFile(containerPath);
      } catch {
        before = null;
      }
      await handle.writeFile(containerPath, content);
      const operation: 'create' | 'update' = before === null ? 'create' : 'update';
      return okResult(`Wrote ${Buffer.byteLength(content, 'utf8')} bytes to ${containerPath} (sandbox)`, {
        path: containerPath,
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
      const containerPath = translatePathToContainer(rawPath, hostWorkspacePath);
      const existing = await handle.readFile(containerPath);
      if (!existing.includes(oldStr)) {
        return errResult(`sandbox: old_string not found in ${containerPath}`, 'EDIT_NOT_FOUND');
      }
      const next = replaceAll ? existing.replaceAll(oldStr, newStr) : existing.replace(oldStr, newStr);
      await handle.writeFile(containerPath, next);
      return okResult(`Updated ${containerPath} (sandbox)`, {
        path: containerPath,
        before: existing,
        after: next,
      });
    }

    // ---- Glob ----
    if (name === 'glob') {
      const pattern = typeof rec.pattern === 'string' ? rec.pattern : '*';
      const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
      const cwd = rawPath ? translatePathToContainer(rawPath, hostWorkspacePath) : '/workspace';
      // Prefer rg --files, fallback to POSIX find inside container
      const cmd = `if command -v rg >/dev/null 2>&1; then rg --files --hidden --glob '!.git' --glob ${shellQuote(pattern)} .; else find . -maxdepth 6 -not -path '*/.git*' -name ${shellQuote(pattern)}; fi | head -n 200`;
      const res = await handle.execCommand(cmd, { cwd, signal });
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
      const cwd = rawPath ? translatePathToContainer(rawPath, hostWorkspacePath) : '/workspace';
      const cmd = `if command -v rg >/dev/null 2>&1; then rg -n --no-heading --color=never -- ${shellQuote(pattern)} .; else grep -rn -- ${shellQuote(pattern)} .; fi | head -n 250`;
      const res = await handle.execCommand(cmd, { cwd, signal });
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
      const cwd = rawPath ? translatePathToContainer(rawPath, hostWorkspacePath) : '/workspace';
      const res = await handle.execCommand('ls -la', { cwd, signal });
      return okResult(res.stdout.trim());
    }

    // ---- Fail closed for unsupported host-local tools (apply_patch, terminal) ----
    return errResult(
      `sandbox: tool "${name}" is disabled in isolated container mode; please use bash/read/write/edit/glob/grep inside /workspace`,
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
 *    tool body runs and executed strictly inside `dsh-sbx-<userId>` (fail-closed!).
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
        reason: '普通用户已锁定在隔离容器沙箱中，禁止申请 danger-full-access 提权',
      };
    }

    // Phase 1 lockdown when container sandbox is disabled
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
        reason: `当前未启用容器沙箱，普通用户禁止调用 "${name}"`,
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

    // Fail closed if sandbox is disabled or provider missing — NEVER fall through to host!
    if (!deps.config.sandboxEnabled || !deps.execHostProvider) {
      deps.repo.writeAuditLog({
        userId: owner.userId,
        action: 'sandbox.exec.block',
        target: name,
        result: 'deny',
        meta: { reason: 'sandbox-not-available' },
      });
      return errResult(`sandbox: container sandbox unavailable; host execution blocked for "${name}"`, 'SANDBOX_UNAVAILABLE');
    }

    const handle = deps.execHostProvider.handleForUser(owner.userId);
    deps.repo.writeAuditLog({
      userId: owner.userId,
      action: 'sandbox.exec',
      target: name,
      result: 'allow',
      meta: { container: handle.containerName },
    });

    // Short-circuit `next()` completely: host tool body NEVER runs!
    return executeToolInSandbox({
      name,
      args: exec.arguments,
      hostWorkspacePath: owner.workspacePath,
      handle,
      signal: exec.signal,
    });
  };

  return { preExecute, aroundExecute };
}
