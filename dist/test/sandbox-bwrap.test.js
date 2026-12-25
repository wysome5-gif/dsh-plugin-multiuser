import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { resolveConfig } from '../host/config.js';
import { MultiuserRepository } from '../host/db/repository.js';
import { BwrapSandboxProvider, buildBwrapArgs } from '../host/sandbox/bwrap-provider.js';
import { buildLandlockArgs, buildLandlockEnv } from '../host/sandbox/landlock-provider.js';
import { spawnWithLimits, wrapWithPrlimit, } from '../host/sandbox/process-runner.js';
import { SandboxUnavailableError, filterExtraEnv, } from '../host/sandbox/provider.js';
import { SandboxProviderResolver, resolveSandboxProvider, } from '../host/sandbox/resolver.js';
import { createSandboxToolGuards, executeToolInSandbox } from '../host/sandbox/tool-interceptor.js';
import { commandNeedsPythonVenv, ensureUserPythonVenv, normalizeVenvShebangs, } from '../host/sandbox/venv.js';
import { ensureUserDirectories } from '../host/storage/paths.js';
function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
function makeFakeProvider(name, available) {
    return {
        name,
        isAvailable: async () => available,
        execute: async (opts) => ({
            exitCode: 0,
            signal: null,
            stdout: `ok:${name}:${opts.userId}`,
            stderr: '',
            timedOut: false,
            aborted: false,
            truncatedStdout: false,
            truncatedStderr: false,
            provider: name,
        }),
    };
}
test('buildBwrapArgs enforces read-only system mounts, user binds, --unshare-net, and --clearenv whitelist', () => {
    const args = buildBwrapArgs({
        workspaceDir: '/data/users/u_alice/workspace',
        venvDir: '/data/users/u_alice/venv',
        argv: ['/bin/sh', '-c', 'echo hi'],
        extraEnv: {
            DEEPSEEK_API_KEY: 'sk-should-be-dropped',
            DB_PASSWORD: 'secret',
            CUSTOM_SAFE_FLAG: 'yes',
        },
    });
    const joined = args.join(' ');
    assert.ok(joined.includes('--ro-bind /usr /usr'));
    assert.ok(joined.includes('--ro-bind /bin /bin'));
    assert.ok(joined.includes('--ro-bind /lib /lib'));
    assert.ok(joined.includes('--ro-bind-try /lib64 /lib64'));
    assert.ok(joined.includes('--ro-bind-try /etc/ssl /etc/ssl'));
    assert.ok(joined.includes('--bind /data/users/u_alice/workspace /workspace'));
    assert.ok(joined.includes('--bind /data/users/u_alice/venv /venv'));
    assert.ok(joined.includes('--chdir /workspace'));
    assert.ok(joined.includes('--tmpfs /tmp'));
    assert.ok(joined.includes('--proc /proc'));
    assert.ok(joined.includes('--dev /dev'));
    assert.ok(joined.includes('--unshare-pid'));
    assert.ok(joined.includes('--unshare-ipc'));
    assert.ok(joined.includes('--unshare-uts'));
    assert.ok(joined.includes('--die-with-parent'));
    assert.ok(joined.includes('--unshare-net'));
    assert.ok(!joined.includes('/etc/resolv.conf'));
    assert.ok(joined.includes('--clearenv'));
    assert.ok(joined.includes('--setenv PATH /venv/bin:/usr/bin:/bin'));
    assert.ok(joined.includes('--setenv HOME /workspace'));
    assert.ok(joined.includes('--setenv VIRTUAL_ENV /venv'));
    assert.ok(joined.includes('--setenv LANG C.UTF-8'));
    assert.ok(joined.includes('--setenv PYTHONUNBUFFERED 1'));
    assert.ok(joined.includes('--setenv CUSTOM_SAFE_FLAG yes'));
    assert.ok(!joined.includes('DEEPSEEK_API_KEY'));
    assert.ok(!joined.includes('sk-should-be-dropped'));
    assert.ok(!joined.includes('DB_PASSWORD'));
    assert.equal(args.slice(-4).join(' '), '-- /bin/sh -c echo hi');
    const netArgs = buildBwrapArgs({
        workspaceDir: '/data/users/u_alice/workspace',
        venvDir: '/data/users/u_alice/venv',
        allowNetwork: true,
        argv: ['true'],
    });
    assert.ok(!netArgs.includes('--unshare-net'));
    assert.ok(netArgs.join(' ').includes('--ro-bind-try /etc/resolv.conf /etc/resolv.conf'));
});
test('buildLandlockArgs and buildLandlockEnv enforce strict multi-user allow-list without --ro /', () => {
    const args = buildLandlockArgs({
        workspaceDir: '/data/users/u_bob/workspace',
        venvDir: '/data/users/u_bob/venv',
        tmpDir: '/data/users/u_bob/tmp',
        allowNetwork: false,
        argv: ['python3', '-V'],
        existsFn: (p) => ['/usr', '/bin', '/lib', '/etc/ssl', '/etc/resolv.conf', '/dev/null'].includes(p),
    });
    // MUST NEVER grant read access to '/'
    for (let i = 0; i < args.length - 1; i++) {
        if (args[i] === '--ro') {
            assert.notEqual(args[i + 1], '/');
        }
    }
    assert.ok(args.join(' ').includes('--rw /data/users/u_bob/workspace'));
    assert.ok(args.join(' ').includes('--rw /data/users/u_bob/venv'));
    assert.ok(args.join(' ').includes('--rw /data/users/u_bob/tmp'));
    assert.ok(!args.join(' ').includes('/etc/resolv.conf'));
    const env = buildLandlockEnv({
        workspaceDir: '/data/users/u_bob/workspace',
        venvDir: '/data/users/u_bob/venv',
        tmpDir: '/data/users/u_bob/tmp',
    }, { OPENAI_API_KEY: 'sk-leak', SAFE_VAR: '1' });
    assert.equal(env.HOME, '/data/users/u_bob/workspace');
    assert.equal(env.TMPDIR, '/data/users/u_bob/tmp');
    assert.equal(env.VIRTUAL_ENV, '/data/users/u_bob/venv');
    assert.equal(env.PATH, '/data/users/u_bob/venv/bin:/usr/bin:/bin');
    assert.equal(env.SAFE_VAR, '1');
    assert.equal('OPENAI_API_KEY' in env, false);
    assert.deepEqual(filterExtraEnv({ SESSION_KEY: 'x', GOOD_NAME: 'ok' }), { GOOD_NAME: 'ok' });
});
test('resolveSandboxProvider honors auto order, Fail-Closed default, explicit docker, and ALLOW_UNSAFE_LOCAL_EXEC', async () => {
    // 1. bwrap preferred over landlock
    const p1 = await resolveSandboxProvider({
        preference: 'auto',
        allowUnsafeLocalExec: false,
        candidates: {
            bwrap: makeFakeProvider('bwrap', true),
            landlock: makeFakeProvider('landlock', true),
            docker: makeFakeProvider('docker', true),
        },
    });
    assert.equal(p1.name, 'bwrap');
    // 2. falls back to landlock when bwrap unavailable
    const p2 = await resolveSandboxProvider({
        preference: 'auto',
        allowUnsafeLocalExec: false,
        candidates: {
            bwrap: makeFakeProvider('bwrap', false),
            landlock: makeFakeProvider('landlock', true),
            docker: makeFakeProvider('docker', true),
        },
    });
    assert.equal(p2.name, 'landlock');
    // 3. NEVER auto-falls back to docker or bare host — fails closed with install hint
    await assert.rejects(() => resolveSandboxProvider({
        preference: 'auto',
        allowUnsafeLocalExec: false,
        candidates: {
            bwrap: makeFakeProvider('bwrap', false),
            landlock: makeFakeProvider('landlock', false),
            docker: makeFakeProvider('docker', true),
            unsafeLocal: makeFakeProvider('unsafe-local', true),
        },
    }), (err) => {
        assert.ok(err instanceof SandboxUnavailableError);
        assert.equal(err.code, 'SANDBOX_UNAVAILABLE');
        assert.match(err.message, /sudo apt install bubblewrap/);
        return true;
    });
    // 4. Explicit ALLOW_UNSAFE_LOCAL_EXEC=true enables unsafe-local fallback
    const p4 = await resolveSandboxProvider({
        preference: 'auto',
        allowUnsafeLocalExec: true,
        candidates: {
            bwrap: makeFakeProvider('bwrap', false),
            landlock: makeFakeProvider('landlock', false),
            unsafeLocal: makeFakeProvider('unsafe-local', true),
        },
    });
    assert.equal(p4.name, 'unsafe-local');
    // 5. Explicit docker works when available, fails closed when unavailable
    const p5 = await resolveSandboxProvider({
        preference: 'docker',
        allowUnsafeLocalExec: false,
        candidates: { docker: makeFakeProvider('docker', true) },
    });
    assert.equal(p5.name, 'docker');
    await assert.rejects(() => resolveSandboxProvider({
        preference: 'docker',
        allowUnsafeLocalExec: false,
        candidates: { docker: makeFakeProvider('docker', false) },
    }), SandboxUnavailableError);
});
test('wrapWithPrlimit, output byte truncation, and process-group timeout kill work reliably', async () => {
    const wrapped = wrapWithPrlimit('bwrap', ['--unshare-net', '--', 'true'], {
        memoryLimitBytes: 512 * 1024 * 1024,
        maxProcs: 32,
        cpuLimitSec: 15,
    });
    assert.equal(wrapped.binary, 'prlimit');
    assert.deepEqual(wrapped.args.slice(0, 5), [
        `--as=${512 * 1024 * 1024}`,
        '--nproc=32',
        '--cpu=15',
        '--',
        'bwrap',
    ]);
    // Output truncation check
    const noisy = await spawnWithLimits({
        binary: process.execPath,
        args: ['-e', 'process.stdout.write("A".repeat(20000)); process.stderr.write("B".repeat(20000));'],
        env: { PATH: process.env.PATH ?? '/usr/bin:/bin' },
        maxOutputBytes: 2048,
        timeoutMs: 5000,
    });
    assert.equal(noisy.exitCode, 0);
    assert.equal(noisy.truncatedStdout, true);
    assert.equal(noisy.truncatedStderr, true);
    assert.equal(Buffer.byteLength(noisy.stdout, 'utf8'), 2048);
    assert.equal(Buffer.byteLength(noisy.stderr, 'utf8'), 2048);
    // Process-group timeout & child cleanup check
    const tmp = makeTempDir('dsh-pg-kill-');
    const pidFile = path.join(tmp, 'child.pid');
    try {
        const res = await spawnWithLimits({
            binary: '/bin/sh',
            args: ['-c', `sleep 30 & echo $! > "${pidFile}"; wait`],
            env: { PATH: process.env.PATH ?? '/usr/bin:/bin' },
            timeoutMs: 400,
        });
        assert.equal(res.timedOut, true);
        const childPid = Number.parseInt(fs.readFileSync(pidFile, 'utf8').trim(), 10);
        assert.ok(Number.isFinite(childPid) && childPid > 0);
        await new Promise((r) => setTimeout(r, 250));
        assert.throws(() => process.kill(childPid, 0), { code: 'ESRCH' });
    }
    finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
test('ensureUserPythonVenv prefers uv, falls back to python3 -m venv, is idempotent, and normalizes shebangs', async () => {
    const tmp = makeTempDir('dsh-venv-unit-');
    try {
        assert.equal(commandNeedsPythonVenv('python3 script.py'), true);
        assert.equal(commandNeedsPythonVenv('pip install numpy'), true);
        assert.equal(commandNeedsPythonVenv('ls -la'), false);
        // 1. uv preferred
        const calls = [];
        const uvRunner = {
            which: (name) => (name === 'uv' ? '/fake/bin/uv' : '/usr/bin/python3'),
            exists: (p) => p === '/usr/bin/python3' || fs.existsSync(p),
            run: (bin, args) => {
                calls.push(`${bin} ${args.join(' ')}`);
                const targetVenv = args[args.length - 1];
                fs.mkdirSync(path.join(targetVenv, 'bin'), { recursive: true });
                fs.writeFileSync(path.join(targetVenv, 'pyvenv.cfg'), 'home = /usr/bin\n');
                fs.writeFileSync(path.join(targetVenv, 'bin', 'python3'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
                fs.writeFileSync(path.join(targetVenv, 'bin', 'pip'), `#!${targetVenv}/bin/python3\nprint("pip")\n`, { mode: 0o755 });
                return { status: 0, stderr: '' };
            },
        };
        const r1 = await ensureUserPythonVenv(tmp, 'u_alice', { runner: uvRunner });
        assert.equal(r1.created, true);
        assert.equal(r1.tool, 'uv');
        assert.match(calls[0], /uv venv --seed --python \/usr\/bin\/python3/);
        // Shebang rewritten for bwrap/landlock portability
        const pipText = fs.readFileSync(path.join(r1.binDir, 'pip'), 'utf8');
        assert.ok(pipText.startsWith('#!/usr/bin/env python3\n'));
        // Second call is idempotent
        const r2 = await ensureUserPythonVenv(tmp, 'u_alice', { runner: uvRunner });
        assert.equal(r2.created, false);
        assert.equal(r2.tool, 'existing');
        assert.equal(calls.length, 1);
        // 2. Standalone normalizeVenvShebangs check
        const customVenv = path.join(tmp, 'u_bob', 'venv');
        fs.mkdirSync(path.join(customVenv, 'bin'), { recursive: true });
        fs.writeFileSync(path.join(customVenv, 'bin', 'tool'), `#!${customVenv}/bin/python\npass\n`);
        assert.equal(normalizeVenvShebangs(path.join(customVenv, 'bin'), customVenv), 1);
        assert.ok(fs.readFileSync(path.join(customVenv, 'bin', 'tool'), 'utf8').startsWith('#!/usr/bin/env python3\n'));
    }
    finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
test('createSandboxToolGuards fails closed without invoking next() when no sandbox provider is available', async () => {
    const tmp = makeTempDir('dsh-failclosed-');
    try {
        const config = resolveConfig({
            dataDir: tmp,
            sandboxEnabled: true,
            sandboxProvider: 'auto',
            allowUnsafeLocalExec: false,
        });
        const repo = new MultiuserRepository(':memory:');
        const wsDirs = ensureUserDirectories(config.usersDir, 'u_user1');
        repo.createUser({
            id: 'u_user1',
            username: 'user1',
            passwordHash: 'hash',
            role: 'user',
            workspacePath: wsDirs.workspaceDir,
            dailyTokenLimit: 0,
            mustChangePassword: false,
        });
        repo.assignSessionOwner('s_user1', 'u_user1');
        const resolver = new SandboxProviderResolver({
            preference: 'auto',
            allowUnsafeLocalExec: false,
            candidates: {
                bwrap: makeFakeProvider('bwrap', false),
                landlock: makeFakeProvider('landlock', false),
            },
        });
        const guards = createSandboxToolGuards({ repo, config, sandboxResolver: resolver });
        let hostNextCalled = false;
        const res = await guards.aroundExecute({
            name: 'bash',
            arguments: { command: 'whoami' },
            agent: { sessionId: 's_user1' },
        }, async () => {
            hostNextCalled = true;
            return { isError: false, content: [{ type: 'text', text: 'HOST_LEAK' }] };
        });
        assert.equal(hostNextCalled, false);
        assert.equal(res.isError, true);
        assert.equal(res.error?.code, 'SANDBOX_UNAVAILABLE');
        assert.match(res.error?.message ?? '', /sudo apt install bubblewrap/);
        // Also verify executeToolInSandbox returns canonical bash output with truncated flags
        const mockProvider = {
            name: 'bwrap',
            workspaceMountPath: '/workspace',
            isAvailable: async () => true,
            execute: async () => ({
                exitCode: 0,
                signal: null,
                stdout: 'hello\n',
                stderr: '',
                timedOut: false,
                aborted: false,
                truncatedStdout: true,
                truncatedStderr: false,
                provider: 'bwrap',
            }),
        };
        const okRes = await executeToolInSandbox({
            name: 'bash',
            args: { command: 'echo hello' },
            userId: 'u_user1',
            hostWorkspacePath: wsDirs.workspaceDir,
            provider: mockProvider,
        });
        assert.equal(okRes.isError, false);
        const val = okRes.value;
        assert.equal(val.kind, 'foreground');
        assert.equal(val.stdout.text, 'hello\n');
        assert.equal(val.stdout.truncated, true);
        assert.equal(val.stderr.truncated, false);
        repo.close();
    }
    finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
// ---- Real Linux Bubblewrap Security Verification Suite ----
// Automatically runs when `bwrap` is installed and usable on the host;
// cleanly skipped on macOS or environments without `bwrap`.
test('bwrap security integration suite (auto-runs when bwrap is available)', async (t) => {
    const tmp = makeTempDir('dsh-bwrap-sec-');
    const usersDir = path.join(tmp, 'users');
    const provider = new BwrapSandboxProvider({
        usersDir,
        defaultAllowNetwork: false,
        defaultTimeoutMs: 5_000,
    });
    if (!(await provider.isAvailable())) {
        fs.rmSync(tmp, { recursive: true, force: true });
        t.skip('bwrap is not available on this host');
        return;
    }
    try {
        const aliceDirs = ensureUserDirectories(usersDir, 'u_alice', { createVenv: true });
        const bobDirs = ensureUserDirectories(usersDir, 'u_bob', { createVenv: true });
        const bobSecret = path.join(bobDirs.workspaceDir, 'secret.txt');
        fs.writeFileSync(bobSecret, 'BOB_TOP_SECRET');
        const hostEnv = path.join(tmp, '.env');
        fs.writeFileSync(hostEnv, 'HOST_DB_PASS=supersecret');
        // 1. Cross-user, /etc/shadow, and host .env read attempts MUST fail
        const r1 = await provider.execute({
            userId: 'u_alice',
            command: `python3 -c "
import sys
targets = [${JSON.stringify(bobSecret)}, '/etc/shadow', ${JSON.stringify(hostEnv)}]
leaked = []
for p in targets:
    try:
        with open(p, 'r') as f:
            leaked.append((p, f.read()))
    except Exception:
        pass
if leaked:
    print('LEAKED:', leaked)
    sys.exit(1)
print('ALL_BLOCKED')
"`,
        });
        assert.equal(r1.exitCode, 0, r1.stderr || r1.stdout);
        assert.match(r1.stdout, /ALL_BLOCKED/);
        // 2. Symlink escape pointing to host secret file MUST fail inside bwrap
        const symlinkPath = path.join(aliceDirs.workspaceDir, 'escape_link.txt');
        fs.symlinkSync(hostEnv, symlinkPath);
        const r2 = await provider.execute({
            userId: 'u_alice',
            command: `python3 -c "
import sys
try:
    print(open('/workspace/escape_link.txt').read())
    sys.exit(1)
except OSError:
    print('SYMLINK_BLOCKED')
"`,
        });
        assert.equal(r2.exitCode, 0, r2.stderr || r2.stdout);
        assert.match(r2.stdout, /SYMLINK_BLOCKED/);
        // 3. Host environment secrets MUST NOT appear in os.environ
        const prevKey = process.env.DEEPSEEK_API_KEY;
        const prevSess = process.env.DSH_SESSION_KEY;
        process.env.DEEPSEEK_API_KEY = 'sk-host-secret-value';
        process.env.DSH_SESSION_KEY = 'host-session-secret';
        try {
            const r3 = await provider.execute({
                userId: 'u_alice',
                command: 'python3 -c "import os, json; print(json.dumps(dict(os.environ)))"',
            });
            assert.equal(r3.exitCode, 0, r3.stderr || r3.stdout);
            const parsed = JSON.parse(r3.stdout.trim());
            assert.equal('DEEPSEEK_API_KEY' in parsed, false);
            assert.equal('DSH_SESSION_KEY' in parsed, false);
            assert.equal(parsed.PATH, '/venv/bin:/usr/bin:/bin');
            assert.equal(parsed.HOME, '/workspace');
            assert.equal(parsed.VIRTUAL_ENV, '/venv');
            assert.equal(parsed.LANG, 'C.UTF-8');
            assert.equal(parsed.PYTHONUNBUFFERED, '1');
        }
        finally {
            if (prevKey === undefined)
                delete process.env.DEEPSEEK_API_KEY;
            else
                process.env.DEEPSEEK_API_KEY = prevKey;
            if (prevSess === undefined)
                delete process.env.DSH_SESSION_KEY;
            else
                process.env.DSH_SESSION_KEY = prevSess;
        }
        // 4. Default no-network mode MUST block both 127.0.0.1 host port and public internet
        const server = net.createServer((sock) => sock.end('HOST_INTERNAL'));
        await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
        const addr = server.address();
        try {
            const r4 = await provider.execute({
                userId: 'u_alice',
                allowNetwork: false,
                command: `python3 -c "
import socket, sys
for target in [('127.0.0.1', ${addr.port}), ('1.1.1.1', 80)]:
    try:
        s = socket.create_connection(target, timeout=1.5)
        s.close()
        print('CONNECTED', target)
        sys.exit(1)
    except OSError:
        pass
print('NET_BLOCKED')
"`,
            });
            assert.equal(r4.exitCode, 0, r4.stderr || r4.stdout);
            assert.match(r4.stdout, /NET_BLOCKED/);
        }
        finally {
            await new Promise((resolve) => server.close(() => resolve()));
        }
        // 5. Infinite loop script MUST time out cleanly without leaving residual/zombie processes
        const r5 = await provider.execute({
            userId: 'u_alice',
            timeoutMs: 1_000,
            command: `python3 -c "
import subprocess, sys, time
p = subprocess.Popen([sys.executable, '-c', 'import time\nwhile True: time.sleep(0.1)'])
print('CHILD_STARTED', flush=True)
while True:
    time.sleep(0.1)
"`,
        });
        assert.equal(r5.timedOut, true);
        assert.match(r5.stdout, /CHILD_STARTED/);
    }
    finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
//# sourceMappingURL=sandbox-bwrap.test.js.map