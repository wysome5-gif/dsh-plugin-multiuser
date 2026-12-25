import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ensureUserDirectories, validateUserId } from '../storage/paths.js';
function defaultWhich(name) {
    const pathEntries = (process.env.PATH ?? '/usr/bin:/bin').split(path.delimiter).filter(Boolean);
    for (const dir of pathEntries) {
        const candidate = path.join(dir, name);
        try {
            fs.accessSync(candidate, fs.constants.X_OK);
            return candidate;
        }
        catch {
            // continue
        }
    }
    if (name === 'uv') {
        const localUv = path.join(os.homedir(), '.local', 'bin', 'uv');
        try {
            fs.accessSync(localUv, fs.constants.X_OK);
            return localUv;
        }
        catch {
            // not found
        }
    }
    return undefined;
}
const defaultVenvRunner = {
    which: defaultWhich,
    exists: (filePath) => fs.existsSync(filePath),
    run: (binary, args, timeoutMs = 120_000) => {
        const res = spawnSync(binary, [...args], {
            timeout: timeoutMs,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
            env: {
                PATH: process.env.PATH ?? '/usr/bin:/bin',
                HOME: os.homedir(),
                LANG: 'C.UTF-8',
            },
        });
        return {
            status: res.status ?? (res.error ? 127 : 1),
            stderr: String(res.stderr ?? res.error?.message ?? ''),
        };
    },
};
const PYTHON_TRIGGER_RE = /(?:^|[\s;|&(])(?:\/venv\/bin\/)?(?:python3?|pip3?|pytest|uvicorn|gunicorn|flask|fastapi|jupyter)(?:$|[\s;|&)])|\.py(?:$|[\s'"`;|&)])|\/venv\//i;
/** Detect whether a command/argv invokes Python tooling and benefits from lazy venv creation. */
export function commandNeedsPythonVenv(command, argv) {
    if (command && PYTHON_TRIGGER_RE.test(command))
        return true;
    if (argv && argv.length > 0) {
        const joined = argv.join(' ');
        if (PYTHON_TRIGGER_RE.test(joined))
            return true;
    }
    return false;
}
/**
 * Rewrite hardcoded host venv shebangs (e.g. `#!/data/users/u_abc/venv/bin/python3`)
 * to `#!/usr/bin/env python3` so installed scripts (like `pip`) execute cleanly both:
 * - inside `bwrap` (where `/venv/bin` is first on `PATH`)
 * - inside `Landlock` (where `<hostVenvDir>/bin` is first on `PATH`)
 */
export function normalizeVenvShebangs(binDir, venvDir) {
    if (!fs.existsSync(binDir))
        return 0;
    let updated = 0;
    const resolvedVenv = path.resolve(venvDir);
    const entries = fs.readdirSync(binDir, { withFileTypes: true });
    for (const entry of entries) {
        if (!entry.isFile())
            continue;
        const fullPath = path.join(binDir, entry.name);
        let stat;
        try {
            stat = fs.lstatSync(fullPath);
        }
        catch {
            continue;
        }
        // Skip symlinks and binaries / large files (> 256 KB)
        if (stat.isSymbolicLink() || stat.size === 0 || stat.size > 256 * 1024)
            continue;
        let raw;
        try {
            raw = fs.readFileSync(fullPath);
        }
        catch {
            continue;
        }
        // Skip ELF / Mach-O / binary files containing NUL bytes
        if (raw.subarray(0, 64).includes(0))
            continue;
        const text = raw.toString('utf8');
        if (!text.startsWith('#!'))
            continue;
        const newlineIdx = text.indexOf('\n');
        const firstLine = newlineIdx === -1 ? text : text.slice(0, newlineIdx);
        const shebangTarget = firstLine.slice(2).trim();
        if (shebangTarget.startsWith(resolvedVenv) ||
            shebangTarget.startsWith(venvDir) ||
            shebangTarget.includes('/venv/bin/python')) {
            const rest = newlineIdx === -1 ? '' : text.slice(newlineIdx);
            fs.writeFileSync(fullPath, `#!/usr/bin/env python3${rest}`, { encoding: 'utf8', mode: stat.mode });
            updated += 1;
        }
    }
    return updated;
}
const inflightVenvCreation = new Map();
/**
 * Lazily ensure a per-user isolated Python virtual environment at `<usersRootDir>/<userId>/venv`.
 * - Prefers `uv venv --seed --python <systemPython>` when `uv` is available.
 * - Falls back to `<systemPython> -m venv <venvDir>`.
 * - Prefers `/usr/bin/python3` so the venv Python symlink remains valid inside `bwrap` (`--ro-bind /usr /usr`).
 * - Concurrent calls for the same user share a single initialization promise.
 */
export function ensureUserPythonVenv(usersRootDir, userId, options = {}) {
    const safeId = validateUserId(userId);
    const dirs = ensureUserDirectories(usersRootDir, safeId, { createVenv: true });
    const venvDir = options.venvDirOverride ? path.resolve(options.venvDirOverride) : dirs.venvDir;
    const binDir = path.join(venvDir, 'bin');
    const pythonBin = path.join(binDir, 'python3');
    const altPythonBin = path.join(binDir, 'python');
    const pipBin = path.join(binDir, 'pip');
    const runner = options.runner ?? defaultVenvRunner;
    const key = venvDir;
    const existingPromise = inflightVenvCreation.get(key);
    if (existingPromise)
        return existingPromise;
    const task = (async () => {
        const pyvenvCfg = path.join(venvDir, 'pyvenv.cfg');
        if (runner.exists(pyvenvCfg) && (runner.exists(pythonBin) || runner.exists(altPythonBin))) {
            return {
                venvDir,
                binDir,
                pythonBin: runner.exists(pythonBin) ? pythonBin : altPythonBin,
                pipBin,
                created: false,
                tool: 'existing',
            };
        }
        fs.mkdirSync(venvDir, { recursive: true, mode: 0o700 });
        const systemPython = runner.exists('/usr/bin/python3')
            ? '/usr/bin/python3'
            : runner.which('python3');
        const uvBin = runner.which('uv');
        let tool;
        let lastError = '';
        if (uvBin) {
            const uvArgs = ['venv', '--seed'];
            if (systemPython) {
                uvArgs.push('--python', systemPython);
            }
            uvArgs.push(venvDir);
            const res = runner.run(uvBin, uvArgs);
            if (res.status === 0) {
                tool = 'uv';
            }
            else {
                lastError = `uv venv failed (${res.status}): ${res.stderr.trim()}`;
            }
        }
        if (!tool && systemPython) {
            const res = runner.run(systemPython, ['-m', 'venv', venvDir]);
            if (res.status === 0) {
                tool = 'python3-venv';
            }
            else {
                const pyErr = `python3 -m venv failed (${res.status}): ${res.stderr.trim()}`;
                lastError = lastError ? `${lastError}; ${pyErr}` : pyErr;
            }
        }
        if (!tool) {
            throw new Error(`sandbox: 无法为用户 "${safeId}" 初始化 Python 虚拟环境。${lastError || '未找到 uv 或 python3'}`);
        }
        normalizeVenvShebangs(binDir, venvDir);
        return {
            venvDir,
            binDir,
            pythonBin: runner.exists(pythonBin) ? pythonBin : altPythonBin,
            pipBin,
            created: true,
            tool,
        };
    })().finally(() => {
        inflightVenvCreation.delete(key);
    });
    inflightVenvCreation.set(key, task);
    return task;
}
//# sourceMappingURL=venv.js.map