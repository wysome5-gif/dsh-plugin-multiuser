# dsh-plugin-multiuser

DeepSeek Harness（DSH）多用户认证、RBAC 权限管控与 Per-User 容器沙箱隔离插件（Host + Client）。

## 核心特性

- **多用户身份认证与即时吊销**：基于 `dsh_session`（`HttpOnly; SameSite=Lax; Secure`）Cookie，覆盖 HTTP 与 WebSocket `/api/remote.mux`；服务端 SQLite 会话存储 + 内存活跃 Peer/Socket 注册表，管理员禁用或踢下线后立即断开连接。
- **防爆破限流**：IP + 账号双维度滑动窗口限流（默认 5 分钟内连续失败 5 次锁定 15 分钟）。
- **零原生依赖持久化**：采用 Node.js 24 内置 `node:sqlite`（`DatabaseSync`）与 `crypto.scrypt`（`timingSafeEqual`），无需编译 C++ 插件，数据库文件强制 `0600` 权限。
- **与 DSH 0.3.0-rc.4 / 0.3.0-rc.5 原生契约对齐**：
  - 使用 `webServer`、`connection.authentication`、`webserver/request`、`webserver/upgrade`、`webserver/index-inject`、`agent/created`。
  - 原生接入 `ctx.remoteAccess.registerPolicy('dsh-user', ...)`（非 Owner Principal 机制）实现 Gateway 层 RBAC。
  - 注意：在 DSH 0.3.0-rc.4 / rc.5 中，`connection.rpc.intercept('/api', ...)` 为 `@deepseek-ai/dsh-api-gateway` 独占槽位，因此本插件通过 **`remoteAccess.registerPolicy`** + **`webserver/request` HTTP `/api/*` 路径前置守卫** 构成双重纵深防御。
- **Agent 运行时裁剪与提权封堵**：强制移除 `plugin_manager`、`mcp_config_write` 等系统管理类工具；按 `user_plugin_grants` 裁剪工具与技能；锁死 `sandbox/mode`，拒绝 `danger-full-access` 提权。
- **Linux 原生轻量沙箱（零 Docker 强依赖，默认 Fail-Closed）**：
  - 可插拔 `SandboxProvider` 抽象，运行时自动探测顺序：**`bwrap`（Bubblewrap，首选） → `landlock`（复用 DSH 内置 `landlock-run` 降级） → Fail-Closed 拒绝执行**。旧版 `docker` / `podman` 仅在显式配置 `DSH_SANDBOX_PROVIDER=docker|podman` 时启用。
  - **Bubblewrap 硬隔离**：系统目录只读挂载；仅绑定当前用户的 `users/<userId>/workspace`（`/workspace`）与 `users/<userId>/venv`（`/venv`）；`--tmpfs /tmp --proc /proc --dev /dev --unshare-pid --unshare-ipc --unshare-uts --die-with-parent`；默认 `--unshare-net` 断网（阻断公网及宿主机 `127.0.0.1`）；`--clearenv` 彻底清洗环境变量，仅注入 `PATH`、`HOME`、`VIRTUAL_ENV`、`LANG`、`PYTHONUNBUFFERED`。
  - **Landlock 降级隔离**：采用严格多用户白名单（禁止 `--ro /`），仅对当前用户 `workspace` / `venv` / `tmp` 授予读写权限，清空敏感环境变量。
  - **独立 Python 虚拟环境（懒加载）**：首次执行 Python / pip 时自动在 `users/<userId>/venv` 初始化独立环境（优先 `uv venv --seed`，回退 `python3 -m venv`），确保不同用户依赖互不污染。
  - **资源硬上限与防拖垮**：自动探测并外包 `prlimit`（默认 1GB 内存、64 进程、30 秒 CPU），Node.js 层补强硬超时（默认 30 秒强杀整个进程组）与 `stdout`/`stderr` 字节截断（默认 512KB）。
  - **默认 Fail-Closed**：宿主机无可用沙箱时严禁静默降级为裸跑宿主机 Shell，直接拒绝并返回安装指引（如 `sudo apt install bubblewrap`）；仅在本地开发调试显式设置 `ALLOW_UNSAFE_LOCAL_EXEC=true` 时放行。
- **前端投影与 4-Tab 管理员后台**：
  - 普通用户隐藏插件管理/市场/模型密钥入口，顶栏显示用户名、改密、退出按钮。
  - 管理员内置 **用户管理 / 插件授权（高危标红）/ 模型授权 / 用量与审计** 面板。

## 安装到 DeepSeek Harness

> **环境要求**：Node.js >= 22.5（推荐 Node 24，使用内置 `node:sqlite`），DeepSeek Harness >= `0.3.0-alpha.1`（已在 `0.3.0-rc.4` / `0.3.0-rc.5` 验证）。

### 方式一：通过 npm 安装（推荐）

```bash
dsh plugin --profile web add dsh-plugin-multiuser
```

### 方式二：通过 GitHub Release `.tgz` 安装

```bash
dsh plugin --profile web add https://github.com/<owner>/dsh-plugin-multiuser/releases/download/v0.1.0/dsh-plugin-multiuser-0.1.0.tgz
```

### 方式三：从 GitHub 或本地源码安装

```bash
# 从 GitHub（需分支包含已构建的 dist/）
dsh plugin --profile web add github:<owner>/dsh-plugin-multiuser

# 或克隆到本地构建后安装
git clone https://github.com/<owner>/dsh-plugin-multiuser.git
cd dsh-plugin-multiuser
npm install && npm run build
dsh plugin --profile web add "$(pwd)"
```

> **安全提醒**：在多用户 Web 部署中，请务必在 `~/.dsh/profiles/web/cordis.patch.yml` 中禁用默认的单用户 token 登录插件，避免 `?token=` URL 绕过多用户 Cookie 登录：
>
> ```yaml
> - id: authentication-token
>   disabled: true
> ```

### 启动示例（本机无 Podman/Docker 先以 Phase 1 模式运行）

```bash
mkdir -p ~/.dsh/multiuser/workspaces

DSH_INIT_ADMIN_USER=admin \
DSH_INIT_ADMIN_PASS='<请替换为强密码>' \
DSH_AUTH_DB_PATH="$HOME/.dsh/multiuser/auth.db" \
DSH_SANDBOX_WORKSPACES_DIR="$HOME/.dsh/multiuser/workspaces" \
DSH_SANDBOX_ENABLED=false \
DSH_AUTH_COOKIE_SECURE=false \
dsh web
```

*(首次启动会自动创建管理员并标记 `must_change_password = 1`；创建完成后建议移除 `DSH_INIT_ADMIN_PASS`。)*

---

## 本地开发与构建

### 1. 构建与测试

```bash
npm install
npm run build
npm test
```

### 2. Linux 原生轻量沙箱（推荐，无需 Docker）

```bash
# Debian / Ubuntu 安装 Bubblewrap
sudo apt update && sudo apt install -y bubblewrap

# RHEL / Fedora
sudo dnf install -y bubblewrap
```

安装完成后直接启动 `dsh web`（默认 `DSH_SANDBOX_PROVIDER=auto`，自动探测 `bwrap` → `landlock` → Fail-Closed）：

```bash
DSH_SANDBOX_ENABLED=true \
DSH_SANDBOX_PROVIDER=auto \
dsh web
```

> **安全边界说明**：
> - 普通成员角色（`role: 'user'`）**严禁安装第三方插件或修改宿主机共享 MCP 配置**，因为宿主加载的第三方插件与共享 MCP 服务运行在子进程沙箱之外，允许普通用户变更将导致绕过隔离。本插件已在 `remoteAccess` 策略与工具黑名单中强制拦截 `pluginManager`、`pluginMarket`、`mcpManager`、`mcpServers`、`mcpConfig` 及相关工具。
> - `ALLOW_UNSAFE_LOCAL_EXEC=true` **仅限本地开发调试使用**，生产环境严禁开启。

### 3. 可选：旧版容器沙箱（Docker / Podman）

仅在显式指定 `DSH_SANDBOX_PROVIDER=docker` 或 `DSH_SANDBOX_PROVIDER=podman` 时启用：

```bash
# Docker
docker pull ghcr.io/wysome5-gif/dsh-user-sandbox:latest

# 或 Rootless Podman
podman pull ghcr.io/wysome5-gif/dsh-user-sandbox:latest
```

启动 `dsh web` 时指定：

```bash
DSH_SANDBOX_ENABLED=true \
DSH_SANDBOX_PROVIDER=docker \
DSH_SANDBOX_IMAGE=ghcr.io/wysome5-gif/dsh-user-sandbox:latest \
dsh web
```

## 环境变量

详见 [.env.example](./.env.example)。

## 目录结构

```text
dsh-plugin-multiuser/
├── package.json
├── tsconfig.json
├── cordis.patch.yml
├── .env.example
├── src/
│   ├── shared/types.ts
│   ├── host/
│   │   ├── index.ts              # 插件主入口与 Fail-Closed 自检
│   │   ├── config.ts             # 配置与环境变量解析
│   │   ├── db/
│   │   │   ├── schema.sql        # SQLite 建表脚本
│   │   │   └── repository.ts     # node:sqlite 数据访问层
│   │   ├── auth/
│   │   │   ├── password.ts       # scrypt 哈希与密码强度校验
│   │   │   ├── rate-limit.ts     # 双维度滑动窗口防爆破
│   │   │   ├── session-registry.ts # 活跃 Peer/WS 即时吊销表
│   │   │   ├── provider.ts       # connection.authentication 接入
│   │   │   ├── login-page.ts     # 自包含登录页 HTML
│   │   │   └── routes.ts         # /auth/*, /admin/api/*, /files/*
│   │   ├── guard/
│   │   │   ├── rbac-policy.ts    # 原生 remoteAccess 非 Owner 策略
│   │   │   ├── rpc-guard.ts      # RPC 拦截评估、脱敏与过滤
│   │   │   ├── agent-guard.ts    # agent/created 裁剪与沙箱锁死
│   │   │   ├── quota-guard.ts    # 每日 Token 配额熔断
│   │   │   └── plugin-risk.ts    # 高危本地插件风险分级
│   │   └── sandbox/
│   │       ├── manager.ts        # UserSandboxManager 生命周期与安全基线
│   │       └── exec-host.ts      # ContainerExecHostProvider
│   ├── client/
│   │   ├── index.ts              # UI 投影与用户顶栏
│   │   ├── login/password-modal.ts
│   │   └── admin/panel.ts        # 4-Tab 管理员后台
│   └── test/multiuser.test.ts    # 自动化单元与集成测试
└── docker/
    ├── Dockerfile.sandbox
    ├── squid.conf
    └── docker-compose.yml
```
