-- DeepSeek Harness Multi-User Plugin SQLite Schema
-- File permissions MUST be 0600 (readable/writable only by the DSH Host process).

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- 1. 用户表
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  workspace_path TEXT NOT NULL,
  daily_token_limit INTEGER NOT NULL DEFAULT 0, -- 0 表示不限制
  must_change_password INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 2. 服务端会话令牌表（支持即时吊销）
CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip_address TEXT,
  user_agent TEXT,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at ON auth_sessions(expires_at);

-- 3. 模型授权表
CREATE TABLE IF NOT EXISTS user_model_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL,           -- 如 'deepseek-official', 'openai'
  model_id TEXT NOT NULL,              -- 具体模型 ID 或 '*'
  is_default INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, provider_id, model_id)
);
CREATE INDEX IF NOT EXISTS idx_user_model_grants_user_id ON user_model_grants(user_id);

-- 4. 插件与工具授权表
CREATE TABLE IF NOT EXISTS user_plugin_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plugin_id TEXT NOT NULL,             -- Host 已安装的插件/Bundle ID
  allowed_tools_json TEXT NOT NULL DEFAULT '*', -- '*' 表示该插件全部非高危工具，或 JSON 数组指定具体 Tool
  UNIQUE(user_id, plugin_id)
);
CREATE INDEX IF NOT EXISTS idx_user_plugin_grants_user_id ON user_plugin_grants(user_id);

-- 5. DSH 会话归属表（解决原生会话无归属人问题）
CREATE TABLE IF NOT EXISTS sessions_acl (
  session_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_acl_owner ON sessions_acl(owner_user_id);

-- 6. 用量统计表
CREATE TABLE IF NOT EXISTS token_usage_daily (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  usage_date TEXT NOT NULL,            -- YYYY-MM-DD (UTC)
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, usage_date)
);

-- 7. 安全审计日志表
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp INTEGER NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,                -- 如 'auth.login', 'rpc.block', 'sandbox.exec', 'admin.grant'
  target TEXT,
  result TEXT NOT NULL CHECK (result IN ('allow', 'deny', 'error')),
  meta_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
