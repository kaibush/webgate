# Webgate

轻量全栈私有服务传送门与多节点路由管理后台（Node.js + Express + SQLite + Docker）。

## 功能特性

- **账号密码全站保护 + 多层登录限流**：
  - 未登录不暴露任何服务名称、域名或配置，所有业务 API 返回 `401`。
  - 账号与密码均采用防枚举（恒定时间校验 + `scrypt` 加盐哈希）与失败随机延迟。
  - SQLite 持久化多维度限流保护：单 IP 每分钟最多 8 次请求；15 分钟连续失败 5 次锁定 5 分钟、1 小时 10 次锁定 30 分钟、24 小时 15 次锁定 2 小时；同一账号多 IP 爆破 12 次触发 15 分钟保护锁定，返回标准 `429` 与 `Retry-After`。
- **Caddy 路由自动扫描与同步**：递归解析 `/etc/caddy/Caddyfile`（支持 `import` 外部文件与 `(snippet)` 复用块），自动识别域名、子路径与 Upstream 端口；支持后台一键增量同步。
- **多服务器与分组管理**：统一纳管本机 Caddy 服务与多台远程服务器服务，支持 `/` 或 `⌘K` 即时搜索、置顶收藏、卡片/列表视图、暗色/亮色主题、在线探测与 JSON 备份导入导出。
- **隐私与反探测**：配套 Caddy 示例采用 `tls internal`（不向公网 ACME / Certificate Transparency 签发证书），附带 `noindex, nofollow` 与常见扫描路径拦截。

## Docker 部署（推荐）

```bash
# 拉取 GitHub Actions 构建好的镜像（GHCR）
docker compose pull
docker compose up -d

# 或本地直接构建运行
docker compose up -d --build
```

首次启动会自动初始化 SQLite 数据库与随机初始凭据，写入 `./data/.initial-credentials`（权限 `600`）。登录后请在 **「后台管理 → 站点与安全」** 修改管理员账号与密码（修改后会自动清理初始凭据文件）。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | 监听地址（容器 bridge 模式下请设 `0.0.0.0`） |
| `PORT` | `18092` | 监听端口 |
| `DATA_DIR` | `/app/data` | SQLite 数据持久化目录 |
| `CADDYFILE_PATH` | `/etc/caddy/Caddyfile` | Caddyfile 路径（只读挂载后支持路由同步） |
| `SELF_DOMAIN` | `hub.lvyrix.com` | 门户自身域名（扫描 Caddy 时自动排除） |
| `ADMIN_USERNAME` | `admin` | 首次初始化管理员账号 |
| `ADMIN_PASSWORD` | 随机生成 | 首次初始化管理员密码 |

## GitHub Actions 镜像构建

推送到 `main` 分支或发布 `v*` 标签时，[.github/workflows/docker.yml](.github/workflows/docker.yml) 会自动构建 `linux/amd64` 和 `linux/arm64` 多架构镜像并推送至 `ghcr.io/kaibush/webgate`。
