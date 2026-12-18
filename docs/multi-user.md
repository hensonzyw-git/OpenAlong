# 多用户自部署

需要邀请注册、独立账号、Web Console 和 Agent OAuth 时使用本模式。单人自用可以直接按 [README](../README.md) 启动。本指南假定你已有可管理的 Logto 和 PostgreSQL 实例。OpenAlong 按账号加密保存应用数据，在服务器内存中解密查询。账号状态与权限由 Logto 的 PostgreSQL 主库核对。

以下地址均为示例，部署时请统一替换。配置对应仓库中的 Logto 1.45 登录流程及 PostgreSQL 14+ 权限脚本，其他版本需先在隔离环境验证登录、注册和撤权。

## 1. 准备三个 HTTPS 入口

| 对外地址 | 后端 | 在 Logto 登记的回调 |
| --- | --- | --- |
| `https://app.example.org` | `127.0.0.1:8022`，网站与 Console | `https://app.example.org/oauth/login` |
| `https://mcp.example.org` | `127.0.0.1:8020`，MCP 与 OAuth | `https://mcp.example.org/oauth/oidc-callback` |
| `https://id.example.org` | 你管理的 Logto | 签发方为 `https://id.example.org/oidc` |

在同机反向代理终止 TLS，按域名转发完整路径，保留原始 `Host`、`Origin` 和 `Authorization`。网站使用 HTTPS 标准端口。只对外开放 HTTPS，不转发旧管理端口 8021。禁用请求正文、凭据、Cookie 和回调查询参数的日志记录。

## 2. 配置身份和授权

1. 在同一 Logto 租户创建两个不同的第一方公开客户端，分别登记表中回调。使用授权码、S256 PKCE 和 `openid`，无需向 OpenAlong 提供客户端密钥。网站接收用户名和密码，交给 Logto Experience API 验证。须支持用户名密码登录及注册，当前流程无法完成额外的交互式验证。
2. 创建 API 资源 `https://mcp.example.org/mcp/`，保留结尾斜杠。为首位管理员及受邀用户分配含 `platform.use` 的角色。按需授予 `memory.write`、`project.append`、`service.request`。内置桌面桥接请求全部四项，角色范围不足时可使用 Console 签发的 MCP Key。账号内的数据授权仍由用户控制。
3. 预建首位管理员的 Logto 用户，记录其用户 ID（OIDC `sub`）。首次启动会将这个身份绑定到 `--owner` 指定的内部标识。其他用户凭邀请开通。已有 Logto 身份的用户可选择「已有身份，继续开通」。
4. 在 Logto 创建 Webhook，向 `https://mcp.example.org/oauth/logto-event` 发送 `User.SuspensionStatus.Updated` 和 `User.Deleted` 事件。保存 Webhook ID 和签名密钥，密钥长度至少 24 个字符。

## 3. 设置最小数据库权限

在仓库根目录，以有权配置 Logto 数据库的运维身份执行一次。将示例库名、租户 ID 和资源地址换为实际值。先核对[权限脚本](../scripts/continuous_members_view.sql)，确认租户角色及表结构匹配。

```sh
psql -X -d logto -c 'CREATE ROLE oa_reader LOGIN NOINHERIT'
psql -X -d logto --set=schema_name=oa_access --set=reader=oa_reader \
  --set=tenant=YOUR_TENANT_ID --set=resource=https://mcp.example.org/mcp/ \
  -f scripts/continuous_members_view.sql
```

为 `oa_reader` 配置数据库认证，例如本机 Unix 套接字的身份映射，或使用受保护的密码文件。远程连接需配置可信 CA 并使用 `sslmode=verify-full`。保持该角色独立，仅经 `oa_access.read_member` 查询。加入租户角色、直接授予底表权限或连接只读副本都会导致配置或查询失败。

## 4. 创建私有配置并启动

使用专用系统用户，在仓库外建立全新的数据目录。不要复用单人库。另行准备能独立于主机回退的存储，支持独占锁、原子替换和同步落盘。下例假定已在 `~/.local/state/openalong-web-recovery` 挂载独立空目录，归运行身份所有，权限为 `0700`。数据目录也须为 `0700`。外置密钥文件权限为 `0600`，单独安全备份。

以下命令仅适用于全新实例。已有实例请保留原凭据密钥，参照[停机迁移](server.md#从旧版迁移)核实历史副本和回退点，使用 `pop-hub --root` 与 `--recovery-directory` 传入准确路径，沿用下文的密钥环境和维护授权。

```sh
umask 077
mkdir -p "$HOME/.config/openalong" "$HOME/.local/share/openalong-web"
uv sync --locked --no-dev
.venv/bin/python - <<'PY'
import base64
import secrets
from pathlib import Path

with (Path.home() / ".config/openalong/hub.key").open("xb") as stream:
    stream.write(base64.b64encode(secrets.token_bytes(32)))
PY
```

按[运维授权说明](openalong-operations-v0.3.md)为 `~/.local/share/openalong-web` 配置独立审计服务、受控维护身份、撤权与外部检查。首次初始化需要 `initialize` 授权，目标为该数据目录。在维护环境仅执行一次，禁止打开命令跟踪或记录密钥环境。日常运行的 Hub 使用独立身份和必要的账号操作权限。

```sh
POP_HUB_KEY="$(cat "$HOME/.config/openalong/hub.key")" \
  .venv/bin/pop-hub --root "$HOME/.local/share/openalong-web" \
  --recovery-directory "$HOME/.local/state/openalong-web-recovery" --maintenance initialize
```

将以下内容保存为 `~/.config/openalong/web.json`，替换所有占位值。配置文件须归运行用户所有，权限为 `0600`，不可使用符号链接。`clients` 为空时仍包含内置桥接客户端。其他 OAuth 客户端需在这里另行登记客户端 ID、`name`、精确的 `redirect_uri` 和 `scopes` 数组。

```json
{
  "subject": "ADMIN_LOGTO_USER_ID",
  "login_client": "MCP_LOGTO_APP_ID",
  "clients": {},
  "dsn": "host=/var/run/postgresql dbname=logto user=oa_reader",
  "schema": "oa_access",
  "hook_id": "LOGTO_WEBHOOK_ID",
  "hook_key": "WEBHOOK_SIGNING_KEY",
  "web": {
    "origin": "https://app.example.org",
    "port": 8022,
    "login_client": "WEBSITE_LOGTO_APP_ID"
  }
}
```

按实际 OIDC 元数据设置签发方和 JWKS 地址。每次启动都使用同一把密钥、身份和目录。只运行一个进程，登录流程的临时状态保存在进程内。

```sh
chmod 600 "$HOME/.config/openalong/web.json"
export POP_ISSUER=https://id.example.org/oidc
export POP_JWKS=https://id.example.org/oidc/jwks
POP_HUB_KEY="$(cat "$HOME/.config/openalong/hub.key")" \
  .venv/bin/pop-hub --complete --legacy-admin off --owner admin \
  --root "$HOME/.local/share/openalong-web" \
  --recovery-directory "$HOME/.local/state/openalong-web-recovery" \
  --public-origin https://mcp.example.org \
  --continuous-config "$HOME/.config/openalong/web.json"
```

## 5. 验证自己的实例

- 查看 MCP 域的 `/.well-known/oauth-authorization-server`，确认签发方和所有端点均属于你的实例。匿名请求 `/mcp/` 应返回 401。
- 管理员登录网站，在 `/console/admin` 生成一次性邀请。用独立浏览器会话完成另一个账号的注册。在两个账号的「Agent 连接」分别创建 MCP Key，把各自的 Key 放入客户端安全凭据栏，使用 Bearer 请求头连接 `https://mcp.example.org/mcp/`。
- 用第一个账号创建测试项目，调用 `project_list` 核对结果。第二个账号应看不到该项目。撤销第一个 Key 后复测，旧 Key 应失效，第二个账号仍可查询。若要使用 OAuth，再单独完成授权和实际工具调用，并用测试账号核对停用事件。

仓库中的 [登录测试](../tests/test_web_signin.py) 和 [Console 测试](../tests/test_web_console.py) 使用隔离数据。真实域名、证书、Logto、数据库权限、Webhook 和客户端均需在目标环境验证。

## 备份与恢复

常规重启保留原数据目录、`.authorization-checkpoint`、外置密钥和独立恢复目录。关闭进程转储，禁用或加密交换空间。`hub.sqlite3` 是加密容器，须通过维护入口备份与恢复。日常备份不包含 Logto、PostgreSQL、配置或密钥，需另行保护。

按[运维授权说明](openalong-operations-v0.3.md)为选定文件路径授权 `backup`，为备份目录授权 `cleanup`。务必先确定文件名并核对授权。下例仅用于受控维护环境，目标文件须尚不存在。清理需独立调度，在备份失败时也要运行。

```sh
umask 077
mkdir -p "$HOME/openalong-web-backups"
snapshot="$HOME/openalong-web-backups/hub-$(date +%Y%m%d-%H%M%S).oa"
POP_HUB_KEY="$(cat "$HOME/.config/openalong/hub.key")" \
  .venv/bin/pop-hub --root "$HOME/.local/share/openalong-web" \
  --recovery-directory "$HOME/.local/state/openalong-web-recovery" --backup "$snapshot"
POP_HUB_KEY="$(cat "$HOME/.config/openalong/hub.key")" \
  .venv/bin/pop-hub --root "$HOME/.local/share/openalong-web" \
  --recovery-directory "$HOME/.local/state/openalong-web-recovery" \
  --maintenance cleanup --point "$HOME/openalong-web-backups"
```

清理后最多保留 7 份日常备份，日常备份与回退点从生成算起最长 7 天。换钥后保持 `POP_HUB_KEY` 为原凭据密钥，并在每次启动与维护时另外安全提供 `POP_CONTENT_KEY`。换钥命令 `--maintenance rotate` 使用 `POP_NEW_CONTENT_KEY`。恢复或清理旧备份时另行提供相应的 `POP_BACKUP_KEY`。

恢复前停旧服务并隔离旧写入端。准备全新且权限为 `0700` 的数据目录，按该目录重新绑定运维授权，`restore` 目标为选定备份的规范路径。将 `snapshot` 设为已核实的有效备份，继续使用同一独立恢复目录。先在干净目录中给下方命令追加 `--verify-only`，核对备份世代及未核实的账号组数量。缺失的组需补齐独立最新材料再恢复。正式恢复去掉该参数，成功后写入权会转移，禁止启动旧实例。

```sh
POP_HUB_KEY="$(cat "$HOME/.config/openalong/hub.key")" \
  .venv/bin/pop-hub --root "$HOME/.local/share/openalong-web-restored" \
  --recovery-directory "$HOME/.local/state/openalong-web-recovery" \
  --maintenance restore --point "$snapshot"
```

备份仅在隔离副本中撤销连接、移除服务凭据和停用普通成员。恢复以独立最新提交为依据，保留已提交的更正、删除、撤权和任务状态，重新作废旧会话及连接。缺少最新依据时保持隔离。按上文启动命令将 `--root` 改为新目录，重新核对管理员、普通成员启用状态、两账号权限隔离、服务重连及待核账任务，验证旧凭据失效后再开放访问。
