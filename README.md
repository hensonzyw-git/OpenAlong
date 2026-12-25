# OpenAlong

让不同的 AI 助手共用你授权的记忆、项目记录和工具。数据保存在你自己的电脑或服务器上，每个客户端的读写范围都可以单独调整和撤销。

[English quick start](docs/quickstart.en.md) · [服务器部署与备份](docs/server.md) · [多用户与 OAuth](docs/multi-user.md) · [非商业许可](LICENSE)

例如，你可以让一个 Agent 记录读书会的候选书单，让另一台电脑上的 Agent 读取进展。第二个 Agent 只需要这个项目的读取权限，无需访问你的其他记录。

没有仓库时，可以明确说出唯一的项目名，让助手按现有授权接续。

OpenAlong 0.3.11 的服务、业务插件和日用规则使用同一版本号。Codex 的三个 Hook 由独立组件提供。首次从单包迁移时，请手动确认变更，并在 Codex 中审阅新来源。此后，兼容的业务升级会保留已审阅的组件。Hook、权限或日用规则代际变化时仍需本人确认。[核对安装和更新](docs/openalong-agent-install.md#更新和移除)。

支持按主题找回日常文稿和配套材料。本人授权搜索和读取后，可在新会话中直接询问上次写过的内容。只找稿无需开启主动记录或提交。参见[换端找稿](docs/openalong-agent-install.md#换端找回日常文稿)。

官方实例仅供实例所有者试用。自部署可设置 POP_DAILY_OWNER_ONLY=1 限制为实例所有者，未配置时沿用原范围。账号和连接默认关闭，分别授权后可跨端续改。本次第四代日用规则仅同步版本号，正文不变。已有实例启用日常项目前需停写并受控升级存储，升级后不能直接切回旧程序。共享实例接近容量上限会拖慢其他账号的查询，暂不建议多账号启用。如果计划没有保存，请按[排障指引](docs/openalong-agent-install.md#项目能读计划却没有保存)核对工具参数、客户端审批和服务权限。

## 在本机启动

在 macOS 或 Linux 上安装 Git 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)。仓库指定了 Python 3.12，uv 可在首次启动时下载解释器和锁定的依赖。个人模式不需要域名、云端账号、额外数据库或模型 API Key。

以下命令仅用于**全新实例**。已有数据请先按[旧版迁移说明](docs/server.md#从旧版迁移)操作，保留原密钥。

```sh
git clone https://github.com/hensonzyw-git/OpenAlong.git
cd OpenAlong
uv sync --locked --no-dev
umask 077
mkdir -p "$HOME/.config/openalong" "$HOME/.local/share/openalong" \
  "$HOME/.local/state/openalong-recovery"
.venv/bin/python - <<'PY'
import base64
import secrets
from pathlib import Path

with (Path.home() / ".config/openalong/hub.key").open("xb") as stream:
    stream.write(base64.b64encode(secrets.token_bytes(32)))
PY
```

先按[运维授权说明](docs/openalong-operations-v0.3.md)为 `~/.local/share/openalong` 配置独立审计服务，给维护执行身份授予 `initialize` 权限。请在维护环境中执行初始化。普通启动无需持有维护权限。

```sh
openalong_local() {
  .venv/bin/openalong --home "$HOME/.local/share/openalong" \
    --key-file "$HOME/.config/openalong/hub.key" \
    --recovery-directory "$HOME/.local/state/openalong-recovery" "$@"
}
openalong_local --maintenance initialize
```

初始化成功后，在仓库目录使用上面的 `openalong_local` 函数启动。新终端只需重新定义这个函数，保留原有密钥和目录。

```sh
openalong_local
```

按提示设置至少 16 个字符的本次管理口令，然后打开 [本地控制台](http://127.0.0.1:8021/)。**请使用 `127.0.0.1` 并保留端口**，服务会核对 Host 和 Origin。按 Ctrl+C 停止。下次启动会重新设置本次口令，数据和未过期的客户端授权会保留。

| 用途 | 默认地址或路径 |
| --- | --- |
| 浏览器管理 | `http://127.0.0.1:8021/` |
| Agent 的 Streamable HTTP MCP | `http://127.0.0.1:8020/mcp/` |
| 数据目录 | `~/.local/share/openalong/`，用 `--home` 指定 |
| 外置密钥 | `~/.config/openalong/hub.key`，用 `--key-file` 指定 |
| 最新恢复状态 | `~/.local/state/openalong-recovery/`，用 `--recovery-directory` 指定 |

数据和恢复目录由本人持有，权限为 `0700`。密钥文件保存 Base64 编码的 32 字节随机密钥，权限为 `0600`，另行安全保管。示例中的两个目录位于同一台机器，无法防止整机丢失或同时回滚。请为重要数据使用[独立恢复存储和加密备份](docs/server.md#备份和恢复个人实例)。

在自己的服务器上也可运行同一条启动命令。请使用 [SSH 端口转发](docs/server.md) 从本机访问，避免公开这两个 HTTP 端口。云端运行的 Agent 无法直接访问你电脑的回环地址。

## 连接第一个 Agent

1. 在「连接与授权」输入客户端名称，选择「平台统一入口」，点击「创建连接」。保存只显示一次的客户端凭据。管理口令仅供浏览器登录。
2. 展开新连接，在「集合 · 个人」勾选「读取」，点击「保存权限」。如需自动写入普通记忆，可另外勾选「更新」和「自动保存」。集合授权也适用于后来添加的普通条目。
3. 在「个人记忆」保存一条测试偏好，例如主题填「读书会」，内容填「按章节整理」。将下面的 MCP 地址和该连接的 Bearer 凭据配置到客户端。
4. 让 Agent 调用 `recall_memory` 查询「读书会」，核对能否读到「按章节整理」。撤销连接后，使用原凭据再次调用应该失败。

### 客户端配置

每个客户端用不同凭据。通过密码管理器或客户端启动环境提供变量值，只放令牌本身，配置文件中保留变量名。不要把令牌发给 Agent，或写进仓库、命令行参数及 URL。已有同名连接时先确认目标实例。

**[Codex](https://developers.openai.com/codex/mcp/)** 可以在 `~/.codex/config.toml` 中添加以下内容，并将凭据通过 `OPENALONG_CODEX_TOKEN` 传给 Codex 进程。

```toml
[mcp_servers.openalong]
url = "http://127.0.0.1:8020/mcp/"
bearer_token_env_var = "OPENALONG_CODEX_TOKEN"
```

**[Claude Code](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json)** 可以在所选项目的 `.mcp.json` 中合并以下配置。确保 Claude Code 进程能读取 `OPENALONG_CLAUDE_TOKEN`。

```json
{
  "mcpServers": {
    "openalong": {
      "type": "http",
      "url": "http://127.0.0.1:8020/mcp/",
      "headers": { "Authorization": "Bearer ${OPENALONG_CLAUDE_TOKEN}" }
    }
  }
}
```

重载客户端并检查工具列表。具体的工具显示名取决于客户端。支持 Streamable HTTP 和 Bearer 请求头的其他本地客户端也可使用相同入口。

### 接续项目与接入服务

在「项目历史」创建项目，回到「连接与授权」分别给两个连接授予「读取」和需要的「追加」权限。第一个 Agent 用 `project.list` 取得项目 ID，调用 `project.append` 记录进展。另一个 Agent 用 `project.context` 读取同一项目，正式决定和近期记录分开展示。可参考[双客户端测试](tests/test_self_host.py)。

「服务市场」可添加自己配置的服务。第三方授权由服务提供方管理，控制台还需为每个 Agent 分配允许的操作。仓库附带一个[只读选书服务](examples/README.md)，可在本地演练授权和查询。

## 选择部署方式

| 使用场景 | 从这里开始 |
| --- | --- |
| 本机个人使用 | 本页的 `openalong` 命令，单所有者控制台和独立客户端凭据 |
| Linux 服务器个人使用 | [常驻进程、SSH、备份、恢复和升级](docs/server.md) |
| 邀请注册、多用户 Web Console、OAuth | [高级部署](docs/multi-user.md)，需 HTTPS、Logto 和 PostgreSQL |
| 用同一条提示词在当前客户端安装或更新 | [安装与迁入](docs/openalong-agent-install.md)，支持六种客户端，常驻规则须由本人确认 |

个人模式默认只监听回环地址，不启用外部模型分析。记忆和项目历史由服务器按账号加密保存，运行时在内存中解密查询。`hub.sqlite3` 是加密容器，备份与恢复请使用[维护命令](docs/server.md#备份和恢复个人实例)。请保护运行主机、外置密钥和下载的明文导出。授予 Agent 读取权限后，客户端可能将读取结果发送到它使用的模型服务。

## 开发与验证

```sh
uv sync --locked
uv run --locked python scripts/verify_hub.py
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

验证脚本使用临时数据库和真实回环 MCP 客户端。测试使用合成数据，部分测试需要可用的本地端口。可选的 PostgreSQL 隔离测试使用 `POP_TEST_POSTGRES_BIN` 指向含 `initdb`、`pg_ctl` 和 `psql` 的 PostgreSQL 14+ 目录。macOS 临时钥匙串测试需显式设置 `POP_TEST_MAC_KEYCHAIN=1`。

## 许可

OpenAlong 以 **[PolyForm Noncommercial License 1.0.0](LICENSE)** 公开源码。允许在许可范围内自部署、使用、修改和再分发。**一般商业用途不获授权**，包括把本项目作为收费托管服务运营。特定机构的许可、再分发通知义务和其他细节以[许可原文](https://polyformproject.org/licenses/noncommercial/1.0.0)为准。第三方依赖适用各自的许可。

This is source-available software for noncommercial use. The [license](LICENSE) restricts commercial use, so the project falls outside the [OSI Open Source Definition](https://opensource.org/osd).
