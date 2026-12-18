# 多用户自部署版 · Agent 安装与项目迁入

本文适用于已配置 HTTPS、多用户网站和 OAuth 的实例。个人模式请按仓库 README 的快速入门，在客户端手动添加 MCP 地址和授权信息。

在你信任的自部署网站打开 `/install`，核对显示的 MCP 地址，再复制提示词给当前 Agent。网站域名用于下载，MCP 域名用于登录和业务调用。只运行来自你信任的运营者的代码。页面上的校验值可检测下载损坏，无法判断网站本身是否可信。

运营者也可在仓库根目录运行以下命令，为指定实例生成离线包。将两个示例地址分别替换成网站 HTTPS 地址和完整的 MCP 地址。请通过独立渠道核对网站、资源地址和发布者指纹。有签名时将 OPENALONG_RELEASE_DIR 指向本实例的已签目录。

```sh
uv run --frozen python scripts/build_agent_setup.py --origin https://app.example.org --resource https://mcp.example.org/mcp/
```

构建产物保存在 `dist/`。不同实例的脚本与桥接程序不能混用。仓库中的原始脚本没有预设服务地址。

## 在当前设备使用

在 macOS 上需要 Python 3.11 或更新版本，并已安装目标客户端的命令行工具。解压后在该目录运行下面的命令。本文使用 `python3.11`，可以换成本机符合版本要求且长期可用的解释器。保持 `openalong.py` 与 `openalong_connect.pyz` 在同一目录。

```sh
shasum -a 256 -c SHA256SUMS
python3.11 -I openalong.py detect
```

校验不通过或 `detect` 的 `resource` 与选定的 MCP 地址不一致时停止。仅安装当前设备上你选择的客户端。以下以 Codex 为例，Claude Code 使用 `--host claude`。不要在远端沙箱中替另一台机器操作。对已签名的下载，还需要本人通过独立渠道核对原站点、MCP 资源地址和发布根公钥的 SHA-256 指纹。首次安装时在 `install` 命令后追加 `--trust-root 已核对的指纹`。未配置签名的实例仅支持主动安装。

```sh
python3.11 -I openalong.py install --host codex
python3.11 -I openalong.py doctor --host codex
```

- 看到 `existing` 时沿用用户级 MCP，保留已有账号和配置。Claude Code 单个项目中的 MCP 只适用于对应目录，安装器不会读取或覆盖这些设置。若客户端同时列出多个同名连接，请先核对来源再使用。遇到用户级来源冲突或安装文件被人工修改时，安装器会停止。
- 看到 `bridge` 时，本地连接器由客户端按需启动。有凭据先重载并试读。确认缺少登录或登录失效后，运行 `python3.11 -I openalong.py login --host codex`，本人在浏览器完成连接。凭据按 MCP 地址和客户端分别保存在 macOS 钥匙串。重复授权可能取消该连接待处理的申请。
- 仅更换桥接账号时在登录命令后加 `--new-connection`。成功后本机使用新连接。原账号的旧连接需在原账号 Console 断开。请重启已打开的客户端会话。

## 安装后，在当前客户端核对 Hooks

**用 Codex 桌面 App 时，直接在 App 内完成信任，无需打开终端。** 启用插件并按提示重载后，按你使用的客户端操作。

- **Codex 桌面 App** 在输入框旁点 **Review hooks**，或打开 **设置 → Hooks**。
- **Codex CLI** 在 Codex 交互会话中输入 `/hooks`。
- **Claude Code** 在会话中输入 `/hooks`，只读查看插件来源和命令。按 Claude Code 自己的提示处理权限。

在 Codex 中，找到来源为 `openalong@openalong-local` 的以下三项。检查每项是否调用该插件的 `openalong.py hook --host codex`，确认无误后逐项信任。来源或命令不符时不要信任，保留其他插件的设置。

| Hook | 用途 |
| --- | --- |
| `SessionStart` | 在新会话中定位当前项目，按本机选择检查原实例的兼容更新 |
| `PostToolUse` | 在项目工具调用后核对仓库关联和记录回执 |
| `Stop` | 在会话结束前提醒 Agent 检查未核对的 Git 提交 |

确认三项均已启用并受信任。未信任时 Codex 会跳过相应 Hook，即使项目能读取，Git 补漏也可能不运行。`doctor` 只检查本机安装和连接配置，无法确认 Hook 信任。插件更新后如有新的审阅提示，请重新核对。[Codex 官方说明](https://learn.chatgpt.com/docs/hooks#plugin-bundled-hooks) · [Claude Code 官方说明](https://code.claude.com/docs/en/hooks#the-hooks-menu)

新开会话，让 Agent 调用 `project_list`、`project_context` 核对一项已知事实。空账号、没有权限、登录失效需分开处理。需要自动补漏时，再到 本实例的 Console → 项目历史（`/console/projects`） 确认「主动记录重要进展」已开启、目标项目允许追加且已关联当前仓库。实际补录以写入回执和记录回读为准。

## 从 Codex 迁入

可先预览，无需登录。预览只在本机列出保存的工作区、仓库标识和最近提交时间，不上传内容。

```sh
python3.11 -I openalong.py discover --host codex
python3.11 -I openalong.py discover --path .
python3.11 -I openalong.py history --path . --limit 20
```

后两条中的 `.` 指要核对的工作目录，按需换成实际路径。最后一条只适用于 Git 仓库，输出提交标识和时间。需要继续向前核对时加 `--before` 和完整提交号。

接通后可以对 Agent 说：

> 预览我在 Codex 维护的项目。把已有项目、建议新建、可能需要多仓关联和跳过的项目分开列出。等我确认后只建索引，先不整理历史。

已有项目优先按仓库标识匹配。没有远端的仓库和普通工作目录需核对本机身份。多个仓库可以关联到同一项目，换绑不搬移旧记录。按事项追溯时，明确允许使用哪些历史材料。没有证据的讨论无法自动补全。

## 管理权限和记录

账号所有人在 Console 管理所有已接入和未来接入的 Agent。存量账号先核对一次原有差异并确认切换。项目页设置新项目默认范围、具体项目权限和主动记录，记忆页管理集合及单条例外，服务页管理各服务的操作范围。服务方授权、业务确认和客户端本机审批仍然生效。

开启项目主动记录后，Agent 可以在工作发生变化时记录进展。已信任的 Hook 能在会话结束或下次进入时核对 Git 提交，要求 Agent 先查重再补记。停用主动记录后可明确要求保存某条记录。无权读取的会话、未绑定的仓库和缺少证据的讨论不会自动还原。

## 更新和移除

已安装 0.1.0 的用户须在每台设备上为每个客户端主动更新一次。请在原实例的安装页复制「升级本地插件」提示词，发给实际使用插件的 Agent。仅连接远程 MCP 的用户无需安装。重载时如需本人信任 Hook，仍由本人核对。确认新版本已加载后，可用原有权限读取项目核对结果。

手动升级请从已核对的新版下载目录，按原站安装说明使用 `update --host codex --source 原网站地址`。首次绑定、从未签名版本过渡或更换发布根公钥时，另加 `--trust-root 已核对的指纹`。请勿从普通工具回复里的链接获取更新。遇到来源不明、同名连接、手工编辑、禁用状态或文件校验失败时保留原件。需要新增权限或变更 Hook 时先阅读变更清单，仅在本人接受后为该次手动升级追加 `--approve-changes`。该参数不会授权业务操作或替本人信任插件。

在新版下载目录或受管插件目录中使用以下命令。后两条是两种互斥的本机设置，默认只提醒。

```sh
python3.11 -I openalong.py doctor --host codex
python3.11 -I openalong.py check --host codex
python3.11 -I openalong.py settings --host codex --policy remind
python3.11 -I openalong.py settings --host codex --policy auto
```

`doctor` 离线显示上次核对状态。`check` 立即检查，单独执行不会安装。常规检查在启动或桥接正常通信时触发，结果复用 24 小时。桥接收到新发行序号会提前核对。检查时仅访问原站公开发行记录，不发送业务凭据或工作内容。自动安装仅接受已固定的发布者及兼容的完整包。使用中的桥接只暂存，待可安全替换时再安装。离线或缺少受信任的系统验签工具时继续使用可用旧版。

如果提示 `update_busy_bridge`，请等任务和审批结束后退出所有使用该插件的会话。已开启自动安装时，最后一个桥接正常退出后会重新核验已暂存的更新。若会话被强制中断或未能自动更新，请在客户端外的独立终端进入原实例的新版下载目录，按上文执行手动升级。

若显示更新中断，先保留受管目录和上一套文件。核对实际加载的插件、Hook 和原连接。重载后在正常业务中使用已有读取权核对项目，再运行升级检查。若仍提示 `check_native_plugin_before_recovery` 且客户端无法加载新版，可由本人确认退出客户端，从本次经校验的更新包执行下方卸载命令，再按原实例说明安装。若文件或来源不符则保留现场，联系管理员。不要反复重装、改写回执或撤销云端操作。

仅移除当前端用 `python3.11 -I openalong.py uninstall --host codex`。卸载保留原 MCP 和账号授权。要终止访问，请在 Console 的 Agent 连接页断开对应连接。

包内 Codex 和 Claude Code 的 ZIP 供核对插件结构，推荐使用上面的 CLI。WorkBuddy、千问办公 ZIP 为手动导入测试包，尚未验证普通账号安装与首次调用。豆包工作仅核对到插件和技能入口。本版没有为其提供未经验证的安装命令。
