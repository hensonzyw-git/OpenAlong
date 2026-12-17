# 多用户自部署版 · Agent 安装与项目迁入

本文适用于已配置 HTTPS、多用户网站和 OAuth 的实例。个人模式请按仓库 README 的快速入门，在客户端手动添加 MCP 地址和授权信息。

在你信任的自部署网站打开 `/install`，核对显示的 MCP 地址，再复制提示词给当前 Agent。网站域名用于下载，MCP 域名用于登录和业务调用。只运行来自你信任的运营者的代码。页面上的校验值可检测下载损坏，无法判断网站本身是否可信。

运营者也可在仓库根目录运行以下命令，为指定实例生成离线包。将示例地址替换为该实例实际的完整 MCP 地址。

```sh
uv run --frozen python scripts/build_agent_setup.py --resource https://mcp.example.org/mcp/
```

构建产物保存在 `dist/`。不同实例的脚本与桥接程序不能混用。仓库中的原始脚本没有预设服务地址。

## 在当前设备使用

在 macOS 上需要 Python 3.11 或更新版本，并已安装目标客户端的命令行工具。解压后在该目录运行下面的命令。本文使用 `python3.11`，可以换成本机符合版本要求且长期可用的解释器。保持 `openalong.py` 与 `openalong_connect.pyz` 在同一目录。

```sh
shasum -a 256 -c SHA256SUMS
python3.11 -I openalong.py detect
```

校验不通过或 `detect` 返回的 `resource` 与预期 MCP 地址不一致时停止。仅安装当前设备上你选择的客户端。以下以 Codex 为例，Claude Code 使用 `--host claude`。不要在远端沙箱中替另一台机器操作。

```sh
python3.11 -I openalong.py install --host codex
python3.11 -I openalong.py doctor --host codex
```

- 看到 `existing` 时沿用同一实例的用户级 MCP，保留已有账号和配置。Claude Code 单个项目中的 MCP 只适用于对应目录，安装器不会读取或覆盖这些设置。若客户端同时列出多个同名连接，请先核对来源再使用。遇到用户级来源冲突或安装文件被人工修改时，安装器会停止。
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
| `SessionStart` | 在新会话中定位当前项目 |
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

每个客户端同时管理一个实例。遇到 `different_instance_preserved` 表示已装包属于另一实例，或缺少可核实的实例记录。要切换实例，先用原包卸载、在原 Console 断开授权，再检查已有的同名 MCP 配置。确认已切换到目标实例后重新安装和登录。

更新时从同一实例的新版本目录运行 `python3.11 -I openalong.py update --host codex`，再运行诊断。仅移除当前端用 `python3.11 -I openalong.py uninstall --host codex`。卸载保留原 MCP 和账号授权。要终止访问，请在 Console 的 Agent 连接页断开对应连接。

包内 Codex 和 Claude Code 的 ZIP 供核对插件结构，推荐使用上面的 CLI。WorkBuddy、千问办公 ZIP 为手动导入测试包，尚未验证普通账号安装与首次调用。豆包工作仅核对到插件和技能入口。本版没有为其提供未经验证的安装命令。
