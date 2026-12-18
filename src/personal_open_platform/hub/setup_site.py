"""Public, credential-free installation guide and reproducible local packages."""

import hashlib
import io
import os
import re
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from fastapi import Request
from fastapi.responses import HTMLResponse, Response

from . import agent_setup, plugin_update
from .release_info import distribution

ROOT = Path(__file__).parent
CLIENTS = {
    "codex": "Codex",
    "claude": "Claude Code",
    "workbuddy": "WorkBuddy",
    "qwenwork": "千问办公",
}
BRIDGE = "openalong_connect.pyz"
OTHER_CLIENTS = {
    "antigravity": (
        "Antigravity",
        "在插件管理中核对私有来源和信任要求。已有 OpenAlong 连接可先查项目。本版 CLI 不会改写该端配置。",
        "Check which private sources you can trust in the plugin manager. If you already have an OpenAlong connection, try reading a project. This CLI leaves your Antigravity settings untouched.",
    ),
    "cursor": (
        "Cursor / Grok Build",
        "先在目标工作区检查 MCP 与组织策略。已配置的连接可先验证项目读取，本版没有该端的自动安装器。",
        "Check MCP settings and organization policies in your workspace. If a connection exists, try reading a project. Automatic installation is unavailable for these clients.",
    ),
    "openclaw": (
        "OpenClaw",
        "核对本机受信任的插件来源和会话访问权限。没有可读证据时无法自动补漏。",
        "Review trusted plugin sources and session permissions on this device. Automatic recovery of missing records requires access to supporting evidence.",
    ),
    "geminicli": (
        "Gemini CLI",
        "请先确认当前版本仍可加载原有扩展。迁移到新客户端后需重新核对连接。",
        "Check that your version can still load existing extensions. Verify the connection again after moving to a new client.",
    ),
    "chatgpt": (
        "ChatGPT",
        "在应用或连接器设置中查找 OpenAlong。网页端不能替你在本机启用插件。手机端需单独核对当前账号可用性。",
        "Look for OpenAlong in your app or connector settings. The web app cannot enable local plugins for you. Check availability for your account separately on mobile.",
    ),
    "cowork": (
        "Claude / Cowork",
        "请先核对你所在组织是否允许自定义连接器和插件。Claude Code 的安装命令仅供终端版使用。",
        "Check whether your organization allows custom connectors and plugins. The Claude Code installation commands apply only to the terminal client.",
    ),
    "muse": (
        "Meta Muse",
        "核对自定义连接器入口和当前账号的连接状态。此端没有可用的本机安装命令。",
        "Check the custom connector settings and your account’s connection status. There is no local installation command for this client.",
    ),
    "gemini": (
        "Gemini 应用",
        "先核对当前地区与账号是否支持自定义扩展。未核验授权时请勿提交项目材料。",
        "Check whether your region and account support custom extensions. Confirm access permissions before sharing any project materials.",
    ),
}


def connector(resource):
    """Bundle only standard-library client modules. Never include live profiles."""
    modules = {
        "__main__.py": b"from client.openalong_connect import main\nraise SystemExit(main())\n",
        "client/__init__.py": b"",
    }
    for name in ("openalong_connect", "wire_values", "keychain", "desktop_review"):
        modules[f"client/{name}.py"] = (ROOT / (name + ".py")).read_bytes()
    bridge = "client/openalong_connect.py"
    plugin_update.validate_origins(resource.removesuffix("/mcp/"), resource)
    modules[bridge], count = re.subn(
        rb'^RESOURCE = ""$',
        ("RESOURCE = " + repr(resource)).encode(),
        modules[bridge],
        flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("invalid_bridge_template")
    modules[bridge] = modules[bridge].replace(
        b'PACKAGE_VERSION = "development"',
        ("PACKAGE_VERSION = " + repr(agent_setup.VERSION)).encode(),
    )
    out = io.BytesIO()
    with ZipFile(out, "w") as archive:
        for path, content in modules.items():
            archive.writestr(ZipInfo(path), content, compress_type=ZIP_DEFLATED)
    return out.getvalue()


def release(origin, resource, root):
    bridge = connector(resource)
    return {
        "openalong.py": agent_setup.installer_bytes(
            origin, resource, root, plugin_update.sha256_hex(bridge)
        ),
        BRIDGE: bridge,
    }


def all_assets(origin, resource, root):
    plugin_update.validate_origins(origin, resource)
    files = release(origin, resource, root)
    for host in CLIENTS:
        files[f"openalong-{host}.zip"] = agent_setup.plugin_zip(
            host, script=files["openalong.py"], resource=resource
        )
    return files


def commands(origin, artifacts, *, zh=True):
    """Print every expected digest alongside a download into a new directory."""
    requirement = (
        "需要 Python 3.11 或以上版本" if zh else "Python 3.11 or later is required"
    )
    download = []
    for name, data in artifacts.items():
        download.append(f"curl -fsS '{origin}/downloads/{name}' -o {name}")
        download.append(
            f"echo '{hashlib.sha256(data).hexdigest()}  {name}' | shasum -a 256 -c -"
        )
    return " &&\n".join(
        [
            (
                "openalong_python=$(for py in python3 python3.15 python3.14 python3.13 python3.12 python3.11; do\n"
                '  if "$py" -I -c "import sys; sys.exit(sys.version_info < (3, 11))" 2>/dev/null; then\n'
                '    command -v "$py"; break\n'
                "  fi\ndone)"
            ),
            f'test -n "$openalong_python" || {{ echo "{requirement}" >&2; false; }}',
            "workdir=$(mktemp -d)",
            'cd "$workdir"',
            *download,
            '"$openalong_python" -I openalong.py detect',
        ]
    )


def instructions(origin, command, version, source):
    return f"""# 安装 OpenAlong · {version}

仅在用户指定的当前客户端安装。先检查已有 openalong 连接和冲突。不要索取密码、令牌或把凭据粘贴到对话。不要改其他客户端，也不要更改安全默认值。项目、记忆和服务的范围由账号所有人在 Console 统一管理。

## 下载与核对

要求 Python 3.11 或更高版本。下列命令供 macOS 终端使用，会查找可用的解释器。后续步骤中的 python3 请替换为找到的解释器路径，保留下载目录以便后续操作。只从本人核对过的原实例下载。校验失败即停止。

{source}

**仅升级已有插件时**，先核对本机已有安装。未安装、仅用远程 MCP、已是最新版或已禁用时保持原状。确认当前客户端、原实例及发布者后，使用下方下载的新安装器运行 `python3 -I openalong.py update --host HOST --source {origin}`。已签名时还须由本人独立核对并追加 `--trust-root 指纹`。沿用连接和登录，不执行首次安装。无法确认来源时停止。更新后重载再核对，未明确开启自动安装时只提醒。用 `doctor` 离线诊断，`check` 立即检查，`settings --policy remind` 只提醒，`settings --policy auto` 开启本机兼容更新。都需指定 `--host codex` 或 `--host claude`。更新设置由本人决定。

```sh
{command}
```

## 选择当前 Agent

1. 若不能确定本机目标，请用户选择。不要从远端沙箱安装到错误设备。已有可用安装先用 doctor 核对，不重复登录。只为 Codex 或 Claude Code 执行后续安装命令。
2. 将下方 HOST 替换为 codex 或 claude。先说明会添加本地插件、Skill 和事件钩子，保留现有 MCP。安装时若有冲突，请用户核对，不能覆盖其他配置。
   - 安装 `python3 -I openalong.py install --host HOST`。已签名时先核验原实例和根指纹，追加 `--trust-root 指纹`。
   - 诊断 `python3 -I openalong.py doctor --host HOST`
   - 已有 MCP 沿用原连接。新建本地桥接需要 macOS 钥匙串。先核对 doctor，有本地凭据时先在 Agent 验证读取。只有确认登录缺失或失效时才用 `python3 -I openalong.py login --host HOST`，由本人在系统浏览器确认。重复授权可能取消待处理的申请。
   - 仅本人明确要求本地桥接更换账号时，登录命令可追加 `--new-connection`。完成后本机改用新连接，旧连接需在原账号 Console 单独断开。

## 启用插件并核对 Hooks

按客户端提示启用插件并重载。根据用户实际使用的界面提供指引，不能根据安装命令推断用户在用 CLI。

- **Codex 桌面 App** 请本人直接点输入框旁的 **Review hooks**，或打开 **设置 → Hooks**。无需转到终端。
- **Codex CLI** 请本人在 Codex 交互会话中输入 `/hooks`。
- **Claude Code** 可用 `/hooks` 只读查看插件来源和命令，按 Claude Code 的提示处理权限。

在 Codex 中，请本人核对 `openalong@openalong-local` 的 `SessionStart`、`PostToolUse` 和 `Stop`，确认各项调用该插件的 `openalong.py hook --host codex` 后逐项信任。不要代为信任或绕过审阅。更新后如再次提示，请重新核对。

## 验证接续

1. 新开会话，调用 openalong 的 project_list 和用户指定项目的 project_context 核对一条项目事实。需要用户另开会话时给出继续指令和工作目录。若没有可见项目，先区分空账号、权限受限和未连接，不能用新建项目代替验证。
2. 分别说明安装、Hook 信任、项目读取与实际补录的结果。`doctor` 成功或项目可读都不能证明 Hook 已受信任。未能确认时标明待核对。需要 Git 补漏时，核对当前仓库绑定、主动记录开关和项目追加权限。客户端仍可能拒绝写入，补录以成功回执和回读为准。
3. 用户希望迁入时，先本地运行 `python3 -I openalong.py discover --host codex`（仅限获准的 Codex 来源）或 `python3 -I openalong.py discover --path .`，按插件 Skill 预览候选，待用户确认后建项或关联。未获准时不要读取历史对话。
4. 更新或本地移除用 `python3 -I openalong.py update --host HOST` 或 `python3 -I openalong.py uninstall --host HOST`。本地移除后仍需在 Console 断开连接才能撤销授权。

## 其他客户端

WorkBuddy、千问办公目前提供待验证的手动导入包。请从 {origin}/install 选择对应客户端，先核对导入入口、信任和授权。豆包工作、网页端或不支持本机命令的环境只展示能确认的手动步骤。不支持时请明确说明，不能把下载、安装或发现工具当成调用成功。
"""


def instructions_en(origin, command, version, source):
    return f"""# Install OpenAlong · {version}

Install OpenAlong only in the client the user selected. Check for an existing `openalong` connection and configuration conflicts first. Never request passwords or tokens or paste credentials into chat. Leave other clients and security defaults unchanged. The account owner manages project, memory and service access in the Console.

## Download and verify

Run these commands in Terminal on macOS. They locate Python 3.11 or later. In the steps below, replace `python3` with the path to that interpreter and stay in the download directory. Download only from the original trusted HTTPS site. Stop if a checksum fails.

{source}

**Updating an existing plugin**. Check the current client first. Keep remote-only, missing, disabled or current installations unchanged. Verify the original instance and publisher. From the new download below run `python3 -I openalong.py update --host HOST --source {origin}`. For signed packages add `--trust-root FINGERPRINT` after independent verification by the user. Skip first-time setup and keep the existing connection and login. Stop if the source is uncertain. Recheck after reload. Use `doctor` offline, `check` for a manual check, `settings --policy remind` for notifications only (default) or `settings --policy auto` to enable compatible updates. Specify `--host codex` or `--host claude` for each command. Let the user choose their policy.

```sh
{command}
```

## Choose the current client

1. If the target device or client is unclear, ask the user to choose. Make sure you are on the intended device before running commands in a remote sandbox. Check an existing installation with `doctor` before asking the user to sign in again. Run the installation commands below only for Codex or Claude Code.
2. Replace `HOST` with `codex` or `claude`. Explain that installation adds a local plugin, a skill and event hooks while preserving existing MCP connections. If you encounter a conflict, stop and ask the user to review it. Never overwrite other settings.
   - Install with `python3 -I openalong.py install --host HOST`. For signed builds verify the original instance and add `--trust-root FINGERPRINT` after checking it independently.
   - Check the installation with `python3 -I openalong.py doctor --host HOST`.
   - Reuse an existing MCP connection. A new local bridge requires macOS Keychain. Check the output of `doctor`. If local credentials exist, first test read access in the agent. Run `python3 -I openalong.py login --host HOST` only if sign-in is missing or expired. The user must confirm in the system browser. Authorizing again can cancel pending requests.
   - Add `--new-connection` only if the user explicitly asks to switch accounts on the local bridge. The device will use the new connection. The user must disconnect the previous connection separately in the original account’s Console.

## Enable the plugin and review hooks

Follow the client’s prompts to enable the plugin and reload. Check which interface the user uses before giving instructions. A terminal installation alone does not tell you which interface they use.

- **Codex desktop app** — Ask the user to select **Review hooks** next to the message box or open **Settings → Hooks**. They can do this entirely in the app.
- **Codex CLI** — Ask the user to enter `/hooks` in an interactive Codex session.
- **Claude Code** — Use `/hooks` for a read-only view of plugin sources and commands. Follow the client’s prompts to manage permissions.

In Codex, ask the user to inspect `SessionStart`, `PostToolUse` and `Stop` under `openalong@openalong-local`. Before trusting each hook, they should verify that it runs the plugin’s `openalong.py hook --host codex` command. Never approve trust for the user or bypass review. Repeat this check if prompted after an update.

## Verify project access

1. Start a new session. Use OpenAlong’s `project_list` and `project_context` to verify one fact about the project the user selected. If the user needs to start the session, provide the working directory and a prompt to continue. If no projects appear, check whether the account is empty, access is restricted or the client is disconnected. Never create a project to pass this check.
2. Report installation, hook trust, project reads and any recovery of missing records separately. Neither a successful `doctor` check nor a project read confirms hook trust. Flag anything you could not verify. To recover missing Git records, check the repository binding, automatic recording setting and permission to append to the project. The client can still block a write. Confirm a successful receipt and read back the record.
3. If the user asks to import projects, run `python3 -I openalong.py discover --host codex` locally for authorized Codex sources only, or use `python3 -I openalong.py discover --path .`. Follow the plugin skill to preview candidates. Get confirmation before creating or linking projects. Do not read past conversations without permission.
4. Run `python3 -I openalong.py update --host HOST` to update or `python3 -I openalong.py uninstall --host HOST` to remove the local plugin. After local removal, disconnect the client in the Console to revoke access.

## Other clients

WorkBuddy and QwenWork offer test packages for manual import. Choose the client at {origin}/install and check how to import, review trust and authorize access. For Doubao Work, web apps and environments without local commands, show only verified manual steps. State any limitations clearly. Downloading a package, installing a plugin or discovering a tool does not prove that a tool call succeeded.
"""


def mount_install(app, env, origin, resource):
    directory = os.environ.get("OPENALONG_RELEASE_DIR")
    version = agent_setup.VERSION
    trust = ""
    signed = {}
    if directory:
        item, signed, assets = distribution(directory)
        if (item["origin"], item["resource"]) != (origin, resource):
            raise ValueError("wrong_release_instance")
        trust = plugin_update.sha256_hex(signed["root.pem"])
        version = item["package"]
    else:
        assets = all_assets(origin, resource, "")
    artifacts = {key: assets[key] for key in ("openalong.py", BRIDGE)}
    source = f"{origin} · MCP {resource} · "
    if trust:
        source += "Root SHA-256 " + trust
    command = commands(origin, artifacts)
    command_en = commands(origin, artifacts, zh=False)
    prompt = (
        f"请阅读 OpenAlong 的安装说明（{origin}/install.md），为当前 Agent 安装并连接 OpenAlong。"
        "保留已有配置。需要登录或信任 Hooks 时，请告诉我在当前客户端哪里确认。完成后检查能否接续我的项目。"
    )
    prompt_en = (
        f"Read the OpenAlong setup guide at {origin}/install.en.md and connect this agent to OpenAlong. "
        "Keep my existing settings. If I need to sign in or trust hooks, show me where to do that in this client. "
        "Then check whether you can pick up where I left off on my project."
    )
    upgrade = (
        f"请检查当前客户端的 OpenAlong 本地插件。确认安装说明（{origin}/install.md）来自原实例后，"
        "按说明校验并升级到最新兼容版，保留现有连接、配置和权限。未安装或只连了远程 MCP 时，请勿安装。"
        "请告诉我升级结果、当前版本，以及是否需要重载或由我确认权限。"
    )
    upgrade_en = (
        f"Check this client's local OpenAlong plugin. Verify that {origin}/install.en.md is the "
        "original instance’s setup guide. Follow it to verify and update the plugin to the latest "
        "compatible version. Keep my connections, settings and permissions. Skip installation if I "
        "have no plugin or use remote MCP only. Report the result, current version and any required "
        "reload or permission review."
    )
    template = env.get_template("setup.html")
    static = {name: (ROOT / name).read_bytes() for name in ("setup.css", "setup.js")}

    @app.get("/install")
    def install(request: Request):
        zh = request.state.zh
        return HTMLResponse(
            template.render(
                zh=zh,
                prompt=prompt if zh else prompt_en,
                upgrade=upgrade if zh else upgrade_en,
                source=source,
                resource=resource,
                trust=trust,
                command=command if zh else command_en,
                clients=CLIENTS if zh else {**CLIENTS, "qwenwork": "QwenWork"},
                other_clients={
                    k: (
                        "Gemini app" if k == "gemini" and not zh else name,
                        chinese if zh else english,
                    )
                    for k, (name, chinese, english) in OTHER_CLIENTS.items()
                },
                version=version,
            )
        )

    @app.get("/install.md")
    def guide():
        text = source if trust else source + "未建立签名信任，限手动安装"
        return Response(
            instructions(origin, command, version, text), media_type="text/markdown"
        )

    @app.get("/install.en.md")
    def guide_en():
        text = (
            source
            if trust
            else source + "No signing trust established. Manual installation only."
        )
        return Response(
            instructions_en(origin, command_en, version, text),
            media_type="text/markdown",
        )

    @app.get("/setup.css")
    def css():
        return Response(static["setup.css"], media_type="text/css")

    @app.get("/setup.js")
    def js():
        return Response(static["setup.js"], media_type="text/javascript")

    @app.get("/downloads/{package}/{file}")
    def immutable(package: str, file: str):
        if not signed or package != version or file not in assets:
            return Response(status_code=404)
        return Response(assets[file], media_type="application/octet-stream")

    @app.get("/downloads/{file}")
    def download(file: str):
        data = assets.get(file, signed.get(file))
        if data is None:
            return Response(status_code=404)
        return Response(
            data,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{file}"',
                "X-Checksum-SHA256": hashlib.sha256(data).hexdigest(),
            },
        )
