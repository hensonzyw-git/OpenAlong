# 在自己的服务器运行 OpenAlong

单人模式只需一台允许 SSH 本地转发的主机。先用普通用户完成下列步骤。需要多人邀请注册或允许远程云端客户端访问时，请改用[多用户方案](multi-user.md)，不要将本页的管理端口反向代理到公网。

## 先验证前台运行

在服务器安装 Git 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)，然后运行以下命令。

```sh
cd "$HOME"
git clone https://github.com/hensonzyw-git/OpenAlong.git
cd OpenAlong
uv sync --locked --no-dev
.venv/bin/openalong
```

根据提示输入本次管理口令，至少 16 个字符。程序会创建 `~/.local/share/openalong` 并在回环地址监听两个端口。在**自己的电脑**另开终端，替换 SSH 用户名和主机名，核对服务器指纹后建立[本地转发](https://man.openbsd.org/ssh#L)。

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:8020:127.0.0.1:8020 \
  -L 127.0.0.1:8021:127.0.0.1:8021 user@server.example.org
```

保持隧道开启，打开 [控制台](http://127.0.0.1:8021/)，按[连接步骤](../README.md#连接第一个-agent)为当前电脑配置 `http://127.0.0.1:8020/mcp/`。其他电脑需要各自建立隧道。SSH 断开只影响隧道，常驻服务及其已发凭据仍然有效。

如果出现 `Address already in use`，可以在服务器启动命令后添加 `--port 8120 --admin-port 8121`，将隧道两端及访问地址全部同步调整。服务会检查 Host 和 Origin，端口需一致。

## 在 Linux 上常驻运行

可选的[用户级 systemd 服务](../deploy/openalong.service)假设代码在 `~/OpenAlong`。先关闭前台进程。使用下列命令由本人输入专用控制台口令，口令以明文单独保存在服务器上，仅限当前用户读取。请勿复用系统登录密码。如果前台更改过端口，安装前请在服务文件的 `ExecStart` 中加上同一组端口参数。若不希望在磁盘上存储口令，可继续采用前台运行。

```sh
(
set -eu
cd "$HOME/OpenAlong"
umask 077
mkdir -p "$HOME/.config/openalong" "$HOME/.config/systemd/user"
.venv/bin/python - <<'PY'
import getpass
from pathlib import Path

password = getpass.getpass("New OpenAlong console password (16+ characters): ")
if len(password) < 16 or password != getpass.getpass("Repeat: "):
    raise SystemExit("Password too short or inputs differ.")
with (Path.home() / ".config/openalong/owner.secret").open("x") as stream:
    stream.write(password)
PY
install -m 600 deploy/openalong.service "$HOME/.config/systemd/user/openalong.service"
systemctl --user daemon-reload
systemctl --user enable --now openalong.service
systemctl --user status openalong.service
)
```

已有口令文件时创建步骤会拒绝覆盖。若需轮换，安全替换该文件，保留 `0600` 权限，然后 `systemctl --user restart openalong`。轮换管理口令不会撤销已有 MCP 连接，请到控制台分别撤销。若服务器在退出登录后停止用户服务，可由管理员按主机策略配置 [linger](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html#enable-linger%20USER%E2%80%A6)。

## 备份和恢复个人实例

数据库包含记忆、历史、连接和授权等私人内容。密钥只加密部分字段。请把备份保存到受保护的存储，并将原 `hub.key` 另行安全保管。勿在运行时仅复制 SQLite 主文件。仓库自带的备份命令使用 SQLite 备份接口并校验完整性。

```sh
cd "$HOME/OpenAlong"
umask 077
mkdir -p "$HOME/openalong-backups"
snapshot="$HOME/openalong-backups/$(date +%Y%m%d-%H%M%S).sqlite3"
.venv/bin/openalong --backup "$snapshot"
```

若使用自定义目录，请给备份命令传入相同的 `--home`。备份只包含数据库。若启用了本地 Git 决定依据，还需单独备份数据目录中的 `reviews/` 和自己使用的扩展配置。未完成的迁移预览和模型分析状态可能在快照中失效。

恢复前停止旧服务，保留旧目录用于回退。将 `snapshot` 设为已核对的备份文件路径，`saved_key` 设为与该实例匹配的密钥备份路径。下例恢复到全新目录，使用临时端口核验。

```sh
(
  set -eu
  : "${snapshot:?set the snapshot path}" "${saved_key:?set the original key path}"
  restore="$HOME/.local/share/openalong-restored"
  mkdir -m 700 "$restore"
  install -m 600 "$snapshot" "$restore/hub.sqlite3"
  install -m 600 "$saved_key" "$restore/hub.key"
  .venv/bin/openalong --home "$restore" --port 8120 --admin-port 8121
)
```

在自己的电脑上另开终端，运行 `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8121:127.0.0.1:8121 user@server.example.org`，将登录目标换成你的服务器。打开[临时控制台](http://127.0.0.1:8121/)核对恢复结果。

**个人快照可能恢复当时仍有效、后来已撤销的连接。** 先在受控环境检查记忆、项目、授权和服务状态，撤销过时的连接并重新核对上游凭据。完成后停止临时进程，把常驻服务的 `ExecStart` 加上 `--home %h/.local/share/openalong-restored`，重新加载单元并启动。多用户实例有独立的[恢复规则](multi-user.md#备份与恢复)。

## 更新

先完成备份，记录 `git rev-parse HEAD` 的版本并检查新版本说明。以下命令适用于用户级 systemd 服务，手动模式改为停止并重新运行前台命令。

```sh
cd "$HOME/OpenAlong"
git pull --ff-only && systemctl --user stop openalong && \
  uv sync --locked --no-dev && systemctl --user start openalong
```

更新后重新验证登录、授权读取和撤销。若有数据结构变更需回退，请使用匹配版本与备份恢复到新目录，避免覆盖更新后产生的数据。
