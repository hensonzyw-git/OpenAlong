# 在自己的服务器运行 OpenAlong

单人模式只需一台允许 SSH 本地转发的主机。先用普通用户完成下列步骤。需要多人邀请注册或允许远程云端客户端访问时，请改用[多用户方案](multi-user.md)，不要将本页的管理端口反向代理到公网。

## 先验证前台运行

在服务器安装 Git 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)。全新实例先按[本机启动](../README.md#在本机启动)准备仓库、外置密钥和两个私有目录，完成[运维授权](openalong-operations-v0.3.md)和一次初始化。已有实例请先阅读[旧版迁移说明](#从旧版迁移)。

下文沿用示例路径。在新终端中先定义此函数，供启动和维护命令使用。重要实例请将恢复目录换成已挂载且独立于主机回退范围的存储，初始化、常驻服务与维护命令都要使用同一路径。只在同一台主机上分目录存放，无法防止整机丢失或同时回滚。

```sh
cd "$HOME/OpenAlong"
openalong_local() {
  .venv/bin/openalong --home "$HOME/.local/share/openalong" \
    --key-file "$HOME/.config/openalong/hub.key" \
    --recovery-directory "$HOME/.local/state/openalong-recovery" "$@"
}
openalong_local
```

根据提示输入本次管理口令，至少 16 个字符。程序会核实当前实例、密钥和最新恢复状态，然后在回环地址监听两个端口。在**自己的电脑**另开终端，替换 SSH 用户名和主机名，核对服务器指纹后建立[本地转发](https://man.openbsd.org/ssh#L)。

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:8020:127.0.0.1:8020 \
  -L 127.0.0.1:8021:127.0.0.1:8021 user@server.example.org
```

保持隧道开启，打开 [控制台](http://127.0.0.1:8021/)，按[连接步骤](../README.md#连接第一个-agent)为当前电脑配置 `http://127.0.0.1:8020/mcp/`。其他电脑需要各自建立隧道。SSH 断开只影响隧道，常驻服务及其已发凭据仍然有效。

如果出现 `Address already in use`，可以在服务器启动命令后添加 `--port 8120 --admin-port 8121`，将隧道两端及访问地址全部同步调整。服务会检查 Host 和 Origin，端口需一致。

## 在 Linux 上常驻运行

可选的[用户级 systemd 服务](../deploy/openalong.service)假设代码在 `~/OpenAlong`。先关闭前台进程。使用下列命令由本人输入专用控制台口令，口令以明文单独保存在服务器上，仅限当前用户读取。请勿复用系统登录密码。安装前核对 `ExecStart` 包含 `--key-file %h/.config/openalong/hub.key --recovery-directory %h/.local/state/openalong-recovery`，按前台实际设置调整路径和端口。轮换后要加上当前 `--content-key-file`。常驻进程不应继承维护身份凭据。若不希望在磁盘上存储口令，可继续采用前台运行。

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

## 从旧版迁移

1. 停止旧进程、写入和旧备份作业，保留原目录及 SQLite 的 WAL、共享内存文件，核对授权、待处理任务和磁盘空间。清点旧备份、日志、云快照与其他明文副本的保管者、期限和处置权限。确认无法处置的副本风险前不要切换。
2. 单独备份并核对原 `hub.key`，安全移出数据目录，示例路径为 `~/.config/openalong/hub.key`。保留原值与 `0600` 权限。准备由运行用户持有的空恢复目录和专用备份目录，均为 `0700`。安装新版依赖，只定义上文的函数，先不要启动。
3. 按[运维授权说明](openalong-operations-v0.3.md)为原数据目录配置审计和 `migrate` 授权，目标为回退点的完整路径。下面的确认参数表示已完成副本核对。若提示旧引用需要核实，须用原始定位信息另行确认，完成后才可追加 `--wiki-references-verified`。

```sh
umask 077
mkdir -p "$HOME/openalong-backups"
rollback="$HOME/openalong-backups/rollback-$(date +%Y%m%d-%H%M%S).oa"
openalong_local --maintenance migrate --point "$rollback" --copies-verified
```

迁移会校验旧数据与可核实的凭据，生成单独的加密回退点。回退点可能保留有效授权，须限制访问。若已进入迁移状态后中断，先核对回执和文件，再用 `openalong_local --maintenance resume` 继续，授权动作为 `migrate`，目标为数据目录。禁止重新初始化或手工删除状态文件。完成后核对原有授权、记忆与项目、任务和服务凭据，再恢复流量。

## 备份和恢复个人实例

`hub.sqlite3` 现在是加密容器。运行时在服务器内存中解密查询，应限制主机权限，禁用进程转储，禁用或加密交换空间。独立恢复目录保管最新状态，随提交更新。日常备份、恢复状态和外置密钥需要分开保护，缺少最新依据时不能仅凭旧备份恢复。

### 创建与清理

以下命令要求[维护授权](openalong-operations-v0.3.md)。`backup` 以新文件完整路径为目标，`cleanup` 以专用备份目录为目标。提前确定文件名并核对授权。备份命令会在隔离副本中清理不应保留的状态、加密并读回核实。目标文件必须尚不存在。

```sh
umask 077
mkdir -p "$HOME/openalong-backups"
snapshot="$HOME/openalong-backups/hub-$(date +%Y%m%d-%H%M%S).oa"
openalong_local --backup "$snapshot"
```

另行调度清理，备份失败时也要运行。清理后最多保留 7 份日常备份，日常备份和迁移回退点自生成起最长 7 天，复制不延长有效期。目录只存当前实例的恢复点。无法核验的文件和最后一份有效备份即将过期的告警均需跟进。

```sh
openalong_local --maintenance cleanup --point "$HOME/openalong-backups"
```

外部扩展配置与独立 Git 来源需另行保护。请核实配置中是否存在未纳入加密范围的本地副本。

### 恢复到新目录

先停旧服务并确认其无法再写入，保留旧目录。选定有效备份，将 `snapshot` 设为其完整路径。以下操作会把写入权转给新目录。先建立全新的 `0700` 目录，按新目录的路径配置运维授权，`restore` 的目标为选定备份。继续使用原实例的密钥和最新恢复目录。

```sh
restore="$HOME/.local/share/openalong-restored"
mkdir -m 700 "$restore"
```

授权就绪后可先在干净目录给下方命令追加 `--verify-only`。该模式只核验，返回备份世代和未核实组数量，`activated` 为 `false`。如有缺口，先找回独立最新材料。确认要接管后再执行以下命令。

```sh
.venv/bin/openalong --home "$restore" \
  --key-file "$HOME/.config/openalong/hub.key" \
  --recovery-directory "$HOME/.local/state/openalong-recovery" \
  --maintenance restore --point "$snapshot"
```

恢复会核验备份和独立最新提交，保留备份后已提交的更正、删除和撤权。无法确定最新状态时保持隔离。成功后退出维护环境，在临时端口核验。

```sh
.venv/bin/openalong --home "$HOME/.local/share/openalong-restored" \
  --key-file "$HOME/.config/openalong/hub.key" \
  --recovery-directory "$HOME/.local/state/openalong-recovery" \
  --port 8120 --admin-port 8121
```

从自己的电脑运行 `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8121:127.0.0.1:8121 user@server.example.org`，替换登录目标。打开[临时控制台](http://127.0.0.1:8121/)核对记忆、项目、待处理任务、服务状态和已撤销连接。个人实例在无法确认授权一致时需要重新连接。核验通过后停止临时进程，把常驻服务和维护命令的 `--home` 改为新目录，重新加载单元并启动。多用户实例还有独立的[恢复规则](multi-user.md#备份与恢复)。

### 检查与换钥

用 `openalong_local --maintenance inspect` 核对提交世代和时间。换钥前停服务，准备全新的外置密钥文件，格式与权限同初始密钥。获得 `rotate` 授权后使用 `--maintenance rotate --new-content-key-file 新文件路径`。保留 `--key-file` 指向原凭据密钥。此后所有命令都应带 `--content-key-file 当前内容密钥路径`，再次轮换时也需传入。恢复或清理早期备份时另加 `--backup-key-file 对应旧内容密钥路径`。保留仍有效恢复点所需的旧密钥，避免覆盖原文件。

## 更新

先完成备份，记录 `git rev-parse HEAD` 的版本并检查新版本说明。以下命令仅适用于数据格式兼容的用户级 systemd 服务，手动模式改为停止并重新运行前台命令。

```sh
cd "$HOME/OpenAlong"
git pull --ff-only && systemctl --user stop openalong && \
  uv sync --locked --no-dev && systemctl --user start openalong
```

更新后重新验证登录、授权读取和撤销。跨加密格式升级须先执行上文的停机迁移。回退只使用能核实最新状态且兼容当前格式的版本，禁止用旧程序打开已迁移的库。
