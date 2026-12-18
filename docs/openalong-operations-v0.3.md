# OpenAlong 0.3 受限诊断与审计

本手册面向部署者。先在隔离实例演练。诊断和审计只在本实例运行。用户在控制台首页展开「我的请求与诊断摘要」，可选字段、编辑预览、取消或复制后自行分享。知道请求号不会取得查询权。排障从受托查询开始，禁止为复现故障重新提交原业务请求。

## 一、隔离身份和存储

以下命令使用已安装 OpenAlong 的 Python 环境。每个命令都带 `--root "$ROOT"`，指向同一实例的固定规范路径，不能复用已退役实例的身份、委托或撤权文件。审计、签发、复核、运维、业务执行和外部检查分别用专用系统身份。每人、每项定时任务、每个受托 Agent 各用一份私有凭据。不要把内容密钥或业务环境交给诊断、审计和监控进程。

| 持有人 | 运行条件 |
| --- | --- |
| 审计服务 | 专有目录 `$STATE` 0700。签名尾摘要目录 `$WITNESS` 0750 位于独立持久存储，监控方只读。套接字目录 0750，仅允许受控客户端连接。按系统配置继承专用组，套接字 0660 |
| 签发人 | 在独立目录 0750 管理 `OPENALONG_OPS_REVOCATIONS` 指向的签名撤权文件。审计服务仅读。签发凭据 0600 独占 |
| Hub | `OPENALONG_OPS_PROJECTION` 指向业务库目录外预建的空文件，使用绝对路径。文件 0640，目录 0750，均归 Hub 身份和同一个专用组所有，仅审计服务通过组获得只读权限。Hub 不会补建共享文件或扩大权限。另设 `OPENALONG_OPS_QUEUE` 为受控执行端独占的 0700 应急目录 |
| 外部检查任务 | 独立保管首次核实的服务公钥与上一次检查结果。检查文件父目录 0700，不能随 Hub、审计进程或其宿主机一起回退 |
| 受托人 | 仅获得受控命令入口。不能修改程序、启动参数或服务环境，不能直接访问工作库、密钥、投影、应急目录或审计文件。维护任务经受控执行器核实后运行 |

上表的目录互相独立，均放在 Hub 数据目录和普通备份、回退范围之外。正式环境应实测每条操作系统权限，尤其是跨组读写、套接字目录替换和凭据读取。共享 UID 不能防止同 UID 的任意进程读取文件，需配合独立身份或隔离执行环境。

## 二、启动和签发

各身份分别调用第一条命令，保管生成的私有文件，输出仅为公钥。签发人将自己的文件路径配置为 `OPENALONG_OPS_CREDENTIAL`，执行第二条命令。签发人和审计服务均配置同一 `OPENALONG_OPS_REVOCATIONS` 绝对路径。审计服务以预先核实的签发人公钥、系统 UID 首次初始化，保存输出的服务公钥供客户端独立固定，再启动服务。首次初始化命令不可重复。

```sh
python -m personal_open_platform.hub.ops_server key --root "$ROOT" --credential "$CREDENTIAL"
python -m personal_open_platform.hub.ops_server revocations-init --root "$ROOT"
python -m personal_open_platform.hub.ops_server init --root "$ROOT" --state "$STATE" --witness "$WITNESS" --issuer "$ISSUER_PUBLIC" --uid "$ISSUER_UID"
python -m personal_open_platform.hub.ops_server serve --root "$ROOT" --state "$STATE" --witness "$WITNESS" --socket "$SOCKET" --projection "$PROJECTION"
```

受控客户端配置 `OPENALONG_OPS_SOCKET`、`OPENALONG_OPS_PUBLIC`，以及各自的 `OPENALONG_OPS_CREDENTIAL` 私有文件路径。凭据不得进入命令参数、日志或 URL。签发方准备本地 JSON 文件，字段如下。

| 字段 | 值 |
| --- | --- |
| key、uid | 受托者公钥和实际连接套接字的系统 UID |
| kind、delegator | kind 限 person、task、agent。Agent 必须关联委托人 32 位小写十六进制代号，其他身份填空串 |
| case | 本次排障或任务的 32 位小写十六进制随机代号。签发方另行管理与授权依据的对应关系。不要写入工单原文 |
| role、actions | 角色及获批操作数组，仅允许下表对应范围的子集 |
| since、until、expires | Unix 秒。查询数据或操作时间取左闭右开区间，until 不得晚于 expires。委托到期最长 90 天 |
| target | 诊断或审计的准确请求号或操作号。维护入口使用目标规范路径 UTF-8 的 SHA-256 前 32 位小写十六进制，账号操作使用相应账号代号的同种摘要。仅在获准整个实例相应范围时用 `*` |

| 角色 | 可授权的动作 |
| --- | --- |
| support | diagnostics.export、diagnostics.readiness。汇总需要实例范围授权 |
| review | audit.export。另行授权 audit.resolve 才能对待核实操作追加结论 |
| account | account.enable、account.disable、account.reconcile。Hub 还要核验登录管理员、会话、确认和目标状态 |
| maintenance | initialize、migrate、rotate、backup、restore、cleanup、inspect。中断迁移的 resume 使用 migrate |
| retention | audit.expire，仅授予独立清理任务 |

签发人执行 `python -m personal_open_platform.hub.ops_server issue --root "$ROOT" --grant "$GRANT"`。撤权文件只含 key 字段，签发人执行 `python -m personal_open_platform.hub.ops_server revoke --root "$ROOT" --grant "$REVOKE"`。撤权先持久写入签名清单，即使审计进程停机也能执行。恢复后核对 grant.revoke 记录。已撤公钥不得复用，改变权限应撤旧后另签新凭据。

## 三、排障、复核与保留

```sh
python -m personal_open_platform.hub.diagnostics --root "$ROOT" --request-id "$REQUEST_ID"
python -m personal_open_platform.hub.ops_server audit --root "$ROOT" --request-id "$OPERATION_ID"
python -m personal_open_platform.hub.ops_server monitor --root "$ROOT" --witness "$WITNESS" --checkpoint "$CHECKPOINT"
python -m personal_open_platform.hub.ops_server refresh --root "$ROOT"
python -m personal_open_platform.hub.ops_server expire --root "$ROOT"
```

- 前两条可配合 `--since`、`--until`、`--action` 缩小范围，返回内容超过单次上限应继续缩小范围。导出逐行写入当前进程的标准输出，避免被日志采集。受管临时副本完成或中断时即清理，最晚 24 小时且不能晚于源记录到期。
- 外部检查任务每 30 秒核验签名心跳、末尾序号和摘要，心跳超过 90 秒、回退、签名或状态异常均须独立告警。仅在原机保存检查点无法证明整机未回滚。
- 签发人定时执行 refresh，在 24 小时内更新撤权清单。独立授权清理任务在启动时和运行中定期执行 expire，按 90 天上限清理特权事件，核对清理数量。到期即停止提供访问。清单缺失、过期或回退时停止高权限操作，禁止重新初始化绕过检查。
- Hub 启动及每分钟检查诊断与应急记录，按原时间清理 14 天前的运维投影和请求计量，保留必要的业务核账事实。应用以外的访问日志、追踪、调试和受管副本也要独立落实 14 天上限。关闭原始请求、查询参数、业务标签、模型正文和异常原文采集。按各类合成标记实测网关、日志、追踪、告警及导出的脱敏结果。
- 服务中断时仍允许已验证的管理员停用账号，业务事件保留操作号。独立应急队列与业务结果一致才可补记并去重。队列故障、未知结果、签名或尾摘要异常时保留证据并告警。若回执缺失，按操作号与实际提交状态核实，禁止盲重试。对标为 unknown 的操作，另一名复核人取得实际提交证据后，使用 `python -m personal_open_platform.hub.ops_server resolve --root "$ROOT" --request-id "$OPERATION_ID" --conclusion applied` 追加核实结论。核实未生效时选 not_applied。状态不明不得追加猜测。若无法证明连续性，停止相关特权操作并交独立复核。

本地合成及独立进程测试见 `tests/test_operations.py`。生产环境的不同系统身份、独立存储、网关与告警接收、定时任务持续运行和恢复演练仍需分别验收。
