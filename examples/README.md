# 在本机试用读书会服务

这个独立 MCP 服务只提供合成书名。先在本机仓库根目录运行 `uv sync --locked --no-dev`。准备一条至少 16 个 ASCII 字符的临时随机口令，仅用于这个示例。

在终端 A 启动示例，按提示输入临时口令。程序只监听 `127.0.0.1:8032`。

```sh
.venv/bin/python -c 'import getpass, os, sys
os.environ["ROOM_TOKEN"] = getpass.getpass("Reading room token: ")
os.execv(sys.executable, [sys.executable, "examples/reading_room.py", "--http"])'
```

关闭已运行的个人实例后，在终端 B 从仓库根目录启动带有示例服务的 OpenAlong。控制台管理口令与读书会口令请分开设置。

```sh
.venv/bin/openalong --endpoints examples/reading-room.json
```

1. 登录[本地控制台](http://127.0.0.1:8021/)，进入「服务市场」，在「读书会选书」下展开 `books`。输入账号别名和终端 A 使用的专属口令，勾选 `lookup_title`，确认委托。
2. 在「连接与授权」为已创建的 Agent 连接勾选该服务的 `lookup_title` 并保存。客户端只使用自己的 OpenAlong 凭据。
3. 让该客户端调用 `search_services` 搜索「选书」，再将返回的 `action_id` 和 `arguments` 值 `{"code":"fir"}` 传给 `execute_read_tool`。应读到 `Solaris`，服务内部字段 `internal` 不会传给客户端。
4. 清除该连接的服务权限后重试，原操作应被拒绝。结束后移除这个服务账号，停止两个进程。

也可以用 `uv run --locked pytest tests/test_market_journey.py` 在临时目录和随机端口验证整个流程。
