# OpenAlong · Personal deployment

OpenAlong is a self-hosted MCP server for sharing selected memories, project records and tools across AI clients. Each client gets a separate credential and grants. The personal console is in Chinese. This distribution is [source-available for noncommercial use](../LICENSE).

## Start on macOS or Linux

Install Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). The repository selects Python 3.12. The first run may download Python and the locked dependencies.

```sh
git clone https://github.com/hensonzyw-git/OpenAlong.git
cd OpenAlong
uv run --locked --no-dev openalong
```

Choose a console password of at least 16 characters when prompted. Open [the owner console](http://127.0.0.1:8021/) and sign in. The password lasts for the current process. Restarting preserves data and unexpired client grants. No external identity service or model API key is needed.

To run on your own server, run the same commands there. From your laptop open an [SSH tunnel](https://man.openbsd.org/ssh#L), replacing the SSH destination with your host.

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:8020:127.0.0.1:8020 \
  -L 127.0.0.1:8021:127.0.0.1:8021 user@server.example.org
```

Keep the tunnel open and use the same local URLs. Use the literal address `127.0.0.1`. Both ports are loopback-only and must stay private. A cloud-hosted client cannot reach these URLs from its own environment.

## Verify a connection

1. Under **连接与授权** (Connections), name a client, choose **平台统一入口** (Hub), and select **创建连接** (Create). Save the one-time token in the client's secret store. Use a separate token per client.
2. Expand the new connection, find **集合 · 个人** (Personal collection), check **读取** (Read) and select **保存权限** (Save permissions). New clients start with no data grants. Reading the collection also covers future ordinary entries.
3. Under **个人记忆** (Memory), create an entry with the topic `reading` and value `Summarize by chapter`. Leave the collection name unchanged.
4. Configure a Streamable HTTP MCP client with `http://127.0.0.1:8020/mcp/` and the token as a Bearer credential. [Configuration examples](../README.md#客户端配置) use environment variables. Keep tokens out of URLs, chat, logs and version control.
5. Call `recall_memory` with `{"query":"reading"}` and check the value. Revoke the connection and verify that the same token no longer works.

Create a project under **项目历史** (Project history). Grant individual clients read or append access to it under Connections. The [integration test](../tests/test_self_host.py) demonstrates how two clients can share progress.

## Data and operations

The data directory defaults to `~/.local/share/openalong/`. Pass `--home` to choose another private directory. SQLite contains plaintext memory and project content. The instance key protects selected fields, including provider credentials. Protect the entire directory and keep a separate secure copy of `hub.key`. Authorized clients may forward results to their model providers.

```sh
umask 077
mkdir -p "$HOME/openalong-backups"
.venv/bin/openalong --backup "$HOME/openalong-backups/$(date +%Y%m%d-%H%M%S).sqlite3"
```

Restore to a new private directory with the database named `hub.sqlite3` and its original `hub.key`. Review grants before reconnecting clients. Personal snapshots can restore tokens that were revoked after the snapshot.

See the Chinese guides for [systemd and recovery](server.md) or [invitation-based multi-user hosting with HTTPS, PostgreSQL and Logto](multi-user.md). The website's OAuth installer is specific to the multi-user deployment.
