# OpenAlong · Personal deployment

OpenAlong is a self-hosted MCP server for sharing selected memories, project records and tools across AI clients. Each client gets a separate credential and grants. The personal console is in Chinese. This distribution is [source-available for noncommercial use](../LICENSE).

## Start on macOS or Linux

Install Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). The repository selects Python 3.12. The first run may download Python and the locked dependencies.

Use the commands below for a **new instance only**. For an existing installation, keep the original key and follow the [migration instructions](server.md#从旧版迁移) before starting this version.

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

Keep the two directories private (`0700`). Store the Base64-encoded 32-byte key in a separate `0600` file and keep a secure copy elsewhere. The example uses two directories on one machine. Use an independent recovery volume to survive loss or rollback of the host.

Follow the [operations guide](openalong-operations-v0.3.md) to set up the separate audit service and authorize `initialize` for the data directory. Run initialization once from the authorized maintenance environment.

```sh
openalong_local() {
  .venv/bin/openalong --home "$HOME/.local/share/openalong" \
    --key-file "$HOME/.config/openalong/hub.key" \
    --recovery-directory "$HOME/.local/state/openalong-recovery" "$@"
}
openalong_local --maintenance initialize
```

For normal startup, define the same function in your shell from the repository root and run it without maintenance arguments or privileges.

```sh
openalong_local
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

OpenAlong stores authenticated encrypted snapshots and decrypts records in server memory. Authorized clients may forward results to their model providers. Protect the running server and any plaintext exports. The file `hub.sqlite3` is an encrypted container. Use the maintenance commands for backups and recovery.

Obtain separate `backup` and `cleanup` permissions for the intended paths. With the function above, create a new encrypted backup in a private directory. Schedule cleanup independently, including on days when backup fails.

```sh
umask 077
mkdir -p "$HOME/openalong-backups"
snapshot="$HOME/openalong-backups/hub-$(date +%Y%m%d-%H%M%S).oa"
openalong_local --backup "$snapshot"
openalong_local --maintenance cleanup --point "$HOME/openalong-backups"
```

Cleanup retains at most seven daily backups. Recovery points expire seven days after creation. To restore, stop the original writer and authorize `restore` for a **new** private data directory and the chosen backup. Run `openalong` with that new `--home`, the original `--key-file`, the current independent `--recovery-directory` and `--maintenance restore --point "$snapshot"`. If you have rotated the content key, provide the current `--content-key-file` and the appropriate `--backup-key-file`. To inspect the restore without taking over, add `--verify-only` and check the reported generation and number of unverified groups. A restore without that flag transfers write access to the new instance. Check recent changes and revoked grants before reconnecting clients. An old backup alone cannot prove the latest state.

See the Chinese guides for [systemd and recovery](server.md) or [invitation-based multi-user hosting with HTTPS, PostgreSQL and Logto](multi-user.md). The website's OAuth installer is specific to the multi-user deployment.
