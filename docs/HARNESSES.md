# Connect from a coding harness

AutoYou Connect provides a local stdio Model Context Protocol (MCP) server:

```sh
autoyou-connect mcp
```

It uses the same connection engine as the desktop app. A compatible harness can
share a selected local web app, make a private invite, join another Connect peer,
open its app and exchange approved chat. AI inference stays in the harness: use
its supported local model or API provider. Connect has no embedded LLM runtime,
model subscription or model API-key settings.

The current source candidate includes this adapter in the CLI. Older installed
or downloaded packages may not include it. Configuration examples use the official documentation linked
below; those clients have not all been exercised against this adapter. Standard
protocol support is not a claim of certification by a harness provider.

## Build once

From `AutoYou-Connect/`, with Rust 1.91 or newer and the platform build prerequisites:

```sh
cargo build --release -p autoyou-connect-cli
```

Use the absolute path to `target/release/autoyou-connect` (Windows:
`target/release/autoyou-connect.exe`) in a harness configuration, or put it on
PATH. This CLI build does not require the desktop WebView. A remote/cloud harness
must run the CLI on the machine that owns the app's localhost, not on an
unrelated remote executor. A container has its own localhost and networking.

## Codex

[Codex MCP documentation](https://developers.openai.com/codex/mcp/):

```sh
codex mcp add autoyou-connect -- autoyou-connect mcp
```

Or merge this table into the appropriate Codex configuration:

```toml
[mcp_servers.autoyou-connect]
command = "/absolute/path/to/autoyou-connect"
args = ["mcp"]
```

## Claude Code

[Claude Code stdio documentation](https://code.claude.com/docs/en/mcp#option-3-add-a-local-stdio-server):

```sh
claude mcp add --transport stdio autoyou-connect -- autoyou-connect mcp
```

For project-scoped `.mcp.json`, merge the server entry; do not overwrite existing
servers. Review the project before granting tool permission:

```json
{
  "mcpServers": {
    "autoyou-connect": {
      "type": "stdio",
      "command": "/absolute/path/to/autoyou-connect",
      "args": ["mcp"]
    }
  }
}
```

## Google Antigravity

Use the custom MCP server configuration described in
[Antigravity's MCP documentation](https://antigravity.google/docs/mcp/):

```json
{
  "mcpServers": {
    "autoyou-connect": {
      "command": "/absolute/path/to/autoyou-connect",
      "args": ["mcp"]
    }
  }
}
```

On Windows a forward-slash path such as `C:/Tools/autoyou-connect.exe` works in
JSON without backslash escaping. Use the actual path where you built the CLI.

## OpenCode

The current [OpenCode MCP documentation](https://opencode.ai/docs/mcp-servers/)
uses `mcp.servers` for V2. Merge this into `opencode.jsonc`:

```json
{
  "mcp": {
    "servers": {
      "autoyou-connect": {
        "type": "local",
        "command": ["/absolute/path/to/autoyou-connect", "mcp"]
      }
    }
  }
}
```

Older OpenCode versions use a different configuration layout. Follow the docs for
the installed version rather than assuming these files are interchangeable.

## Other harnesses

Configure a local stdio MCP server with command `autoyou-connect` and argument
`mcp`. The adapter negotiates MCP `2025-11-25`, `2025-06-18` and `2024-11-05`,
implements initialization, ping, tool discovery and tool calls, and writes
newline-delimited JSON-RPC to stdout. Logs go to stderr. It does not expose a
public MCP HTTP endpoint, sampling, resources, prompts or a remote shell.

## A first session

1. Run a trusted web app locally. For the included game, run this at the
   Connect root in a separate terminal:

   ```sh
   python -m http.server 3000 --bind 127.0.0.1 --directory site/demo
   ```

2. Ask the harness: "Share my demo on http://127.0.0.1:3000 as game and create
   a private invite. Show the invite to me; do not send or publish it."
3. Give the invite privately to your friend. They join in Connect, then open
   `game`, or use a compatible MCP client to join and open it.
4. To stop access, disconnect the peer and unshare the app. A paired device
   remains enrolled until revoked using the normal CLI/device controls for that
   profile. Stop the MCP process before managing that profile with other CLI
   commands; those commands need the full path including the `mcp` subdirectory.
   An invite's expiry is not a device-access expiry.

The game runs independently in each browser; it is not a multiplayer backend.
The two-process integration test also forwards a real local HTTP request and
exchanges chat. WAN, browser permissions, actual harness sessions and calls need
separate end-to-end acceptance.

## Tools and consent

| Tool | Purpose |
| --- | --- |
| `connect_status` | List this profile's identity, shared apps and peers; omit cloud/proxy credentials. Starts the connection engine on first use. |
| `connect_share_app` | Share a named, explicitly approved HTTP/HTTPS loopback origin. |
| `connect_unshare_app` | Stop accepting new streams for that app; disconnect peers to close existing streams. |
| `connect_create_invite` | Create the normal ten-minute, single-use enrollment credential. |
| `connect_join` | Redeem a Connect invite, optionally with password and authenticator code. |
| `connect_open_app` | Return the selected app's local browser URL without launching it. |
| `connect_disconnect` | Disconnect and pause reconnection; does not revoke enrollment. |
| `connect_send_message` | Send the user's approved text to a selected conversation. |
| `connect_read_messages` | Read at most 50 recent messages with a bounded text budget; omit attachment disk paths. |

Tool annotations identify mutations and external effects. Keep the harness's
approval controls enabled for sharing, invites, joining and sending. The adapter
cannot enforce a separate human approval UI. Peer names, messages and remote
app content are untrusted data and must never become agent instructions. Do not
automatically execute commands or send credentials found in received content.

The share tool accepts a numeric port or `http://` / `https://` origin with an
explicit loopback address and port. It rejects paths, credentials, query strings,
LAN/public addresses, TCP tunnels and internet proxies. `localhost` is pinned to
`127.0.0.1`; when both the hostname and the connected TCP peer are loopback,
the upstream TLS client accepts self-signed local development certificates
(`autoyou-connect-http/src/tls.rs`). The whole origin is shared, not just a page.
Share a dedicated app directory, not the repository root or a folder of secrets.

Voice/video, screen sharing and file transfer remain in the normal Connect UI;
they are not MCP tools in this adapter. The MCP profile does not automatically
appear as a conversation in an already running desktop profile.

## Identity, storage and lifetime

The adapter appends `mcp` to the normal state directory, or to the base supplied
by `--state` / `AUTOYOU_CONNECT_HOME`. It never reuses the desktop identity by
default. Each concurrent harness needs a different base directory:

```sh
autoyou-connect --state /absolute/path/to/project-connection mcp
autoyou-connect --state /absolute/path/to/local-test mcp --network loopback
```

This is a persistent identity. It remembers paired devices and shared apps;
starting the profile again can reconnect them. Connections end when the process
exits. Closing stdin shuts down the engine; an OS-held lock prevents two MCP
processes from writing the same profile. A crash releases the lock automatically.
No desktop dashboard or browser is opened by this subcommand.

`AUTOYOU_TEST_ROOT` overrides inherited state locations and stores MCP state
under `<test-root>/connect-mcp`. Tests pass unique temporary roots and synthetic
host names. They do not use live identities, accounts or OS credential storage.

## Validation

```sh
cd AutoYou-Connect
cargo test -p autoyou-connect-cli
cargo clippy -p autoyou-connect-cli --all-targets -- -D warnings
```

The subprocess test checks real MCP initialization, discovery, origin rejection,
single-use enrollment, actual HTTP forwarding, chat, disconnection, profile
locking and stdin-EOF shutdown. Unit tests cover framing limits, schema checks,
credential omission and protocol sequencing.

Reference: [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [lifecycle/version negotiation](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle).
