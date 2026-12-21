# Hardalion Nexus MCP (`@hardalion/nexus-mcp`)

Wrap an existing stdio MCP server with Hardalion Nexus Shadow Mode or Live Mode.

```bash
npx @hardalion/nexus-mcp -- npx -y @bytebase/dbhub --transport stdio --dsn "postgres://user:password@localhost:5432/dbname"
```

The client still speaks MCP. `@hardalion/nexus-mcp` sits in front of the upstream server, evaluates every `tools/call`, signs a local receipt, and forwards or holds the call.

Default mode is `shadow`. Shadow records `WOULD_HOLD` and still forwards. `live` pauses the JSON-RPC call until a person approves or rejects.

This package does not mint a capability and it does not call `postLiveWrite`. A consequential write on the shared Nexus POST path still goes through `@nexus/machine-authz`.

## Init

```bash
npx @hardalion/nexus-mcp init
```

Creates `~/.hardalion/nexus-policy.yaml` and prints Claude Desktop, Cursor, and Claude Code snippets for `@hardalion/nexus-mcp` wrapping `@bytebase/dbhub`. Files are UTF-8 without BOM. On Windows, Claude Desktop needs absolute paths and does not expand `%USERPROFILE%`.

## Live Mode timeout

Cursor and Claude Desktop commonly cut a local tool call off around 60 seconds. `@hardalion/nexus-mcp` expires a Live hold after 55 seconds by default (`--hold-ttl`, or `NEXUS_MCP_HOLD_TTL_MS`). If the client sends `notifications/cancelled`, or stdin disconnects, the hold is invalidated immediately. A late Approve does not forward the write.

Claude Code exposes `MCP_TOOL_TIMEOUT`. If you raise that timeout, raise `--hold-ttl` to match, and keep the hold TTL shorter than the client timeout.

A policy reject returns JSON-RPC error code `-32003` with message `403 Policy Denied by Hardalion Nexus`, plus the rule ID and receipt ID.

## Report and verify

```bash
npx @hardalion/nexus-mcp report
npx @hardalion/nexus-mcp verify rcpt_...
```

Receipts append to `~/.hardalion/audit.jsonl`. Each receipt stores a SHA-256 payload digest and an Ed25519 signature over that digest, using the same raw 32-byte key bytes as [ADAP](https://github.com/Hardalion/agent-delegated-authority) / `adap-verify`.

## Desktop bridge

In Live Mode a hold first pings `http://127.0.0.1:4848/health`. If Hardalion Nexus Desktop is running, the HUD shows the hold and countdown. If Desktop is offline, a local approval page opens on loopback.

On Windows, `npx` is started as `process.execPath` plus `npx-cli.js`, so the wrapper does not go through `cmd.exe`. Any remaining `.cmd` / `.bat` fallback rejects `& | > < ^ %` in the command or arguments.

Runtime dependencies: Node 22 built-ins only.
