# Hardalion Nexus MCP (`@hardalion/nexus-mcp`)

Wrap an existing stdio MCP server with Hardalion Nexus Shadow Mode or Live Mode.

```bash
npx @hardalion/nexus-mcp -- npx -y @bytebase/dbhub --transport stdio --dsn "postgres://user:password@localhost:5432/dbname"
```

The client still speaks MCP. `@hardalion/nexus-mcp` sits in front of the upstream server, evaluates every `tools/call`, signs a local receipt, and forwards or holds the call.

Default mode is `shadow`. Shadow records `WOULD_HOLD` and still forwards. `live` pauses the JSON-RPC call until a person approves or rejects.

This package does not mint server-side capabilities or execute remote control-plane writes.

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

## Parser and fail-closed boundaries

`@hardalion/nexus-mcp` inspects every client frame before anything is written upstream. JSON-RPC batch arrays, duplicate object keys, null bytes, and frames larger than 8 MiB are rejected. The wrapper re-serializes the object that policy evaluated, so upstream never sees a different tool name or argument list than the one that was checked.

A Live `tools/call` with a missing, null, or empty `id` is denied. Stdin disconnect cancels pending holds and stops the upstream child. An upstream crash returns a JSON-RPC error for in-flight calls.

Policy load is fail-closed. An empty, unreadable, or rule-less `nexus-policy.yaml` stops the wrapper. SQL comment and whitespace obfuscation, `COPY ... TO PROGRAM`, and paths under `~/.hardalion`, `.ssh`, `.env`, or `mcp.json` hold.

Unexpected upstream server-initiated requests such as `sampling/createMessage` are dropped and logged. Mid-session `tools/list` changes and instruction-like tool descriptions are logged. Tool descriptions are still untrusted model input: the wrapper does not rewrite the catalog the client sees.

This package remains a local stdio policy wrapper. It does not mint server-side capabilities or execute remote control-plane writes. Shadow Mode still forwards a `WOULD_HOLD` call after recording it.

The desktop bridge on `127.0.0.1:4848` requires the shared bearer token, a loopback `Host`, `application/json` on writes, and a loopback `Origin` when an Origin header is present. Node clients may omit Origin.

Runtime dependencies: Node 22 built-ins only.

## Glama

[![Hardalion/nexus-mcp MCP server](https://glama.ai/mcp/servers/Hardalion/nexus-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Hardalion/nexus-mcp)

The [Glama listing](https://glama.ai/mcp/servers/Hardalion/nexus-mcp) lets you browse the server tools, check its quality score, and test the server online with MCP Inspector.
