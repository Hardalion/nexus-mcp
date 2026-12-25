# Install Hardalion Nexus MCP in Cline

Requirements: Node 22 or newer. No API keys.

1. Pick the stdio MCP server to wrap. Example: `npx -y @bytebase/dbhub --transport stdio --dsn "postgres://user:password@localhost:5432/dbname"`.
2. Add this to the Cline MCP settings file:

```json
{
  "mcpServers": {
    "nexus-postgres": {
      "command": "npx",
      "args": ["-y", "@hardalion/nexus-mcp", "--mode", "shadow", "--", "npx", "-y", "@bytebase/dbhub", "--transport", "stdio", "--dsn", "postgres://user:password@localhost:5432/dbname"]
    }
  }
}
```

3. Optional: run `npx @hardalion/nexus-mcp init` to create `~/.hardalion/nexus-policy.yaml`.
4. Keep `shadow` while reviewing `npx @hardalion/nexus-mcp report`. Switch to `live` to hold high-risk calls for approval.
