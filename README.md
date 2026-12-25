# Lukas Labs Vibe-Code App Security & Supabase RLS Auditor MCP

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-oneguo-boop-lukaslabs-vibe-security-mcp-0c812912/badge.svg)](https://www.tensorblock.co/mcp/servers/github-oneguo-boop-lukaslabs-vibe-security-mcp-0c812912)
[![Lukas Labs Vibe-Security MCP server on Glama](https://glama.ai/mcp/servers/oneguo-boop/lukaslabs-vibe-security-mcp/badges/score.svg)](https://glama.ai/mcp/servers/oneguo-boop/lukaslabs-vibe-security-mcp)

Zero-dependency MIT MCP server exposing Lukas Labs' read-only **Vibe-Code App Security & Supabase RLS Auditor** (`lukaslabs/vibe-security-rls-auditor`) for **Claude Desktop, Cursor, Windsurf, Cline, and n8n**.

- **Free Zero-Signup Browser Playground (Main Site)**: [https://lukaslabs.top/playground?tab=rls](https://lukaslabs.top/playground?tab=rls) · [GitHub Pages Mirror](https://oneguo-boop.github.io/lukaslabs-ecommerce-mcp/)
- **Glama MCP Listing & Inspector**: [glama.ai/mcp/servers/oneguo-boop/lukaslabs-vibe-security-mcp](https://glama.ai/mcp/servers/oneguo-boop/lukaslabs-vibe-security-mcp) (browse tools, inspect quality score, and test online via [MCP Inspector](https://glama.ai/mcp/inspector))
- **Hosted Apify Actor**: [https://apify.com/lukaslabs/vibe-security-rls-auditor](https://apify.com/lukaslabs/vibe-security-rls-auditor)

## What It Audits (Strictly Read-Only, Zero PII Stored)

1. **Client JS Bundle Secret Scanner (Redacted)**: Finds exposed Supabase `service_role` JWTs, OpenAI/Stripe/AWS keys in client-side bundles and strictly redacts values before returning findings.
2. **Zero-PII Supabase PostgREST RLS Exposure Probes**: Uses read-only `GET /rest/v1/` schema inspection and `?select=*&limit=1` `Content-Range` checks to prove whether tables are exposed without ever logging or returning customer row values.
3. **Static CWE & SQL Migration Checks**: Flags `CREATE TABLE` statements missing `ENABLE ROW LEVEL SECURITY` and permissive `USING (true)` / `WITH CHECK (true)` policies, with copy-paste SQL remediation.
4. **AI Slopsquatting Dependency Check**: Verifies `package.json` packages against hallucinated/non-existent registry names.

## Option 1 — Hosted Apify Remote MCP (Streamable HTTP, Zero Install)

```json
{
  "mcpServers": {
    "lukaslabs-vibe-security": {
      "url": "https://mcp.apify.com/?tools=lukaslabs/vibe-security-rls-auditor",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

## Option 2 — Local Stdio MCP via `npx` (Node.js 20+, Zero Dependencies)

```json
{
  "mcpServers": {
    "lukaslabs-vibe-security": {
      "command": "npx",
      "args": ["-y", "github:oneguo-boop/lukaslabs-vibe-security-mcp"],
      "env": {
        "APIFY_TOKEN": "YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

> Free Apify accounts include **$5/month** in platform credits (`https://console.apify.com/settings/integrations`). Pricing is Pay-Per-Event (`$0.02` per audit run, `$0.005` per Supabase RLS probe, `$0.002` per dependency check) with zero monthly subscription.

## Responsible Use & Privacy

- Only audit domains, apps, and Supabase projects you own or have explicit written authorization to test.
- This MIT thin proxy executes no external commands, installs zero third-party packages, and forwards requests only to `https://api.apify.com/v2/acts/lukaslabs~vibe-security-rls-auditor`.

## License

MIT — [Lukas Labs](https://lukaslabs.top)
