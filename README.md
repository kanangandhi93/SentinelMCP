# SentinelMCP

![SentinelMCP - Security-Context-Aware MCP Server for Jira & Confluence](docs/cover.jpg)

- **Devpost Submission**: https://devpost.com/software/sentinelmcp-z2weyo
- **YouTube Demo**: http://www.youtube.com/watch?v=X1t-GPEkQaM

**SentinelMCP** is a context-aware AppSec & Threat Modeling engine built on **Atlassian Forge** and the **Model Context Protocol (MCP)**. It bridges Jira issue context and Confluence security baselines directly into developer IDEs (Cursor, Claude Desktop, Antigravity) to detect Broken Object Level Authorization (BOLA / IDOR) risks, generate defensive negative unit tests, and record tamper-resistant audit sign-offs in `@forge/kvs`.

---

## Architecture & Security

![SentinelMCP Architecture & Security](docs/architecture.jpg)

```text
+-------------------+      JSON-RPC / stdio      +-----------------------+
|   AI Coding IDE   | <------------------------> |   local-bridge.js     |
| (Cursor/Antigrav) |                            | (x-sentinel-key auth) |
+-------------------+                            +-----------+-----------+
                                                             | HTTPS POST
                                                             v
+------------------------------------------------------------------------+
|                     Atlassian Forge Cloud Boundary                     |
|  +------------------------+      +----------------------------------+  |
|  |  MCP Webtrigger Router | ---> |        3 Security MCP Tools      |  |
|  |  (Regex Input Guard)   |      | - get_threat_context             |  |
|  +------------------------+      | - generate_security_tests        |  |
|                                  | - record_audit_signoff           |  |
|  +------------------------+      +-----------------+----------------+  |
|  |  Forge KVS (@forge/kvs)| <----------------------+                   |
|  | (SHA-256 Audit Ledger) |      +----------------------------------+  |
|  +------------------------+      | Jira & Confluence REST APIs v3   |  |
|                                  | (Scoped OAuth 2.0 Permissions)   |  |
|                                  +----------------------------------+  |
+------------------------------------------------------------------------+
```

- **Zero External Storage:** All audit sign-offs and SHA-256 verification hashes are stored inside isolated Atlassian Forge Key-Value Storage (`@forge/kvs`).
- **Defense-in-Depth:** Enforces `SENTINEL_BRIDGE_KEY` header authentication and strict `issueKey` regex validation before any Jira/Confluence API call.

---

## Key Capabilities

- **Threat Context (`get_threat_context`)**: Reads Jira issue details, scans for BOLA/IDOR patterns, merges Confluence security baselines (with OWASP API #1 fallback), and returns a consolidated risk profile.
- **Security Test Generation (`generate_security_tests`)**: Generates Jest/Supertest or Pytest negative authorization tests asserting tenant isolation and HTTP `403`/`404` boundary rejections.
- **Immutable Audit Sign-Off (`record_audit_signoff`)**: Records SHA-256 hashed audit entries in Forge Key-Value Store (`@forge/kvs`), updates issue posture to `VERIFIED`, and posts an internal Jira verification comment.
- **Jira Issue Panel**: Native `@forge/react` UI Kit governance panel displaying live security posture (`Security Verified`, `BOLA Risk Detected`, `Pending Review`) and audit history.

---

## Production Install (Judges & Reviewers)

Install SentinelMCP directly onto your Atlassian Cloud Jira site using the public Forge distribution link:

👉 **[Install SentinelMCP on Jira Cloud](https://developer.atlassian.com/console/install/fc787f16-3aaa-4115-b4a0-1d2656bbdc5f?signature=AYABeEeBF8uMTra5t6qd3ImhEXIAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB1Du9xx56OiM6K4PPna539wAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDGujl50I%2B3Qm76nyZQIBEIA7JaSeF3x%2BrCsuS4%2FzxUaF2YHHZZSdJR6c7f4gh1%2F8aNJcydQ7z5wd9QLS5MpuHEzFPVG7UZa1GqUAfAcAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH6gqmXcHlZ5880MBhwBYG1AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQM5evKvkhlvZfFhw9fAgEQgDu0Irnw3PL867rPTiXjvUdm6I%2B6M3IZXipRnW7doAFGZaU0x%2BNiM1%2B5lrDuT70C0Ebc4wfeMpD3dtiedQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAeiHDSIviUkyodFBYdaSMiIAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyp1T1qXtQDE3mu1QoCARCAO%2F5rzugJraxxbN7yJ7YMtfHhE4U1I80DmG8Hiq4Fwco7wPXKU1wCUILpxdiqLeLXTsPLIk8Aq1XHKmJXAgAAAAAMAAAQAAAAAAAAAAAAAAAAAG%2B5h0h3U92qbq72A1bEaqL%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJ6lRCisXxVd9lYCPuIWv6RDUR2aZc0Ix4bu8HJhbBYQaixgFWbZCTOaz%2FtYkwz63DAFqDeyn8j4Aa8FftI%2FOJZj7k%3D&product=jira)**

---

## IDE MCP Client Configuration

Add the following block to your MCP client (`.cursor/mcp.json`, Claude Desktop `claude_desktop_config.json`, or Antigravity):

```json
{
  "mcpServers": {
    "sentinel-mcp": {
      "command": "node",
      "args": [
        "<PATH_TO_REPO>/local-bridge.js"
      ],
      "env": {
        "FORGE_WEBTRIGGER_URL": "https://fc787f16-3aaa-4115-b4a0-1d2656bbdc5f.hello.atlassian-dev.net/x1/2Jmem1FRAq6zAwEPKeWH60x8f1A",
        "SENTINEL_BRIDGE_KEY": "SENTINEL_MCP_SECRET_2026"
      }
    }
  }
}
```

### Quick Judge Verification
Run the unit test suite locally:
```bash
npm install
npm test
```

---

## Governance & Legal

- [Privacy Policy](PRIVACY.md)
- [Terms of Service](TERMS.md)
