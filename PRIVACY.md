# Privacy Policy for SentinelMCP

**Last Updated:** December 2026

## 1. Data Accessed & Scopes
SentinelMCP operates strictly within Atlassian Cloud using the minimum required OAuth 2.0 scopes (`read:jira-work`, `write:jira-work`, `read:page:confluence`, `search:confluence`, and `storage:app`) to fetch issue metadata, security baseline documents, and record audit sign-offs.

## 2. Data Storage & Retention
- All audit sign-off records and SHA-256 verification hashes are stored exclusively within your Atlassian site's isolated Forge Key-Value Store (`@forge/kvs`).
- SentinelMCP does not transmit, store, or sell Jira or Confluence data to any external third-party servers or analytics databases.

## 3. Security & Authentication
- All MCP tool invocations require a valid bridge authentication token (`SENTINEL_BRIDGE_KEY`) and strict Jira issue key validation.
- Uninstalling the app from your Atlassian site immediately revokes access and purges Forge app storage per Atlassian Cloud retention policies.

## 4. Contact
For privacy or security inquiries, contact the developer at: https://github.com/kanangandhi93
