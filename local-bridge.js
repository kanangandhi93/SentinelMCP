#!/usr/bin/env node

/**
 * SentinelMCP Local Stdio-to-HTTP MCP Bridge
 * Bridges IDE stdio streams (Claude Desktop, Cursor, Antigravity)
 * to an authenticated Atlassian Forge Webtrigger URL.
 */

const readline = require('readline');

// Configuration from environment variables
const FORGE_WEBTRIGGER_URL = process.env.FORGE_WEBTRIGGER_URL;
const SENTINEL_BRIDGE_KEY = process.env.SENTINEL_BRIDGE_KEY || 'SENTINEL_MCP_SECRET_2026';

/**
 * Write diagnostic logs strictly to stderr to keep stdout pure for JSON-RPC
 */
function logDebug(message, ...args) {
  process.stderr.write(`[SentinelMCP Bridge] ${message} ${args.length ? JSON.stringify(args) : ''}\n`);
}

if (!FORGE_WEBTRIGGER_URL) {
  logDebug('WARNING: FORGE_WEBTRIGGER_URL environment variable is not defined.');
  logDebug('Running in offline/simulated mode. Incoming requests will receive a diagnostic error.');
}

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false
});

/**
 * Send JSON-RPC response to stdout
 */
function sendStdout(jsonPayload) {
  const line = typeof jsonPayload === 'string' ? jsonPayload : JSON.stringify(jsonPayload);
  process.stdout.write(line + '\n');
}

/**
 * Formats an RFC-compliant JSON-RPC 2.0 error object
 */
function formatRpcError(id, code, message, data = null) {
  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error: {
      code,
      message,
      ...(data ? { data } : {})
    }
  };
}

/**
 * Forwards an incoming JSON-RPC line to the remote Forge Webtrigger
 */
async function forwardRpcRequest(rawLine) {
  let parsed;
  try {
    parsed = JSON.parse(rawLine);
  } catch (err) {
    logDebug('Parse error on incoming stdin line:', err.message);
    sendStdout(formatRpcError(null, -32700, `Parse error: ${err.message}`));
    return;
  }

  const reqId = parsed.id;
  logDebug(`Handling RPC method "${parsed.method}" [id: ${reqId}]`);

  if (!FORGE_WEBTRIGGER_URL) {
    sendStdout(
      formatRpcError(
        reqId,
        -32001,
        'FORGE_WEBTRIGGER_URL not configured. Please set the environment variable pointing to your deployed Forge Webtrigger URL.'
      )
    );
    return;
  }

  try {
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'x-sentinel-key': SENTINEL_BRIDGE_KEY,
      Authorization: `Bearer ${SENTINEL_BRIDGE_KEY}`
    };

    const response = await fetch(FORGE_WEBTRIGGER_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify(parsed)
    });

    if (!response.ok) {
      const errText = await response.text();
      logDebug(`Forge Webtrigger returned HTTP ${response.status}: ${errText}`);
      sendStdout(
        formatRpcError(
          reqId,
          -32000,
          `Remote Forge Webtrigger HTTP Error: ${response.status}`,
          errText
        )
      );
      return;
    }

    const responseData = await response.json();
    sendStdout(responseData);
  } catch (networkErr) {
    logDebug('Network error connecting to Forge Webtrigger:', networkErr.message);
    sendStdout(
      formatRpcError(
        reqId,
        -32603,
        `Network bridge failure: ${networkErr.message}`
      )
    );
  }
}

// Listen to newline-delimited stdin
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (trimmed) {
    forwardRpcRequest(trimmed);
  }
});

rl.on('close', () => {
  logDebug('Bridge standard input stream closed. Exiting.');
  process.exit(0);
});

logDebug('SentinelMCP Stdio-to-HTTP Bridge initialized and listening on stdin.');
