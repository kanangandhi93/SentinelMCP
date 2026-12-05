import { TOOL_DEFINITIONS, executeTool } from './tools';

/**
 * Standard JSON-RPC 2.0 error specifications (RFC 2.0)
 */
const JSON_RPC_ERRORS = {
  PARSE_ERROR: { code: -32700, message: 'Parse error' },
  INVALID_REQUEST: { code: -32600, message: 'Invalid Request' },
  METHOD_NOT_FOUND: { code: -32601, message: 'Method not found' },
  INVALID_PARAMS: { code: -32602, message: 'Invalid params' },
  INTERNAL_ERROR: { code: -32603, message: 'Internal error' },
  UNAUTHORIZED: { code: -32001, message: 'Unauthorized: Invalid or missing security token' }
};

/**
 * Default fallback secret token for SentinelMCP webtrigger authentication
 */
const DEFAULT_SENTINEL_TOKEN = 'SENTINEL_MCP_SECRET_2026';

/**
 * Helper to case-insensitively extract header values from Forge request headers.
 */
function getHeader(headers, headerName) {
  if (!headers || typeof headers !== 'object') return null;
  const target = headerName.toLowerCase();
  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      if (Array.isArray(val)) {
        return val[0];
      }
      return val;
    }
  }
  return null;
}

/**
 * Validates request authentication against environment secret or fallback token.
 * Accepts either:
 * - Header `x-sentinel-key: <token>`
 * - Header `Authorization: Bearer <token>`
 */
function validateAuthentication(request) {
  const expectedSecret = process.env.SENTINEL_MCP_SECRET || DEFAULT_SENTINEL_TOKEN;

  // 1. Check x-sentinel-key header
  const sentinelKey = getHeader(request?.headers, 'x-sentinel-key');
  if (sentinelKey && typeof sentinelKey === 'string' && sentinelKey.trim() === expectedSecret) {
    return true;
  }

  // 2. Check Authorization: Bearer <token>
  const authHeader = getHeader(request?.headers, 'authorization');
  if (authHeader && typeof authHeader === 'string') {
    const parts = authHeader.trim().split(/\s+/);
    if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
      if (parts[1] === expectedSecret) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Builds an RFC-compliant JSON-RPC 2.0 success response.
 */
function createSuccessResponse(id, result) {
  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    result
  };
}

/**
 * Builds an RFC-compliant JSON-RPC 2.0 error response.
 */
function createErrorResponse(id, errorDef, data = null) {
  const error = {
    code: errorDef.code,
    message: errorDef.message
  };

  if (data !== null && data !== undefined) {
    error.data = data;
  }

  return {
    jsonrpc: '2.0',
    id: id !== undefined ? id : null,
    error
  };
}

/**
 * Processes a single JSON-RPC 2.0 request per Model Context Protocol specification.
 */
async function processRpcRequest(rpcRequest) {
  if (!rpcRequest || typeof rpcRequest !== 'object' || Array.isArray(rpcRequest)) {
    return createErrorResponse(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Expected a JSON-RPC request object.');
  }

  if (rpcRequest.jsonrpc !== '2.0') {
    return createErrorResponse(
      rpcRequest.id,
      JSON_RPC_ERRORS.INVALID_REQUEST,
      'Invalid JSON-RPC protocol version. Must be "jsonrpc": "2.0".'
    );
  }

  const { id, method, params } = rpcRequest;

  if (!method || typeof method !== 'string') {
    return createErrorResponse(
      id,
      JSON_RPC_ERRORS.INVALID_REQUEST,
      'Method name is required and must be a string.'
    );
  }

  switch (method) {
    case 'initialize': {
      return createSuccessResponse(id, {
        protocolVersion: '2024-11-05',
        capabilities: {
          tools: {
            listChanged: false
          }
        },
        serverInfo: {
          name: 'sentinel-forge-mcp',
          version: '1.0.0'
        }
      });
    }

    case 'notifications/initialized': {
      return createSuccessResponse(id, {});
    }

    case 'ping': {
      return createSuccessResponse(id, {});
    }

    case 'tools/list': {
      return createSuccessResponse(id, {
        tools: TOOL_DEFINITIONS
      });
    }

    case 'tools/call': {
      if (!params || typeof params !== 'object') {
        return createErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_PARAMS,
          'tools/call requires a params object.'
        );
      }

      if (!params.name || typeof params.name !== 'string') {
        return createErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_PARAMS,
          'tools/call requires params.name to be a valid tool name string.'
        );
      }

      try {
        const toolResult = await executeTool(params.name, params.arguments || {});
        return createSuccessResponse(id, toolResult);
      } catch (err) {
        return createErrorResponse(
          id,
          JSON_RPC_ERRORS.INTERNAL_ERROR,
          err.message || 'Execution error while running tool.'
        );
      }
    }

    default:
      return createErrorResponse(
        id,
        JSON_RPC_ERRORS.METHOD_NOT_FOUND,
        `Method "${method}" is not recognized by SentinelMCP server.`
      );
  }
}

/**
 * Atlassian Forge Webtrigger Entrypoint for SentinelMCP.
 * Validates authentication tokens, routes JSON-RPC 2.0 payloads, and executes MCP tools.
 *
 * @param {object} request - Forge webtrigger HTTP request object
 * @returns {Promise<object>} Forge webtrigger response
 */
export async function runMCP(request) {
  const headers = {
    'Content-Type': ['application/json'],
    'Access-Control-Allow-Origin': ['*'],
    'Access-Control-Allow-Methods': ['POST, OPTIONS'],
    'Access-Control-Allow-Headers': ['Content-Type, Authorization, x-sentinel-key, X-Sentinel-Key']
  };

  // 1. Allow CORS preflight requests without authentication
  if (request?.method === 'OPTIONS') {
    return {
      statusCode: 204,
      headers,
      body: ''
    };
  }

  // 2. SECURITY REQUIREMENT: Enforce authentication validation
  if (!validateAuthentication(request)) {
    return {
      statusCode: 401,
      headers,
      body: JSON.stringify(
        createErrorResponse(
          null,
          JSON_RPC_ERRORS.UNAUTHORIZED,
          'Missing or invalid security token. Provide x-sentinel-key or Authorization: Bearer <token>.'
        )
      )
    };
  }

  // 3. Parse HTTP request body
  let parsedBody;
  try {
    if (typeof request?.body === 'string') {
      parsedBody = JSON.parse(request.body);
    } else if (request?.body && typeof request.body === 'object') {
      parsedBody = request.body;
    } else {
      return {
        statusCode: 400,
        headers,
        body: JSON.stringify(
          createErrorResponse(null, JSON_RPC_ERRORS.PARSE_ERROR, 'Request body is empty or not provided.')
        )
      };
    }
  } catch (err) {
    return {
      statusCode: 400,
      headers,
      body: JSON.stringify(
        createErrorResponse(null, JSON_RPC_ERRORS.PARSE_ERROR, `Failed to parse JSON body: ${err.message}`)
      )
    };
  }

  // 4. Process single or batch JSON-RPC requests
  try {
    let resultPayload;

    if (Array.isArray(parsedBody)) {
      if (parsedBody.length === 0) {
        resultPayload = createErrorResponse(
          null,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          'Empty batch request array.'
        );
      } else {
        resultPayload = await Promise.all(parsedBody.map((req) => processRpcRequest(req)));
      }
    } else {
      resultPayload = await processRpcRequest(parsedBody);
    }

    return {
      statusCode: 200,
      headers,
      body: JSON.stringify(resultPayload)
    };
  } catch (unexpectedError) {
    console.error('Unexpected error in runMCP handler:', unexpectedError);
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify(
        createErrorResponse(
          null,
          JSON_RPC_ERRORS.INTERNAL_ERROR,
          unexpectedError.message || 'Fatal internal server error.'
        )
      )
    };
  }
}
