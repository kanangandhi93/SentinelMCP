import { runMCP } from '../src/mcp/handler';
import api from '@forge/api';
import { storage } from '@forge/kvs';

const VALID_TOKEN = 'SENTINEL_MCP_SECRET_2026';

function createAuthReq(body, customHeaders = {}) {
  return {
    method: 'POST',
    headers: {
      'x-sentinel-key': VALID_TOKEN,
      ...customHeaders
    },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  };
}

const mockKvsStore = new Map();
jest.mock('@forge/kvs', () => ({
  storage: {
    get: jest.fn(async (key) => mockKvsStore.get(key) || null),
    set: jest.fn(async (key, val) => {
      mockKvsStore.set(key, val);
      return val;
    }),
    delete: jest.fn(async (key) => mockKvsStore.delete(key)),
    _clear: () => mockKvsStore.clear()
  }
}));

jest.mock('@forge/api', () => {
  const store = new Map();
  return {
    __esModule: true,
    default: {
      asApp: jest.fn(() => ({
        requestJira: jest.fn(async (routeUrl) => {
          if (routeUrl.includes('/comment')) {
            return {
              ok: true,
              status: 201,
              json: async () => ({ id: 'comment-12345' })
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              id: '10001',
              key: 'SEC-101',
              fields: {
                summary: 'Implement secure workspace resources endpoint',
                description: {
                  type: 'doc',
                  version: 1,
                  content: [
                    {
                      type: 'paragraph',
                      content: [
                        {
                          type: 'text',
                          text: 'Expose GET /api/v1/workspaces/{workspaceId}/resources/{resourceId} with integer primary key and verify tenant isolation.'
                        }
                      ]
                    }
                  ]
                }
              }
            })
          };
        }),
        requestConfluence: jest.fn(async () => ({
          ok: true,
          status: 200,
          json: async () => ({
            results: [
              {
                id: 'conf-1',
                title: 'API Authorization Standard',
                body: { storage: { value: 'Mandatory tenant isolation checks' } }
              }
            ]
          })
        }))
      }))
    },
    route: (strings, ...values) => strings.reduce((prev, curr, i) => prev + (values[i - 1] ?? '') + curr),
    storage: {
      get: jest.fn(async (key) => store.get(key) || null),
      set: jest.fn(async (key, val) => {
        store.set(key, val);
        return val;
      }),
      delete: jest.fn(async (key) => store.delete(key)),
      _clear: () => store.clear()
    }
  };
});

describe('SentinelMCP Webtrigger Handler (JSON-RPC 2.0 & MCP Engine)', () => {
  beforeEach(() => {
    storage._clear();
    jest.clearAllMocks();
  });

  describe('Security & Authentication Validation', () => {
    it('returns HTTP 401 Unauthorized when authentication header is missing', async () => {
      const unauthReq = {
        method: 'POST',
        headers: {},
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
      };

      const res = await runMCP(unauthReq);
      expect(res.statusCode).toBe(401);

      const body = JSON.parse(res.body);
      expect(body.error.code).toBe(-32001);
      expect(body.error.message).toContain('Unauthorized');
    });

    it('returns HTTP 401 Unauthorized when token is invalid', async () => {
      const badTokenReq = {
        method: 'POST',
        headers: { 'x-sentinel-key': 'invalid-token-xyz' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' })
      };

      const res = await runMCP(badTokenReq);
      expect(res.statusCode).toBe(401);
    });

    it('authenticates successfully with Authorization: Bearer <token>', async () => {
      const bearerReq = {
        method: 'POST',
        headers: { Authorization: `Bearer ${VALID_TOKEN}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' })
      };

      const res = await runMCP(bearerReq);
      expect(res.statusCode).toBe(200);
      expect(JSON.parse(res.body).result).toEqual({});
    });

    it('allows CORS preflight OPTIONS requests without credentials', async () => {
      const res = await runMCP({ method: 'OPTIONS' });
      expect(res.statusCode).toBe(204);
      expect(res.headers['Access-Control-Allow-Origin']).toContain('*');
    });
  });

  describe('Protocol Handshake & Discovery', () => {
    it('responds to "initialize" with protocol version and server capabilities', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {}
      });

      const res = await runMCP(req);
      expect(res.statusCode).toBe(200);

      const body = JSON.parse(res.body);
      expect(body.jsonrpc).toBe('2.0');
      expect(body.id).toBe(1);
      expect(body.result.serverInfo.name).toBe('sentinel-forge-mcp');
      expect(body.result.serverInfo.version).toBe('1.0.0');
      expect(body.result.capabilities.tools).toBeDefined();
    });

    it('handles "notifications/initialized" and "ping"', async () => {
      const pingReq = createAuthReq({
        jsonrpc: '2.0',
        id: 2,
        method: 'ping'
      });
      const res = await runMCP(pingReq);
      expect(JSON.parse(res.body).result).toEqual({});
    });

    it('lists all 3 registered tools under "tools/list"', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/list'
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      expect(body.result.tools).toHaveLength(3);

      const names = body.result.tools.map((t) => t.name);
      expect(names).toContain('get_threat_context');
      expect(names).toContain('generate_security_tests');
      expect(names).toContain('record_audit_signoff');
    });
  });

  describe('Tool Execution via tools/call', () => {
    it('executes "get_threat_context" and returns consolidated risk profile', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'get_threat_context',
          arguments: { issueKey: 'SEC-101' }
        }
      });

      const res = await runMCP(req);
      expect(res.statusCode).toBe(200);

      const body = JSON.parse(res.body);
      expect(body.result.content[0].type).toBe('text');

      const profile = JSON.parse(body.result.content[0].text);
      expect(profile.issueKey).toBe('SEC-101');
      expect(profile.hasIdorRisk).toBe(true);
      expect(profile.threatModel.detectedPatterns.length).toBeGreaterThan(0);
      expect(profile.complianceBaseline.rules.length).toBeGreaterThan(0);
      expect(profile.nextActions.length).toBeGreaterThan(0);
    });

    it('executes "generate_security_tests" for Jest (default)', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'generate_security_tests',
          arguments: { issueKey: 'SEC-101', language: 'javascript', framework: 'jest' }
        }
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      const testContent = body.result.content[0].text;

      expect(testContent).toContain('describe');
      expect(testContent).toContain('Broken Object Level Authorization (BOLA) Defensive Tests');
      expect(testContent).toContain('expect([403, 404]).toContain(res.status)');
    });

    it('executes "generate_security_tests" for Pytest', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'generate_security_tests',
          arguments: { issueKey: 'SEC-101', language: 'python', framework: 'pytest' }
        }
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      const testContent = body.result.content[0].text;

      expect(testContent).toContain('def test_tenant_isolation_rejects_cross_tenant_access():');
      expect(testContent).toContain('response.status_code in [403, 404]');
    });

    it('executes "record_audit_signoff" updating storage and posting internal Jira comment', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 13,
        method: 'tools/call',
        params: {
          name: 'record_audit_signoff',
          arguments: {
            issueKey: 'SEC-101',
            verificationNotes: 'All 4 negative BOLA tests passed in CI.',
            signedBy: 'Lead-SecOps-Engineer'
          }
        }
      });

      const res = await runMCP(req);
      expect(res.statusCode).toBe(200);

      const body = JSON.parse(res.body);
      const payload = JSON.parse(body.result.content[0].text);

      expect(payload.success).toBe(true);
      expect(payload.status).toBe('VERIFIED');
      expect(payload.signedBy).toBe('Lead-SecOps-Engineer');
      expect(payload.verificationHash).toMatch(/^[a-f0-9]{64}$/);
      expect(payload.jiraCommentPosted).toBe(true);
      expect(payload.message).toContain('✅ Security Sign-Off Completed by SentinelMCP');

      // Verify Forge Storage contains the updated status
      const storedStatus = await storage.get('status:SEC-101');
      expect(storedStatus.status).toBe('VERIFIED');
    });
  });

  describe('Batch Requests & RFC Error Handling', () => {
    it('supports batch JSON-RPC 2.0 requests', async () => {
      const batchReq = createAuthReq([
        { jsonrpc: '2.0', id: 'a', method: 'ping' },
        { jsonrpc: '2.0', id: 'b', method: 'tools/list' }
      ]);

      const res = await runMCP(batchReq);
      expect(res.statusCode).toBe(200);

      const body = JSON.parse(res.body);
      expect(Array.isArray(body)).toBe(true);
      expect(body).toHaveLength(2);
      expect(body[0].id).toBe('a');
      expect(body[1].id).toBe('b');
    });

    it('returns -32700 Parse error on malformed JSON body', async () => {
      const req = createAuthReq('{ malformed json');

      const res = await runMCP(req);
      expect(res.statusCode).toBe(400);

      const body = JSON.parse(res.body);
      expect(body.error.code).toBe(-32700);
      expect(body.error.message).toBe('Parse error');
    });

    it('returns -32600 Invalid Request when jsonrpc != "2.0"', async () => {
      const req = createAuthReq({
        jsonrpc: '1.0',
        id: 99,
        method: 'ping'
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      expect(body.error.code).toBe(-32600);
    });

    it('returns -32601 Method not found for unregistered method', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 100,
        method: 'non_existent_method'
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      expect(body.error.code).toBe(-32601);
    });

    it('returns -32603 Internal error when required tool params are missing', async () => {
      const req = createAuthReq({
        jsonrpc: '2.0',
        id: 101,
        method: 'tools/call',
        params: {
          name: 'get_threat_context'
          // missing arguments.issueKey
        }
      });

      const res = await runMCP(req);
      const body = JSON.parse(res.body);
      expect(body.error.code).toBe(-32603);
      expect(body.error.data).toContain('issueKey');
    });
  });
});
