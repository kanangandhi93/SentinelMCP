/**
 * SentinelMCP Executable Defensive Security Test Suite
 * Validating Broken Object Level Authorization (BOLA / OWASP API1:2023)
 * Target Route: /api/v1/workspaces/:workspaceId/reports/:reportId
 */

/**
 * Reference Secure Authorization Middleware & Handler
 * Implements context-aware tenant boundary enforcement.
 */
class AuthorizationService {
  constructor() {
    // In-memory data store with strict tenant ownership
    this.reportsStore = [
      { id: 'rep-101', workspaceId: 'ws-tenant-alpha', ownerId: 'user-alpha', title: 'Q3 Financial Audit', secret: true },
      { id: 'rep-202', workspaceId: 'ws-tenant-beta', ownerId: 'user-beta', title: 'Security Roadmap', secret: true }
    ];
  }

  /**
   * Evaluates request context and enforces tenant and object-level boundaries.
   */
  handleGetReport(authContext, workspaceId, reportId) {
    // 1. Authentication check
    if (!authContext || !authContext.userId || !authContext.tenantId) {
      return { status: 401, body: { error: 'Unauthorized: Missing or invalid token' } };
    }

    // 2. Tenant isolation check: path workspaceId must strictly match auth tenantId
    if (authContext.tenantId !== workspaceId) {
      return {
        status: 403,
        body: { error: 'Forbidden: Requesting subject cannot access foreign tenant workspace' }
      };
    }

    // 3. Object-level existence & boundary check
    const report = this.reportsStore.find((r) => r.id === reportId);
    if (!report) {
      return { status: 404, body: { error: 'Report not found' } };
    }

    // 4. Object ownership within tenant boundary check (BOLA / IDOR defense)
    if (report.workspaceId !== authContext.tenantId) {
      return { status: 403, body: { error: 'Forbidden: Cross-tenant resource access blocked' } };
    }

    return { status: 200, body: report };
  }

  /**
   * Handles update requests preventing horizontal privilege escalation
   */
  handleUpdateReport(authContext, workspaceId, reportId, updatePayload) {
    if (!authContext || !authContext.userId || !authContext.tenantId) {
      return { status: 401, body: { error: 'Unauthorized' } };
    }

    if (authContext.tenantId !== workspaceId) {
      return { status: 403, body: { error: 'Forbidden: Tenant scope violation' } };
    }

    const report = this.reportsStore.find((r) => r.id === reportId);
    if (!report || report.workspaceId !== authContext.tenantId) {
      return { status: 403, body: { error: 'Forbidden: Cross-tenant write prohibited' } };
    }

    // Disallow overriding tenant or ownership fields via parameter injection
    const sanitizedUpdate = { ...updatePayload };
    delete sanitizedUpdate.workspaceId;
    delete sanitizedUpdate.ownerId;

    return { status: 200, body: { ...report, ...sanitizedUpdate } };
  }
}

describe('BOLA / IDOR Boundary Verification Suite: /api/v1/workspaces/:workspaceId/reports/:reportId', () => {
  let authService;

  const USER_ALPHA_TOKEN = {
    userId: 'user-alpha',
    tenantId: 'ws-tenant-alpha',
    roles: ['member']
  };

  const USER_BETA_TOKEN = {
    userId: 'user-beta',
    tenantId: 'ws-tenant-beta',
    roles: ['member']
  };

  beforeEach(() => {
    authService = new AuthorizationService();
  });

  it('Test Case 1: Rejects access when User Beta requests User Alpha report (403 Forbidden)', () => {
    // User Beta attempts to access Alpha's report (rep-101) within Alpha's workspace
    const res = authService.handleGetReport(USER_BETA_TOKEN, 'ws-tenant-alpha', 'rep-101');

    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/Forbidden/i);
    expect(res.body).not.toHaveProperty('title');
  });

  it('Test Case 2: Blocks execution when workspaceId does not match active authorization context token (403 Forbidden)', () => {
    // User Alpha queries workspace of Beta with their own token
    const res = authService.handleGetReport(USER_ALPHA_TOKEN, 'ws-tenant-beta', 'rep-202');

    expect(res.status).toBe(403);
    expect(res.body.error).toContain('foreign tenant workspace');
  });

  it('Test Case 3: Rejects horizontal privilege escalation via parameter substitution (403 Forbidden)', () => {
    // User Beta attempts to modify Alpha's report by pointing to Alpha's workspace
    const res = authService.handleUpdateReport(
      USER_BETA_TOKEN,
      'ws-tenant-alpha',
      'rep-101',
      { title: 'Hacked Report', ownerId: 'user-beta' }
    );

    expect(res.status).toBe(403);
    expect(res.body.error).toContain('Forbidden');
  });

  it('Test Case 4: Rejects unauthenticated requests without authorization header (401 Unauthorized)', () => {
    const res = authService.handleGetReport(null, 'ws-tenant-alpha', 'rep-101');

    expect(res.status).toBe(401);
    expect(res.body.error).toContain('Unauthorized');
  });

  it('Test Case 5: Permitted access when requesting user and tenant match resource ownership (200 OK)', () => {
    const res = authService.handleGetReport(USER_ALPHA_TOKEN, 'ws-tenant-alpha', 'rep-101');

    expect(res.status).toBe(200);
    expect(res.body.title).toBe('Q3 Financial Audit');
    expect(res.body.workspaceId).toBe('ws-tenant-alpha');
  });
});
