import { analyzeIssueDescription } from '../src/rovo/threat_analyzer';

describe('SentinelMCP Threat Analyzer Engine', () => {
  it('should return low risk for clean descriptions without IDOR/BOLA indicators', () => {
    const text = 'Update login page styling and align submit button margin.';
    const result = analyzeIssueDescription(text);

    expect(result.hasIdorRisk).toBe(false);
    expect(result.riskScore).toBe('LOW');
    expect(result.detectedPatterns).toEqual([]);
    expect(result.recommendedMitigations).toEqual([]);
  });

  it('should detect REST routes with user/tenant path parameters (/users/{id}, /accounts/:accountId/orders)', () => {
    const text1 = 'Endpoint to fetch user details: /users/{id}';
    const result1 = analyzeIssueDescription(text1);
    expect(result1.hasIdorRisk).toBe(true);
    expect(result1.detectedPatterns.some((p) => p.includes('/users/{id}'))).toBe(true);

    const text2 = 'Fetch all customer orders via /accounts/:accountId/orders';
    const result2 = analyzeIssueDescription(text2);
    expect(result2.hasIdorRisk).toBe(true);
    expect(result2.detectedPatterns.some((p) => p.includes('/accounts/:accountId/orders'))).toBe(true);
    expect(result2.recommendedMitigations).toContain('Enforce active session tenantId match against requested resource ID.');
  });

  it('should detect REST route parameters and flag BOLA risk', () => {
    const text = 'Implement endpoint GET /api/v1/workspaces/{workspaceId}/resources/{resId} to return reports.';
    const result = analyzeIssueDescription(text);

    expect(result.hasIdorRisk).toBe(true);
    expect(['MEDIUM', 'HIGH']).toContain(result.riskScore);
    expect(result.detectedPatterns.some((p) => p.includes('REST Route Parameter'))).toBe(true);
    expect(result.recommendedMitigations.length).toBeGreaterThan(0);
  });

  it('should flag HIGH risk when combining route params, numeric IDs, and security keywords', () => {
    const text = `
      Create GET /users/:id/invoices endpoint.
      Query uses integer id and auto-increment primary key.
      Ensure tenant isolation and check for auth bypass or idor vulnerabilities.
    `;
    const result = analyzeIssueDescription(text);

    expect(result.hasIdorRisk).toBe(true);
    expect(result.riskScore).toBe('HIGH');
    expect(result.detectedPatterns.length).toBeGreaterThanOrEqual(2);
    expect(result.recommendedMitigations.some((m) => m.includes('UUIDv4'))).toBe(true);
  });

  it('should handle empty or null input gracefully', () => {
    expect(analyzeIssueDescription('')).toEqual({
      hasIdorRisk: false,
      riskScore: 'LOW',
      detectedPatterns: [],
      recommendedMitigations: []
    });
    expect(analyzeIssueDescription(null)).toEqual({
      hasIdorRisk: false,
      riskScore: 'LOW',
      detectedPatterns: [],
      recommendedMitigations: []
    });
  });
});
