/**
 * Threat Analyzer Engine for SentinelMCP
 * Analyzes Jira issue descriptions, requirements, and technical specifications
 * for Broken Object Level Authorization (BOLA / OWASP API Top 10 API1:2023)
 * and Insecure Direct Object References (IDOR).
 */

// REST route patterns containing user/tenant path parameters: e.g. /users/{id}, /accounts/:accountId/orders
const ROUTE_PARAM_REGEXES = [
  /(?:https?:\/\/[^\s/]+)?(?:\/[a-zA-Z0-9_\-.]+)+\/\{[a-zA-Z0-9_\-]+\}(?:\/[a-zA-Z0-9_\-./{}:]*)?/gi,
  /(?:https?:\/\/[^\s/]+)?(?:\/[a-zA-Z0-9_\-.]+)+\/:[a-zA-Z0-9_\-]+(?:\/[a-zA-Z0-9_\-./{}:]*)?/gi,
  /(?:GET|POST|PUT|DELETE|PATCH)\s+([/\w\-.:{}]+)/gi,
  /\/api\/(?:v\d+\/)?(?:[a-zA-Z0-9_\-]+\/)*\{(?:id|userId|tenantId|workspaceId|orgId|accountId|documentId|reportId|resourceId|orderId)\}/gi,
  /\/api\/(?:v\d+\/)?(?:[a-zA-Z0-9_\-]+\/)*:(?:id|userId|tenantId|workspaceId|orgId|accountId|documentId|reportId|resourceId|orderId)/gi
];

// Numeric database ID indicators (auto-incrementing / integer / sequential identifiers)
const NUMERIC_DB_ID_REGEXES = [
  /\b(?:auto[- ]?increment(?:ing)?|sequential (?:id|key|identifier)s?)\b/gi,
  /\b(?:integer|int|bigint|numeric) (?:primary key|id|identifier)\b/gi,
  /\b(?:user_id|account_id|tenant_id|org_id|workspace_id|resource_id|order_id)\s*[:=]\s*\d+\b/gi,
  /\b(?:id|pk)\s*[:=]\s*\d{1,8}\b/gi
];

// High-risk AppSec keywords and phrases
const SECURITY_KEYWORDS = [
  { term: 'auth bypass', weight: 3, label: 'Authentication / Authorization bypass keyword' },
  { term: 'tenant isolation', weight: 2, label: 'Tenant boundary or isolation reference' },
  { term: 'direct access', weight: 2, label: 'Direct object access reference' },
  { term: 'path param', weight: 2, label: 'Direct path parameter exposure' },
  { term: 'path parameter', weight: 2, label: 'Direct path parameter exposure' },
  { term: 'idor', weight: 3, label: 'Explicit IDOR vulnerability reference' },
  { term: 'bola', weight: 3, label: 'Explicit BOLA vulnerability reference' },
  { term: 'horizontal privilege escalation', weight: 3, label: 'Horizontal privilege escalation indicator' },
  { term: 'cross-tenant', weight: 3, label: 'Cross-tenant resource access potential' },
  { term: 'object level authorization', weight: 2, label: 'Object-level authorization mention' },
  { term: 'multi-tenant', weight: 1, label: 'Multi-tenant architecture context' }
];

/**
 * Scans Jira issue description text for BOLA/IDOR risks.
 *
 * @param {string} descriptionText - Raw Jira text or issue description
 * @returns {{
 *   hasIdorRisk: boolean,
 *   riskScore: 'LOW'|'MEDIUM'|'HIGH',
 *   detectedPatterns: string[],
 *   recommendedMitigations: string[]
 * }} Structured threat analysis findings
 */
export function analyzeIssueDescription(descriptionText) {
  if (!descriptionText || typeof descriptionText !== 'string' || descriptionText.trim() === '') {
    return {
      hasIdorRisk: false,
      riskScore: 'LOW',
      detectedPatterns: [],
      recommendedMitigations: []
    };
  }

  const detectedPatterns = [];
  const mitigationsSet = new Set();
  let severityWeight = 0;

  // 1. Check REST routing patterns with variable path parameters
  for (const regex of ROUTE_PARAM_REGEXES) {
    const matches = descriptionText.match(regex);
    if (matches && matches.length > 0) {
      matches.forEach((m) => {
        const pattern = `REST Route Parameter: ${m.trim()}`;
        if (!detectedPatterns.includes(pattern)) {
          detectedPatterns.push(pattern);
          severityWeight += 2;
        }
      });
      mitigationsSet.add('Enforce active session tenantId match against requested resource ID.');
      mitigationsSet.add('Reject client-supplied ID parameters without server-side ownership checks.');
      mitigationsSet.add('Return HTTP 403 Forbidden or 404 Not Found on cross-tenant boundary access violations.');
    }
  }

  // 2. Check numeric / sequential database identifier patterns
  for (const regex of NUMERIC_DB_ID_REGEXES) {
    const matches = descriptionText.match(regex);
    if (matches && matches.length > 0) {
      matches.forEach((m) => {
        const pattern = `Predictable / Numeric DB Identifier: ${m.trim()}`;
        if (!detectedPatterns.includes(pattern)) {
          detectedPatterns.push(pattern);
          severityWeight += 2;
        }
      });
      mitigationsSet.add('Replace sequential integer primary keys with cryptographically random UUIDv4 or GUIDs in public APIs.');
    }
  }

  // 3. Check security and authorization keywords
  const lowerText = descriptionText.toLowerCase();
  for (const { term, weight, label } of SECURITY_KEYWORDS) {
    if (lowerText.includes(term)) {
      const pattern = `${label} ("${term}")`;
      if (!detectedPatterns.includes(pattern)) {
        detectedPatterns.push(pattern);
        severityWeight += weight;
      }

      if (term.includes('tenant') || term.includes('cross-tenant')) {
        mitigationsSet.add('Implement strict multi-tenant boundary checks in repository queries (e.g., WHERE workspace_id = :sessionWorkspaceId).');
      }
      if (term.includes('bypass') || term.includes('idor') || term.includes('bola')) {
        mitigationsSet.add('Author automated negative authorization tests asserting HTTP 403 Forbidden on foreign entity access.');
      }
    }
  }

  // Compute risk score
  let riskScore = 'LOW';
  const hasIdorRisk = detectedPatterns.length > 0;

  if (severityWeight >= 4 || (detectedPatterns.length >= 2 && severityWeight >= 3)) {
    riskScore = 'HIGH';
  } else if (severityWeight >= 2 || detectedPatterns.length >= 1) {
    riskScore = 'MEDIUM';
  }

  return {
    hasIdorRisk,
    riskScore,
    detectedPatterns,
    recommendedMitigations: Array.from(mitigationsSet)
  };
}
