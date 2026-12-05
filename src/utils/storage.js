import { kvs as storage } from '@forge/kvs';
import crypto from 'crypto';

/**
 * Valid security status values for Sentinel governance lifecycle.
 */
export const SECURITY_STATUS = Object.freeze({
  VERIFIED: 'VERIFIED',
  FLAGGED: 'FLAGGED',
  PENDING: 'PENDING',
  REVIEW_REQUIRED: 'REVIEW_REQUIRED'
});

/**
 * Helper to compute SHA-256 digest for immutable audit entries.
 * @param {object} data
 * @returns {string} hex digest
 */
function computeAuditDigest(data) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(data))
    .digest('hex');
}

/**
 * Validates Jira issue key format.
 * @param {string} issueKey
 */
function assertValidIssueKey(issueKey) {
  if (!issueKey || typeof issueKey !== 'string' || !/^[A-Z][A-Z0-9_]+-\d+$/i.test(issueKey.trim())) {
    throw new TypeError(`Invalid issueKey format: expected Jira key (e.g. KAN-1), received "${String(issueKey).slice(0, 32)}"`);
  }
}

/**
 * Appends an audit signoff entry containing timestamp, auditor, and tool execution status
 * to an immutable array keyed by `audit:${issueKey}`.
 *
 * @param {string} issueKey - The Jira issue key (e.g. SEC-101)
 * @param {object} auditPayload - Audit metadata, test summaries, signer details
 * @returns {Promise<object>} The newly recorded audit record
 */
export async function saveAuditRecord(issueKey, auditPayload) {
  assertValidIssueKey(issueKey);

  if (!auditPayload || typeof auditPayload !== 'object') {
    throw new TypeError(`Invalid auditPayload: expected an object, received "${typeof auditPayload}"`);
  }

  const storageKey = `audit:${issueKey.trim()}`;
  const timestamp = new Date().toISOString();
  const recordId = `audit_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;

  const auditEntry = {
    id: recordId,
    issueKey: issueKey.trim(),
    timestamp,
    auditor: auditPayload.signedBy || auditPayload.auditor || 'SentinelMCP-System',
    executionStatus: auditPayload.status || auditPayload.toolExecutionStatus || 'SUCCESS',
    testResultsSummary: auditPayload.testResultsSummary || null,
    metadata: auditPayload.metadata || {},
    hash: ''
  };

  auditEntry.hash = computeAuditDigest({
    id: auditEntry.id,
    issueKey: auditEntry.issueKey,
    timestamp: auditEntry.timestamp,
    auditor: auditEntry.auditor,
    executionStatus: auditEntry.executionStatus,
    testResultsSummary: auditEntry.testResultsSummary
  });

  const existingHistory = await storage.get(storageKey);
  const auditHistory = Array.isArray(existingHistory) ? existingHistory : [];
  auditHistory.push(auditEntry);

  await storage.set(storageKey, auditHistory);
  return auditEntry;
}

/**
 * Retrieves the complete audit log history for a specific Jira issue.
 *
 * @param {string} issueKey - The Jira issue key
 * @returns {Promise<Array<object>>} List of audit records or empty array
 */
export async function getAuditRecord(issueKey) {
  assertValidIssueKey(issueKey);

  const storageKey = `audit:${issueKey.trim()}`;
  const records = await storage.get(storageKey);

  return Array.isArray(records) ? records : [];
}

/**
 * Persists the security assessment status for a given issue.
 *
 * @param {string} issueKey - The Jira issue key
 * @param {'VERIFIED'|'FLAGGED'|'PENDING'|'REVIEW_REQUIRED'} status - Target security status
 * @param {object} [metadata={}] - Optional contextual metadata (risk score, mitigations, etc.)
 * @returns {Promise<object>} The updated security status record
 */
export async function setSecurityStatus(issueKey, status, metadata = {}) {
  assertValidIssueKey(issueKey);

  const normalizedStatus = typeof status === 'string' ? status.toUpperCase().trim() : '';
  const validStatuses = Object.values(SECURITY_STATUS);

  if (!validStatuses.includes(normalizedStatus)) {
    throw new Error(
      `Invalid security status: "${status}". Must be one of: ${validStatuses.join(', ')}`
    );
  }

  const storageKey = `status:${issueKey.trim()}`;
  const statusRecord = {
    issueKey: issueKey.trim(),
    status: normalizedStatus,
    updatedAt: new Date().toISOString(),
    metadata: metadata && typeof metadata === 'object' ? metadata : {}
  };

  await storage.set(storageKey, statusRecord);
  return statusRecord;
}

/**
 * Retrieves the current security assessment status for a given issue.
 * Defaults to 'PENDING' if no assessment record exists.
 *
 * @param {string} issueKey - The Jira issue key
 * @returns {Promise<object>} Current status record
 */
export async function getSecurityStatus(issueKey) {
  assertValidIssueKey(issueKey);

  const storageKey = `status:${issueKey.trim()}`;
  const record = await storage.get(storageKey);

  if (record && typeof record === 'object' && record.status) {
    return record;
  }

  return {
    issueKey: issueKey.trim(),
    status: SECURITY_STATUS.PENDING,
    updatedAt: null,
    metadata: {}
  };
}
