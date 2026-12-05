import React, { useEffect, useState, useCallback } from 'react';
import ForgeReconciler, {
  Text,
  Badge,
  Lozenge,
  Box,
  Inline,
  Stack,
  SectionMessage,
  Button,
  useProductContext
} from '@forge/react';
import api, { route } from '@forge/api';
import { analyzeIssueDescription } from '../rovo/threat_analyzer';
import {
  getSecurityStatus,
  getAuditRecord,
  setSecurityStatus,
  SECURITY_STATUS
} from '../utils/storage';

/**
 * Extracts plain text from Atlassian Document Format (ADF) or raw strings.
 */
function extractPlainText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.text) return node.text;
  if (Array.isArray(node.content)) {
    return node.content.map(extractPlainText).join(' ');
  }
  return '';
}

/**
 * Fetches the Jira issue summary and description using Forge Jira REST API.
 */
async function fetchIssueDetails(issueKey) {
  try {
    const res = await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description`);

    if (!res.ok) {
      console.warn(`Jira API returned HTTP ${res.status} for issue ${issueKey}`);
      return { summary: '', description: '' };
    }

    const data = await res.json();
    const summary = data.fields?.summary || '';
    const descriptionText = extractPlainText(data.fields?.description);

    return {
      summary,
      description: `${summary}\n${descriptionText}`.trim()
    };
  } catch (err) {
    console.error('Error fetching issue details from Jira:', err);
    return { summary: '', description: '' };
  }
}

/**
 * Maps security status to modern Forge React Lozenge appearance and display text.
 * - Green ("Security Verified") if sign-off exists
 * - Red ("BOLA Risk Detected") if unmitigated IDOR risks are found
 * - Neutral ("Pending Review") as default
 */
function getLozengeAttributes(status, hasThreats, auditCount) {
  if (status === SECURITY_STATUS.VERIFIED || auditCount > 0) {
    return { appearance: 'success', text: 'Security Verified' };
  }
  if (status === SECURITY_STATUS.FLAGGED || hasThreats) {
    return { appearance: 'removed', text: 'BOLA Risk Detected' };
  }
  if (status === SECURITY_STATUS.REVIEW_REQUIRED) {
    return { appearance: 'inprogress', text: 'Review Required' };
  }
  return { appearance: 'default', text: 'Pending Review' };
}

/**
 * Sentinel Security Governance Issue Panel Component
 */
export const SecurityIssuePanel = () => {
  const context = useProductContext();
  const issueKey = context?.platformContext?.issueKey || 'UNKNOWN';

  const [loading, setLoading] = useState(true);
  const [issueSummary, setIssueSummary] = useState('');
  const [securityState, setSecurityState] = useState({
    status: SECURITY_STATUS.PENDING,
    updatedAt: null
  });
  const [threatFindings, setThreatFindings] = useState({
    hasIdorRisk: false,
    riskScore: 'LOW',
    detectedPatterns: [],
    recommendedMitigations: []
  });
  const [auditRecords, setAuditRecords] = useState([]);

  // Load / refresh security posture
  const loadSecurityState = useCallback(async () => {
    if (!issueKey || issueKey === 'UNKNOWN') {
      setLoading(false);
      return;
    }

    setLoading(true);
    try {
      // 1. Fetch issue text and run threat analysis
      const { summary, description } = await fetchIssueDetails(issueKey);
      setIssueSummary(summary);

      const findings = analyzeIssueDescription(description);

      // 2. Query storage for persisted security status and audit trail
      let storedStatus = await getSecurityStatus(issueKey);
      const audits = await getAuditRecord(issueKey);

      // If unverified but IDOR patterns exist, flag status in storage
      if (storedStatus.status === SECURITY_STATUS.PENDING && findings.hasIdorRisk) {
        storedStatus = await setSecurityStatus(issueKey, SECURITY_STATUS.FLAGGED, {
          riskScore: findings.riskScore,
          detectedCount: findings.detectedPatterns.length
        });
      }

      setThreatFindings(findings);
      setSecurityState(storedStatus);
      setAuditRecords(audits);
    } catch (err) {
      console.error('Failed to load Sentinel security state:', err);
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    loadSecurityState();
  }, [loadSecurityState]);

  const lozenge = getLozengeAttributes(
    securityState.status,
    threatFindings.hasIdorRisk,
    auditRecords.length
  );

  return (
    <Stack space="space.200">
      <Box padding="space.100">
        <Inline space="space.100" alignBlock="center" spread="space-between">
          <Inline space="space.100" alignBlock="center">
            <Text>
              🛡️ **Sentinel Security Governance**
            </Text>
            <Badge>{issueKey}</Badge>
          </Inline>
          <Button
            appearance="subtle"
            spacing="compact"
            onClick={loadSecurityState}
            isLoading={loading}
          >
            Refresh Status
          </Button>
        </Inline>
      </Box>

      {issueSummary && (
        <Text>
          _Issue: {issueSummary}_
        </Text>
      )}

      <Inline space="space.100" alignBlock="center">
        <Text>**Security Posture:**</Text>
        <Lozenge appearance={lozenge.appearance}>{lozenge.text}</Lozenge>
        {threatFindings.hasIdorRisk && (
          <Badge>{`Risk: ${threatFindings.riskScore}`}</Badge>
        )}
      </Inline>

      {securityState.updatedAt && (
        <Text>
          _Last Assessment: {new Date(securityState.updatedAt).toLocaleString()}_
        </Text>
      )}

      {/* Warning for unmitigated BOLA/IDOR risks */}
      {threatFindings.hasIdorRisk && securityState.status !== SECURITY_STATUS.VERIFIED && (
        <SectionMessage title="Unmitigated BOLA / IDOR Risks Identified" appearance="error">
          <Text>
            This issue defines path parameters or database entity lookups without verified authorization boundaries.
          </Text>
          <Stack space="space.050">
            {threatFindings.detectedPatterns.map((pattern, idx) => (
              <Text key={`pattern-${idx}`}>• `{pattern}`</Text>
            ))}
          </Stack>
        </SectionMessage>
      )}

      {/* Success notification if verified */}
      {securityState.status === SECURITY_STATUS.VERIFIED && (
        <SectionMessage title="Security Boundaries Verified" appearance="success">
          <Text>
            Automated negative tests have executed successfully and a cryptographic audit sign-off is recorded.
          </Text>
        </SectionMessage>
      )}

      {/* Recommended Mitigations */}
      {threatFindings.recommendedMitigations.length > 0 && (
        <Box padding="space.100">
          <Text>**Required Security Controls:**</Text>
          <Stack space="space.050">
            {threatFindings.recommendedMitigations.map((m, idx) => (
              <Text key={`mit-${idx}`}>• {m}</Text>
            ))}
          </Stack>
        </Box>
      )}

      {/* Audit Log Summary */}
      <Box padding="space.100">
        <Text>**Audit Sign-off Trail:**</Text>
        {auditRecords.length === 0 ? (
          <Text>
            _No audit sign-offs recorded yet. Run SentinelMCP in Cursor or Claude to execute negative tests._
          </Text>
        ) : (
          <Stack space="space.050">
            {auditRecords.slice(-3).reverse().map((record) => (
              <Text key={record.id}>
                • {new Date(record.timestamp).toLocaleDateString()} — {record.auditor} ({record.executionStatus}) [Hash: {record.hash?.substring(0, 8)}...]
              </Text>
            ))}
          </Stack>
        )}
      </Box>
    </Stack>
  );
};

// Mount component using modern ForgeReconciler
ForgeReconciler.render(
  <React.StrictMode>
    <SecurityIssuePanel />
  </React.StrictMode>
);

export default SecurityIssuePanel;
