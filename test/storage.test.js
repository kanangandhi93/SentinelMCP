import {
  saveAuditRecord,
  getAuditRecord,
  setSecurityStatus,
  getSecurityStatus,
  SECURITY_STATUS
} from '../src/utils/storage';
import { storage } from '@forge/kvs';

jest.mock('@forge/kvs', () => {
  const store = new Map();
  return {
    storage: {
      get: jest.fn(async (key) => store.get(key)),
      set: jest.fn(async (key, val) => {
        store.set(key, val);
        return val;
      }),
      delete: jest.fn(async (key) => store.delete(key)),
      _clear: () => store.clear()
    }
  };
});

describe('SentinelMCP Storage Utility', () => {
  beforeEach(() => {
    storage._clear();
    jest.clearAllMocks();
  });

  describe('saveAuditRecord & getAuditRecord', () => {
    it('should save and append audit records with cryptographic hash', async () => {
      const issueKey = 'SEC-101';
      const payload1 = {
        signedBy: 'security-engineer@example.com',
        toolExecutionStatus: 'SUCCESS',
        testResultsSummary: { total: 4, passed: 4, failed: 0 }
      };

      const record1 = await saveAuditRecord(issueKey, payload1);

      expect(record1.id).toBeDefined();
      expect(record1.issueKey).toBe(issueKey);
      expect(record1.auditor).toBe('security-engineer@example.com');
      expect(record1.executionStatus).toBe('SUCCESS');
      expect(record1.hash).toMatch(/^[a-f0-9]{64}$/); // SHA-256

      const payload2 = {
        signedBy: 'Antigravity-Agent',
        toolExecutionStatus: 'SUCCESS',
        testResultsSummary: { total: 5, passed: 5, failed: 0 }
      };

      const record2 = await saveAuditRecord(issueKey, payload2);

      const records = await getAuditRecord(issueKey);
      expect(records).toHaveLength(2);
      expect(records[0].id).toBe(record1.id);
      expect(records[1].id).toBe(record2.id);
      expect(records[1].auditor).toBe('Antigravity-Agent');
    });

    it('should return an empty array when no audit record exists', async () => {
      const records = await getAuditRecord('NONEXISTENT-999');
      expect(records).toEqual([]);
    });

    it('should throw an error for invalid issueKey', async () => {
      await expect(saveAuditRecord('', { status: 'SUCCESS' })).rejects.toThrow(TypeError);
      await expect(saveAuditRecord(null, { status: 'SUCCESS' })).rejects.toThrow(TypeError);
      await expect(getAuditRecord(123)).rejects.toThrow(TypeError);
    });

    it('should throw an error for invalid auditPayload', async () => {
      await expect(saveAuditRecord('SEC-101', null)).rejects.toThrow(TypeError);
      await expect(saveAuditRecord('SEC-101', 'not-an-object')).rejects.toThrow(TypeError);
    });
  });

  describe('setSecurityStatus & getSecurityStatus', () => {
    it('should return PENDING status by default for unassessed issues', async () => {
      const result = await getSecurityStatus('SEC-200');
      expect(result).toEqual({
        issueKey: 'SEC-200',
        status: SECURITY_STATUS.PENDING,
        updatedAt: null,
        metadata: {}
      });
    });

    it('should set and retrieve security status properly', async () => {
      const issueKey = 'SEC-200';
      const metadata = { riskScore: 'HIGH', detectedPatterns: ['BOLA_PATH_PARAM'] };

      const updated = await setSecurityStatus(issueKey, SECURITY_STATUS.FLAGGED, metadata);
      expect(updated.issueKey).toBe(issueKey);
      expect(updated.status).toBe('FLAGGED');
      expect(updated.metadata).toEqual(metadata);
      expect(updated.updatedAt).toBeDefined();

      const retrieved = await getSecurityStatus(issueKey);
      expect(retrieved.status).toBe('FLAGGED');
      expect(retrieved.metadata.riskScore).toBe('HIGH');
    });

    it('should reject invalid status values', async () => {
      await expect(setSecurityStatus('SEC-300', 'INVALID_STATUS')).rejects.toThrow(/Invalid security status/);
    });
  });
});
