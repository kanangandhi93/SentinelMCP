import { fetchSecurityBaseline, DEFAULT_OWASP_BASELINE } from '../src/rovo/confluence_fetch';
import api from '@forge/api';

jest.mock('@forge/api', () => {
  return {
    __esModule: true,
    default: {
      asApp: jest.fn()
    },
    route: (strings, ...values) => strings.reduce((prev, curr, i) => prev + (values[i - 1] ?? '') + curr)
  };
});

describe('SentinelMCP Confluence Baseline Fetcher', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('should return parsed policy when Confluence returns matching document', async () => {
    const mockDoc = {
      id: 'conf-12345',
      title: 'API Authorization Standard',
      version: { number: 3 },
      body: {
        storage: {
          value: '<p>All API endpoints must enforce tenant boundaries on ID parameters.</p>'
        }
      }
    };

    api.asApp.mockReturnValue({
      requestConfluence: jest.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          results: [mockDoc]
        })
      })
    });

    const baseline = await fetchSecurityBaseline('SEC');

    expect(baseline.source).toBe('CONFLUENCE');
    expect(baseline.documentTitle).toBe('API Authorization Standard');
    expect(baseline.version).toBe(3);
    expect(baseline.rules.length).toBeGreaterThan(0);
  });

  it('should fall back gracefully to default OWASP rules if document not found', async () => {
    api.asApp.mockReturnValue({
      requestConfluence: jest.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ results: [] })
      })
    });

    const baseline = await fetchSecurityBaseline('SEC');

    expect(baseline.source).toBe('OWASP_FALLBACK');
    expect(baseline.documentTitle).toBe(DEFAULT_OWASP_BASELINE.documentTitle);
    expect(baseline.rules).toEqual(DEFAULT_OWASP_BASELINE.rules);
  });

  it('should fall back gracefully on API error', async () => {
    api.asApp.mockReturnValue({
      requestConfluence: jest.fn().mockResolvedValue({
        ok: false,
        status: 403
      })
    });

    const baseline = await fetchSecurityBaseline('SEC');

    expect(baseline.source).toBe('OWASP_FALLBACK');
    expect(baseline.fallbackReason).toContain('403');
  });
});
