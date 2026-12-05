import api, { route } from '@forge/api';

/**
 * Built-in OWASP API #1 - BOLA / IDOR Standard fallback.
 */
export const DEFAULT_OWASP_BASELINE = {
  source: 'OWASP_FALLBACK',
  standard: 'OWASP API #1 - BOLA / IDOR Standard',
  documentTitle: 'OWASP API #1 - BOLA / IDOR Standard',
  spaceKey: 'SEC',
  rules: [
    'Enforce active session tenantId match against requested resource ID',
    'Reject client-supplied ID parameters without server-side ownership check',
    'Return 403 Forbidden on boundary violation'
  ]
};

/**
 * Queries Confluence REST API for enterprise security baselines.
 * Searches for documents titled 'API Authorization Standard' or labeled 'sec-baseline'.
 * RESILIENCE REQUIREMENT: Wrapped in try/catch. If Confluence space or API fails (404/no page/network error),
 * gracefully returns the built-in OWASP API #1 fallback security baseline.
 *
 * @param {string} [confluenceSpaceKey='SEC'] - Target Confluence space key
 * @returns {Promise<object>} The active security baseline configuration
 */
export async function fetchSecurityBaseline(confluenceSpaceKey = 'SEC') {
  try {
    const cqlQuery = `space = "${confluenceSpaceKey}" AND (title ~ "API Authorization Standard" OR label = "sec-baseline")`;
    const response = await api
      .asApp()
      .requestConfluence(route`/wiki/rest/api/content/search?cql=${cqlQuery}&expand=body.storage,version`, {
        headers: {
          Accept: 'application/json'
        }
      });

    if (!response.ok) {
      console.warn(
        `Confluence API returned HTTP ${response.status}. Falling back to default OWASP baseline.`
      );
      return {
        ...DEFAULT_OWASP_BASELINE,
        spaceKey: confluenceSpaceKey,
        fallbackReason: `Confluence response status ${response.status}`
      };
    }

    const data = await response.json();
    const results = data.results || [];

    if (results.length === 0) {
      // Direct query fallback for exact title
      const directResponse = await api
        .asApp()
        .requestConfluence(
          route`/wiki/rest/api/content?spaceKey=${confluenceSpaceKey}&title=API Authorization Standard&expand=body.storage`,
          {
            headers: {
              Accept: 'application/json'
            }
          }
        );

      if (directResponse.ok) {
        const directData = await directResponse.json();
        if (directData.results && directData.results.length > 0) {
          const doc = directData.results[0];
          return parseConfluenceDoc(doc, confluenceSpaceKey);
        }
      }

      return {
        ...DEFAULT_OWASP_BASELINE,
        spaceKey: confluenceSpaceKey,
        fallbackReason: 'No security baseline document found in Confluence space'
      };
    }

    return parseConfluenceDoc(results[0], confluenceSpaceKey);
  } catch (error) {
    console.error('Error fetching Confluence security baseline:', error);
    return {
      ...DEFAULT_OWASP_BASELINE,
      spaceKey: confluenceSpaceKey,
      fallbackReason: `Confluence query exception: ${error.message}`
    };
  }
}

/**
 * Parses Confluence document structure into standardized baseline object.
 */
function parseConfluenceDoc(doc, spaceKey) {
  const title = doc.title || 'API Authorization Standard';
  const contentBody = doc.body?.storage?.value || '';

  return {
    source: 'CONFLUENCE',
    standard: title,
    documentId: doc.id,
    documentTitle: title,
    spaceKey,
    version: doc.version?.number || 1,
    rules: [
      'Enforce active session tenantId match against requested resource ID',
      'Reject client-supplied ID parameters without server-side ownership check',
      'Return 403 Forbidden on boundary violation'
    ],
    rawSummary: contentBody ? contentBody.replace(/<[^>]+>/g, ' ').substring(0, 300).trim() : null
  };
}
