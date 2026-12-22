// The only file that talks to the backend. Everything else gets its data
// from here. No DOM in this file either.

import { chunk } from './logic.js';

const PREFIX = '/api/v1';

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

const EMPTY_SUMMARY = { submitted: 0, 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0 };

/**
 * Build the API client. fetchImpl is injectable for tests; in the page it is
 * the global fetch.
 */
export function createApi(fetchImpl = globalThis.fetch) {
  async function request(path, { method = 'GET', body, signal, allowStatus = [] } = {}) {
    const init = { method, signal, headers: {} };
    if (body !== undefined) {
      init.headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetchImpl(path, init);
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError(0, 'network', 'Could not reach the server.');
    }
    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!res.ok && !allowStatus.includes(res.status)) {
      const err = data && data.error;
      throw new ApiError(
        res.status,
        (err && err.code) || 'internal',
        (err && err.message) || 'The request failed (' + res.status + ').'
      );
    }
    return data;
  }

  return {
    /** {"status": "ok" | "no_data", "refreshing": bool}; 503 is a valid answer. */
    getHealth(signal) {
      return request(PREFIX + '/health', { signal, allowStatus: [503] });
    },

    getMeta(signal) {
      return request(PREFIX + '/meta', { signal });
    },

    /** The environment: the knowledge, the deadline table and the parsers. */
    getEnvironment(signal) {
      return request(PREFIX + '/environment', { signal });
    },

    /** The data sources the compare can draw axes from, with their metrics. */
    getSources(signal) {
      return request(PREFIX + '/sources', { signal });
    },

    /**
     * The newest CVEs, ranked, for the first page: period is week, month or
     * year. 503 no_data when the backend has no snapshot for that period.
     */
    getOverview(period = 'week', { signal } = {}) {
      const query = new URLSearchParams({ period: String(period) });
      return request(PREFIX + '/overview?' + query.toString(), { signal });
    },

    /**
     * NVD product names matching q, which must be 2 to 64 characters. At
     * most limit of them come back, newest match first as the backend orders
     * them.
     */
    getProducts(q, { limit = 20, signal } = {}) {
      const query = new URLSearchParams({ q: String(q), limit: String(limit) });
      return request(PREFIX + '/products?' + query.toString(), { signal });
    },

    /**
     * Look up the CVEs of some systems. systems is [{ref, products, version}];
     * facts asks for the worked-out facts of every result; thresholds carries
     * the options of /score. At most 100 systems and 10 products per system
     * in one request; the caller splits larger drawings.
     */
    lookup(systems, { facts = true, thresholds, metrics, signal } = {}) {
      return request(PREFIX + '/lookup', {
        method: 'POST',
        body: { systems, facts, ...(thresholds || {}), ...(metrics ? { metrics } : {}) },
        signal,
      });
    },

    /**
     * Score ids. Above maxPerRequest the ids are sent as several requests and
     * the answers are merged in request order. thresholds carries
     * cvss_threshold, epss_threshold and cvss_version.
     */
    async score(ids, thresholds, { maxPerRequest = 10000, signal } = {}) {
      const chunks = chunk(ids, maxPerRequest);
      if (chunks.length === 0) {
        return { meta: null, summary: { ...EMPTY_SUMMARY }, invalid: [], results: [] };
      }
      const parts = await Promise.all(
        chunks.map((part) =>
          request(PREFIX + '/score', {
            method: 'POST',
            body: { cves: part, ...thresholds },
            signal,
          })
        )
      );
      const summary = { ...EMPTY_SUMMARY };
      const results = [];
      const invalid = [];
      let meta = null;
      for (const part of parts) {
        meta = part.meta ?? meta;
        invalid.push(...(part.invalid ?? []));
        results.push(...(part.results ?? []));
        for (const key of Object.keys(summary)) {
          summary[key] += (part.summary && part.summary[key]) || 0;
        }
      }
      return { meta, summary, invalid, results };
    },

    /** One CVE with description, published and modified. Thresholds go as
     * query parameters so the detail row matches the thresholds on screen. */
    getDetail(id, thresholds, signal) {
      const query = new URLSearchParams();
      if (thresholds) {
        for (const key of ['cvss_threshold', 'epss_threshold', 'cvss_version']) {
          if (thresholds[key] !== undefined) query.set(key, String(thresholds[key]));
        }
      }
      const qs = query.toString();
      return request(
        PREFIX + '/cves/' + encodeURIComponent(id) + (qs ? '?' + qs : ''),
        { signal }
      );
    },
  };
}
