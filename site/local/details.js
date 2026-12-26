// details.js: one CVE, its c/ part found through index.json, and the answer
// of GET /cves/{id} as far as the files hold it. A list never loads a c/
// part; opening one CVE loads its part. The part names carry their hash and
// come from index.json, so nothing is hard-coded.

import { ERROR_CODES, fail } from './errors.js';
import { prioritize, severityOf, limitsOf } from './rules.js';
import { CVE_ID_RE, factsOf } from './scores.js';

// The export writes about 1,000 CVEs per c/ part; the real set uses exactly
// 1000 (the last part is short). The candidate part is guessed from the row
// index and checked against the CVE; a wrong guess falls back to a search
// over the parts, which stand in ascending id order.
const PART_SIZE = 1000;

/**
 * The fields GET /cves/{id} answers that the files do not hold. The c/ part
 * carries description, published, vendor, product and the full cvss; the only
 * field of the answer no file holds is modified, so it is null.
 */
export const MISSING_IN_DETAILS = Object.freeze(['modified']);

function partNumber(name) {
  const m = name.match(/^c\/(\d+)\./);
  return m ? parseInt(m[1], 10) : 0;
}

async function loadEntry(dataFiles, name, cve, signal) {
  const part = await dataFiles.getJson(name, signal);
  const entries = part && Array.isArray(part.cves) ? part.cves : null;
  if (!entries) return null;
  for (const entry of entries) {
    if (entry && entry.cve === cve) return { name, entry };
  }
  return null;
}

/**
 * findCvePart(dataFiles, index, table, cve, signal) gives {name, entry} for
 * the c/ part that holds the CVE, loaded through the reader, or null when the
 * snapshot does not know the CVE. The parts are named in index.json and stand
 * in ascending CVE id order, so the row index of scores.bin points at the
 * part; the guess is checked and a wrong one falls back to a search.
 */
export async function findCvePart(dataFiles, index, table, cve, signal) {
  if (typeof cve !== 'string' || !CVE_ID_RE.test(cve)) {
    fail(ERROR_CODES.VALIDATION, 'That is not a CVE id.');
  }
  const row = table.findById(cve);
  if (row === null) return null;
  const partNames = Object.keys(index.files)
    .filter((n) => /^c\/\d+\.[0-9a-f]+\.json$/.test(n))
    .sort((a, b) => partNumber(a) - partNumber(b));
  if (partNames.length === 0) return null;
  // The candidate from the row index: one part, the common case.
  const guess = partNames[Math.min(Math.floor(row.index / PART_SIZE), partNames.length - 1)];
  const found = await loadEntry(dataFiles, guess, cve, signal);
  if (found) return found;
  // The guess was wrong (a part of another size): search the parts by id.
  let lo = 0;
  let hi = partNames.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const part = await dataFiles.getJson(partNames[mid], signal);
    const entries = part && Array.isArray(part.cves) ? part.cves : [];
    if (entries.length === 0) {
      lo = mid + 1;
      continue;
    }
    const first = entries[0].cve;
    const last = entries[entries.length - 1].cve;
    if (typeof first === 'string' && typeof last === 'string') {
      if (cve < first) {
        hi = mid - 1;
        continue;
      }
      if (cve > last) {
        lo = mid + 1;
        continue;
      }
    }
    for (const entry of entries) {
      if (entry && entry.cve === cve) return { name: partNames[mid], entry };
    }
    lo = mid + 1;
  }
  return null;
}

/**
 * getDetails(dataFiles, index, table, cve, options) gives the detail of
 * GET /cves/{id} for one CVE, or null when the snapshot does not know it (a
 * 404 then, as the contract names). options: {signal, thresholds, facts,
 * weakness}.
 *
 * The answer is the Result of a list, then the c/ part fills what a list
 * leaves null: cvss.vector, cvss.source, published, and description. vendor,
 * product and kev come from the c/ part too. modified is the one field no
 * file holds, so it is null (see MISSING_IN_DETAILS).
 */
export async function getDetails(dataFiles, index, table, cve, options = {}) {
  const { signal = null, thresholds = null, facts = false, weakness = null } = options;
  if (typeof cve !== 'string' || !CVE_ID_RE.test(cve)) {
    fail(ERROR_CODES.VALIDATION, 'That is not a CVE id.');
  }
  const row = table.findById(cve);
  if (row === null) return null;
  const found = await findCvePart(dataFiles, index, table, cve, signal);
  if (found === null) return null;
  const entry = found.entry;

  const limits = limitsOf(thresholds, { cvss_threshold: 6.0, epss_threshold: 0.2 });
  const named = prioritize(
    row.kev,
    false,
    row.cvss ? row.cvss.score : null,
    row.epss,
    limits.cvss_threshold,
    limits.epss_threshold
  );
  const partCvss = entry.cvss && typeof entry.cvss === 'object' ? entry.cvss : null;
  const detail = {
    cve: row.cve,
    priority: named.priority,
    reason: named.reason,
    status: row.status,
    cvss: row.cvss
      ? {
          score: row.cvss.score,
          version: row.cvss.version,
          severity: severityOf(row.cvss.score, row.cvss.version),
          vector: partCvss && partCvss.vector != null ? partCvss.vector : null,
          source: partCvss && partCvss.source != null ? partCvss.source : null,
        }
      : null,
    epss: row.epss == null ? null : { score: row.epss, percentile: row.percentile },
    kev: entry.kev != null ? entry.kev : null,
    vendor: row.rejected ? null : entry.vendor != null ? entry.vendor : null,
    product: row.rejected ? null : entry.product != null ? entry.product : null,
    published: entry.published != null ? entry.published : null,
    description: entry.description != null ? entry.description : null,
    modified: null, // the files do not hold it
  };
  if (facts) {
    detail.facts = row.rejected ? null : factsOf(row, weakness);
  }
  return detail;
}
