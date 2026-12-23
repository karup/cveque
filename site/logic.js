// Pure helpers for the CVE prioritizer page. No DOM, no fetch, no globals.
// Priority and reason always come from the data, worked out in the local
// worker; this file only orders, filters and formats what it received.

const CVE_RE = /CVE-\d{4}-\d{4,19}(?!\d)/gi;

// Order groups appear in the UI. Anything else sorts after them.
export const PRIORITY_ORDER = ['P1+', 'P1', 'P2', 'P3', 'P4', 'Unscored'];

// A CVE ID is at most "CVE-" + 4 digit year + "-" + 19 digits = 29 chars.
export const MAX_ID_LENGTH = 29;

// Overlap kept between streamed chunks so an ID on a slice boundary is
// neither lost nor cut short. Must be >= MAX_ID_LENGTH.
export const DEFAULT_OVERLAP = 64;

/**
 * Find every CVE ID in text: uppercase, unique, first-seen order.
 * Works on typed lists, CSV and scanner XML alike.
 */
export function extractCves(text) {
  const out = [];
  const seen = new Set();
  for (const m of String(text ?? '').matchAll(CVE_RE)) {
    const id = m[0].toUpperCase();
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Incremental extraction for big files read in slices. Each push() takes the
 * next chunk of decoded text. A match that ends exactly at the end of a
 * non-final chunk may be cut short by the slice boundary, so it is held back;
 * the overlap re-finds it whole on the next push (or on the final one).
 *
 *   const scan = createCveScanner();
 *   scan.push(textOfSlice1);
 *   scan.push(textOfSlice2);
 *   scan.push('', { final: true });   // flush
 *   scan.result();
 */
export function createCveScanner(overlap = DEFAULT_OVERLAP) {
  if (!(overlap >= MAX_ID_LENGTH)) {
    throw new RangeError('overlap must be at least ' + MAX_ID_LENGTH);
  }
  const out = [];
  const seen = new Set();
  let carry = '';
  return {
    push(text, { final = false } = {}) {
      const combined = carry + String(text ?? '');
      const matches = [...combined.matchAll(CVE_RE)];
      if (!final && matches.length > 0) {
        const last = matches[matches.length - 1];
        if (last.index + last[0].length === combined.length) matches.pop();
      }
      for (const m of matches) {
        const id = m[0].toUpperCase();
        if (!seen.has(id)) {
          seen.add(id);
          out.push(id);
        }
      }
      carry = combined.slice(-overlap);
    },
    result() {
      return out.slice();
    },
  };
}

/**
 * Sort rows for the table. Stable; missing values always last, whatever the
 * direction. column is one of 'priority', 'cve', 'vendor', 'cvss', 'epss',
 * 'due' or null/undefined for the default order: P1+, P1, P2, P3, P4,
 * Unscored, then EPSS descending. direction is 'asc' or 'desc'.
 */
export function sortResults(rows, column, direction = 'asc') {
  const cmp = makeComparator(column, direction === 'desc' ? 'desc' : 'asc');
  return rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => cmp(a.row, b.row) || a.index - b.index)
    .map((x) => x.row);
}

function makeComparator(column, direction) {
  const sign = direction === 'desc' ? -1 : 1;
  // The default order, and the tie-break for every column: priority, then
  // EPSS descending, then CVSS descending, then CVE ID newest first.
  // Reversing the priority header reverses only the priority.
  if (!column || column === 'default' || column === 'priority') {
    return (a, b) => sign * (rank(a) - rank(b)) || defaultChain(a, b);
  }
  switch (column) {
    case 'cve':
      return (a, b) => cveCompare(a.cve, b.cve, sign) || defaultChain(a, b);
    case 'vendor':
      return (a, b) => vendorCompare(a, b, sign) || defaultChain(a, b);
    case 'cvss':
      return (a, b) => numericCompare(cvssOf, sign)(a, b) || defaultChain(a, b);
    case 'epss':
      return (a, b) => numericCompare(epssOf2, sign)(a, b) || defaultChain(a, b);
    case 'due':
      return (a, b) =>
        dateCompare(
          a.kev ? a.kev.due : null,
          b.kev ? b.kev.due : null,
          sign
        ) || defaultChain(a, b);
    default:
      return (a, b) => defaultChain(a, b);
  }
}

function cvssOf(row) {
  return row.cvss ? row.cvss.score : null;
}

function epssOf2(row) {
  return row.epss ? row.epss.score : null;
}

// Ties break in the default order: priority, EPSS descending (missing last),
// CVSS descending (missing last), CVE ID newest first.
function defaultChain(a, b) {
  const r = rank(a) - rank(b);
  if (r) return r;
  const e = descendingMissing(epssOf2(a), epssOf2(b));
  if (e) return e;
  const c = descendingMissing(cvssOf(a), cvssOf(b));
  if (c) return c;
  return cveNewest(a.cve, b.cve);
}

function descendingMissing(x, y) {
  if (x == null || y == null) return (x == null ? 1 : 0) - (y == null ? 1 : 0);
  if (x === y) return 0;
  return x > y ? -1 : 1;
}

// CVE ID newest first: year, then number, descending.
function cveNewest(a, b) {
  const pa = parseCve(a);
  const pb = parseCve(b);
  if (!pa || !pb) return (pa ? 1 : 0) - (pb ? 1 : 0);
  if (pa.year !== pb.year) return pb.year - pa.year;
  if (pa.num < pb.num) return 1;
  if (pa.num > pb.num) return -1;
  return 0;
}

function rank(row) {
  const i = PRIORITY_ORDER.indexOf(row.priority);
  return i === -1 ? PRIORITY_ORDER.length : i;
}

// CVE IDs sort by year, then by number. The number can exceed 2^53, so BigInt.
// Unparseable IDs sort last whatever the direction.
function cveCompare(a, b, sign = 1) {
  const pa = parseCve(a);
  const pb = parseCve(b);
  if (!pa || !pb) return (pb ? 1 : 0) - (pa ? 1 : 0);
  if (pa.year !== pb.year) return sign * (pa.year - pb.year);
  if (pa.num < pb.num) return -sign;
  if (pa.num > pb.num) return sign;
  return 0;
}

function parseCve(id) {
  const m = /^CVE-(\d{4})-(\d+)$/.exec(String(id ?? ''));
  if (!m) return null;
  return { year: Number(m[1]), num: BigInt(m[2]) };
}

// Rows without vendor and product sort last whatever the direction.
function vendorCompare(a, b, sign = 1) {
  const ka = a.vendor || a.product ? [a.vendor ?? '', a.product ?? ''] : null;
  const kb = b.vendor || b.product ? [b.vendor ?? '', b.product ?? ''] : null;
  if (!ka || !kb) return (kb ? 1 : 0) - (ka ? 1 : 0);
  if (ka[0] !== kb[0]) return sign * (ka[0] < kb[0] ? -1 : 1);
  if (ka[1] !== kb[1]) return sign * (ka[1] < kb[1] ? -1 : 1);
  return 0;
}

function numericCompare(get, sign) {
  return (a, b) => {
    const x = get(a);
    const y = get(b);
    if (x == null || y == null) return (x == null ? 1 : 0) - (y == null ? 1 : 0);
    return sign * Math.sign(x - y);
  };
}

function dateCompare(a, b, sign) {
  const ta = a == null ? NaN : Date.parse(a);
  const tb = b == null ? NaN : Date.parse(b);
  const aBad = Number.isNaN(ta);
  const bBad = Number.isNaN(tb);
  if (aBad || bBad) return (aBad ? 1 : 0) - (bBad ? 1 : 0);
  return sign * Math.sign(ta - tb);
}

/**
 * Filter rows for the table. priorities is an array (or Set) of group names;
 * empty, null or undefined means no group filter. text is matched case
 * insensitively against CVE ID, vendor and product; "_" counts as a space on
 * both sides so "log4j2" and "log_4j2" behave the same.
 */
export function filterResults(rows, { priorities, text } = {}) {
  const active =
    priorities instanceof Set
      ? priorities.size > 0
        ? priorities
        : null
      : Array.isArray(priorities) && priorities.length > 0
        ? new Set(priorities)
        : null;
  const q = normalize(text);
  return rows.filter((row) => {
    if (active && !active.has(row.priority)) return false;
    if (q) {
      const hay = normalize(
        [row.cve, row.vendor ?? '', row.product ?? ''].join(' ')
      );
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function normalize(value) {
  return String(value ?? '')
    .toLowerCase()
    .replaceAll('_', ' ')
    .trim();
}

function fixUnderscores(value) {
  return value == null ? '' : String(value).replaceAll('_', ' ');
}

export function sentenceCase(value) {
  if (!value) return '';
  const lower = String(value).toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

/**
 * What the vendor column shows: vendor and product from their own fields,
 * vendor in plain ink and product greyed. With neither, say why: the status
 * in sentence case, "Not found in NVD" when the lookup says not found, else
 * "Vendor not listed".
 */
export function vendorCell(row) {
  const vendor = fixUnderscores(row.vendor);
  const product = fixUnderscores(row.product);
  if (vendor || product) {
    const parts = [];
    if (vendor) parts.push({ text: vendor, sub: false });
    if (product) parts.push({ text: product, sub: true });
    return parts;
  }
  if (row.status === 'not found') return [{ text: 'Not found in NVD', sub: true }];
  if (row.status && row.status !== 'ok') return [{ text: sentenceCase(row.status), sub: true }];
  return [{ text: 'Vendor not listed', sub: true }];
}

const CSV_HEADER = [
  'Priority',
  'CVE',
  'Vendor',
  'Product',
  'CVSS score',
  'CVSS severity',
  'CVSS version',
  'EPSS',
  'EPSS percentile',
  'KEV added',
  'KEV due',
  'Ransomware use',
  'Status',
  'Reason',
];

/**
 * Rows to CSV text, RFC 4180: CRLF records, fields with a comma, quote, CR or
 * LF are quoted and quotes doubled. A text cell starting with = + - @ tab or
 * CR gets a leading apostrophe so spreadsheets do not run it as a formula;
 * numbers are left alone. Includes a header row.
 */
export function toCsv(rows) {
  const lines = [CSV_HEADER.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(
      [
        row.priority ?? '',
        row.cve ?? '',
        row.vendor ?? '',
        row.product ?? '',
        row.cvss ? row.cvss.score : '',
        row.cvss ? row.cvss.severity ?? '' : '',
        row.cvss ? row.cvss.version ?? '' : '',
        row.epss ? row.epss.score : '',
        row.epss ? row.epss.percentile ?? '' : '',
        row.kev ? row.kev.added ?? '' : '',
        row.kev ? row.kev.due ?? '' : '',
        row.kev ? (row.kev.ransomware ? 'yes' : 'no') : '',
        row.status ?? '',
        row.reason ?? '',
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return lines.join('\r\n') + '\r\n';
}

const INJECT_RE = /^[=+\-@\t\r]/;

function csvCell(value) {
  if (value == null || value === '') return '';
  let text;
  if (typeof value === 'number') {
    text = String(value);
  } else {
    text = String(value);
    if (INJECT_RE.test(text)) text = "'" + text;
  }
  if (/[",\r\n]/.test(text)) {
    return '"' + text.replaceAll('"', '""') + '"';
  }
  return text;
}

/**
 * Thousands separators, for counts on screen: 25001 becomes "25,001".
 */
export function fmtInt(n) {
  return new Intl.NumberFormat('en').format(n);
}

/**
 * A message from elsewhere, ready to end our own full stop: trailing stops and
 * spaces come off, so "bad." plus "." cannot become "bad..".
 */
export function finishSentence(text) {
  return String(text ?? '').replace(/[.\s]+$/, '');
}

/**
 * The direction a column sorts by on its first click: scores highest first,
 * due dates earliest first, everything else ascending. The next click reverses.
 */
export function firstDirection(column) {
  if (column === 'cvss' || column === 'epss') return 'desc';
  return 'asc';
}

/**
 * A list that may run to thousands of items: the first max entries, plus how
 * many were left out. The count stays exact.
 */
export function listWithMore(items, max = 10) {
  const shown = items.slice(0, max);
  return { shown, more: items.length - shown.length };
}

// Something that looks like a CVE ID but is broken: a short year, a short
// serial, spaces instead of hyphens, too many digits. Ordinary words that
// merely contain "CVE" are not reported.
const MALFORMED_RE = /CVE[-\s._/]*\d[-\s._/\d]*/gi;

const CVE_RE_FULL = /^CVE-\d{4}-\d{4,19}$/;

/**
 * The broken-looking CVE ids in one chunk of text. For a chunk that is not
 * the last, a candidate ending exactly at the chunk end may be cut by the
 * slice boundary and is held back; the caller re-finds it whole next time.
 */
export function malformedCandidates(text, { final = true } = {}) {
  const str = String(text ?? '');
  const pairs = [...str.matchAll(MALFORMED_RE)].map((m) => [m, m[0].trim().toUpperCase()]);
  if (!final && pairs.length > 0) {
    const [last] = pairs[pairs.length - 1];
    if (last.index + last[0].length === str.length) pairs.pop();
  }
  return pairs.map(([, candidate]) => candidate).filter((c) => c && !CVE_RE_FULL.test(c));
}

/**
 * The malformed candidates of one file chunk, plus the carry for the next
 * one: an id broken by a slice boundary is completed by the tail of what this
 * chunk saw, so it is still reported whole. Pass the previous carry back in.
 */
export function malformedInChunk(carry, chunkText, options = {}) {
  const combined = carry + chunkText;
  return {
    candidates: malformedCandidates(combined, options),
    carry: combined.slice(-DEFAULT_OVERLAP),
  };
}

/**
 * Position on the EPSS axis: 0 at the top (EPSS 1) and 1 at the bottom
 * (EPSS 0). The cube root gives the skewed low scores room between the 0.1%
 * and 1% gridlines.
 */
export function epssPosition(score) {
  return 1 - Math.cbrt(score);
}

/** The way back from the axis: the EPSS score at a position, 0 to 1. */
export function epssFromPosition(position) {
  return Math.pow(1 - position, 3);
}

/**
 * The broken-looking CVE ids in text, uppercase, unique, first-seen order.
 */
export function findMalformed(text) {
  const out = [];
  const seen = new Set();
  for (const candidate of malformedCandidates(text, { final: true })) {
    if (!seen.has(candidate)) {
      seen.add(candidate);
      out.push(candidate);
    }
  }
  return out;
}

/**
 * Pick a byte order mark from the first bytes of a file. PowerShell saves
 * text as UTF-16 often enough to matter. Returns the encoding and how many
 * leading bytes to skip (the mark itself).
 */
export function detectEncoding(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes ?? []);
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
    return { encoding: 'utf-8', offset: 3 };
  }
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) {
    return { encoding: 'utf-16le', offset: 2 };
  }
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) {
    return { encoding: 'utf-16be', offset: 2 };
  }
  return { encoding: 'utf-8', offset: 0 };
}

/**
 * Among points within maxDist pixels, the most urgent one first: P1+ before
 * the rest, then EPSS descending, then CVSS descending, then newest id.
 * points are {row, dist}; returns the row or null.
 */
export function mostUrgentWithin(points, maxDist) {
  const near = points.filter((p) => p.dist <= maxDist);
  if (near.length === 0) return null;
  near.sort((a, b) => {
    const r = rank(a.row) - rank(b.row);
    if (r) return r;
    const e = descendingMissing(epssScore(a.row), epssScore(b.row));
    if (e) return e;
    const c = descendingMissing(cvssScore(a.row), cvssScore(b.row));
    if (c) return c;
    return cveNewest(a.row.cve, b.row.cve);
  });
  return near[0].row;
}

function epssScore(row) {
  return row.epss ? row.epss.score : null;
}

function cvssScore(row) {
  return row.cvss ? row.cvss.score : null;
}

/**
 * Split ids into chunks of at most max. Above the limit of the call the ids
 * go as several messages and the answers are merged in order.
 */
export function chunk(ids, max) {
  if (!Number.isInteger(max) || max < 1) {
    throw new RangeError('chunk size must be a positive integer');
  }
  const out = [];
  for (let i = 0; i < ids.length; i += max) {
    out.push(ids.slice(i, i + max));
  }
  return out;
}

/**
 * Gate for the re-score requests: each change takes the next sequence number;
 * an answer may only be applied while its number is still the latest. A late
 * old answer is therefore ignored, and the UI aborts the older request itself.
 */
export function createScoreGate() {
  let latest = 0;
  return {
    begin() {
      latest += 1;
      return latest;
    },
    isCurrent(seq) {
      return seq === latest;
    },
  };
}
