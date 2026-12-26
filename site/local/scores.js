// scores.bin, format 2: every CVE of the snapshot as typed arrays, one row
// each, in the order of the id as TEXT ("CVE-2002-20002" before
// "CVE-2002-2001"), so a binary search compares the rebuilt id as text. The
// eight columns, the delta encoding, the flag bits (with bit 256 "awaiting
// analysis" and bit 512 "public exploit"), the exact EPSS and the ranking are
// exactly as tasks/data-40/format-2.md describes them. names.bin, weakness.bin
// and the scores share the columnar format and the format number 2. Nothing
// here invents a rule; the cases and the recorded library answers are the
// proof.

import { ERROR_CODES, fail } from './errors.js';
import {
  prioritize,
  severityOf,
  limitsOf,
  PRIORITY_BY_CODE,
  CODE_BY_PRIORITY,
  VERSION_BY_CODE,
} from './rules.js';

const FORMAT = 2;
const MAX_ROWS = 0x7fffffff; // both the year and the number are below 2^31

// The "none" values of format 2.
const NO_EPSS = 0xffffffff; // epss100000: no EPSS score
const NO_PERCENTILE = 0xffff; // percentile10000: no percentile
const NO_NAME = 0xffffffff; // names.bin: neither vendor nor product known

// The flag bits of scores.bin. Bit 256 is the format-2 "awaiting analysis"
// and bit 512 the "public exploit" of task 69; old files never hold it. It
// stands with every other bit and changes no priority, no order, no count.
export const FLAGS = Object.freeze({
  KEV: 1,
  AUTOMATABLE: 2,
  IMPACT_TOTAL: 4,
  NETWORK: 8,
  EST_AUTOMATABLE: 16,
  EST_IMPACT: 32,
  REJECTED: 64,
  NO_SCORE: 128,
  AWAITING: 256,
  EXPLOIT: 512,
});

// The id the contract accepts, the same shape site/logic.js reads out of text.
// The one definition: lookup.js and details.js import it from here.
export const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

function badFile(message) {
  fail(ERROR_CODES.VALIDATION, message);
}

// A typed array view of one column, copied into an aligned buffer when the
// file holds it unaligned (a wrong file must give an error, not a crash).
function columnView(bytes, offset, length, type, width) {
  if (offset % width === 0) {
    return new type(bytes.buffer, bytes.byteOffset + offset, length / width);
  }
  const copy = bytes.slice(offset, offset + length);
  return new type(copy.buffer, copy.byteOffset, length / width);
}

/**
 * The columnar format, checked before anything is read: the format number 2,
 * the row count, the header size, every column offset and length inside the
 * file, every column holding exactly one value per row, and the columns
 * standing one after another from the header on. Returns the views by name.
 */
function readColumnar(bytes, columnSpec, maxRows) {
  if (!(bytes instanceof Uint8Array)) badFile('The file is not readable.');
  if (bytes.byteLength < 12) badFile('The file is too short to hold a header.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const format = view.getUint32(0, true);
  if (format !== FORMAT) {
    badFile('The file is format ' + format + '; the page reads format 2.');
  }
  const count = view.getUint32(4, true);
  const headerSize = view.getUint32(8, true);
  if (headerSize !== 12 + 8 * columnSpec.length) {
    badFile('The header does not match its columns.');
  }
  if (bytes.byteLength < headerSize) badFile('The file is too short to hold its columns.');
  if (count > maxRows) badFile('The file claims more rows than the page reads.');
  const spans = [];
  for (let i = 0; i < columnSpec.length; i++) {
    const { width, type } = columnSpec[i];
    const offset = view.getUint32(12 + i * 8, true);
    const length = view.getUint32(12 + i * 8 + 4, true);
    if (offset < headerSize) badFile('A column starts before the header ends.');
    if (offset + length > bytes.byteLength) badFile('A column runs past the end of the file.');
    if (length % width !== 0) badFile('A column does not hold whole values.');
    if (length / width !== count) badFile('A column does not hold one value per row.');
    spans.push({ offset, length, width, type });
  }
  // The columns stand one after another from the header on.
  const order = spans.map((span) => ({ ...span })).sort((a, b) => a.offset - b.offset);
  let at = headerSize;
  for (const span of order) {
    if (span.offset !== at) badFile('The columns do not stand one after another.');
    at += span.length;
  }
  const out = {};
  for (let i = 0; i < columnSpec.length; i++) {
    out[columnSpec[i].name] = columnView(
      bytes,
      spans[i].offset,
      spans[i].length,
      spans[i].type,
      spans[i].width
    );
  }
  return { count, columns: out };
}

const SCORE_COLUMNS = [
  { name: 'yearDelta', type: Int32Array, width: 4 },
  { name: 'numberDelta', type: Int32Array, width: 4 },
  { name: 'priority', type: Uint8Array, width: 1 },
  { name: 'cvss10', type: Uint16Array, width: 2 },
  { name: 'cvssVersion', type: Uint8Array, width: 1 },
  { name: 'epss100000', type: Uint32Array, width: 4 },
  { name: 'percentile10000', type: Uint16Array, width: 2 },
  { name: 'flags', type: Uint16Array, width: 2 },
];

/**
 * parseScores(bytes) gives the table: the typed arrays as they stand, plus
 * the absolute year and number of every row (the deltas are differences from
 * the row before) and the id of any row. Every row is checked while the
 * deltas are walked: a priority code, a CVSS version code or an id that the
 * page does not read is an error, never a wrong priority.
 */
export function parseScores(bytes) {
  const { count, columns } = readColumnar(bytes, SCORE_COLUMNS, MAX_ROWS);
  const years = new Int32Array(count);
  const numbers = new Int32Array(count);
  let year = 0;
  let number = 0;
  let prevId = null;
  for (let i = 0; i < count; i++) {
    year += columns.yearDelta[i];
    number += columns.numberDelta[i];
    if (year < 0 || year >= 0x80000000 || number < 0 || number >= 0x80000000) {
      badFile('The file holds a row whose id does not fit the format.');
    }
    const code = columns.priority[i];
    if (!Object.prototype.hasOwnProperty.call(PRIORITY_BY_CODE, code)) {
      badFile('The file holds a priority the page does not read.');
    }
    const version = columns.cvssVersion[i];
    if (!Object.prototype.hasOwnProperty.call(VERSION_BY_CODE, version)) {
      badFile('The file holds a CVSS version the page does not read.');
    }
    years[i] = year;
    numbers[i] = number;
    const id = idAt(year, number);
    // The rows stand in ascending id order (as text), so a lookup can search.
    if (prevId !== null && !(prevId < id)) {
      badFile('The rows are not in ascending CVE id order.');
    }
    prevId = id;
  }
  return new ScoreTable(count, columns, years, numbers);
}

/** The id of one row, rebuilt from the year and the number. */
export function idAt(year, number) {
  const text = number >= 10000 ? String(number) : String(number).padStart(4, '0');
  return 'CVE-' + String(year).padStart(4, '0') + '-' + text;
}

/**
 * parseWeakness(bytes) gives the CWE number of every CVE as one Uint32Array,
 * 0 when the CVE names none. The rows are in the same order as scores.bin.
 */
export function parseWeakness(bytes) {
  const { count, columns } = readColumnar(
    bytes,
    [{ name: 'weakness', type: Uint32Array, width: 4 }],
    MAX_ROWS
  );
  return columns.weakness;
}

/**
 * parseNamesText(text) gives the vendor and product of every different pair
 * of names.txt, one {vendor, product} per line, in order. An empty side means
 * null. names.txt is "vendor<TAB>product", sorted, no header.
 */
export function parseNamesText(text) {
  const lines = [];
  for (const line of String(text).split('\n')) {
    if (line === '') continue; // the trailing line end, not a pair
    const tab = line.indexOf('\t');
    const vendor = (tab === -1 ? line : line.slice(0, tab)) || null;
    const product = (tab === -1 ? '' : line.slice(tab + 1)) || null;
    lines.push({ vendor, product });
  }
  return lines;
}

/**
 * The vendor and product of every row of scores.bin: names.bin holds one
 * uint32 per row, the line number in names.txt, or NO_NAME for "neither is
 * known". of(rowIndex) gives {vendor, product}, both null when unknown.
 */
export class NameTable {
  constructor(lines, index) {
    this.lines = lines;
    this.index = index;
  }

  of(rowIndex) {
    if (!Number.isInteger(rowIndex) || rowIndex < 0 || rowIndex >= this.index.length) {
      return { vendor: null, product: null };
    }
    const line = this.index[rowIndex];
    if (line === NO_NAME || line >= this.lines.length) return { vendor: null, product: null };
    return this.lines[line];
  }
}

/** parseNames(bytes, lines) gives the NameTable: names.bin plus names.txt. */
export function parseNames(bytes, lines) {
  const { count, columns } = readColumnar(
    bytes,
    [{ name: 'name', type: Uint32Array, width: 4 }],
    MAX_ROWS
  );
  return new NameTable(lines || [], columns.name);
}

export class ScoreTable {
  constructor(count, columns, years, numbers) {
    this.count = count;
    this.columns = columns;
    this.years = years;
    this.numbers = numbers;
  }

  /** The id of the row at an index, or null outside the table. */
  idAt(index) {
    if (!Number.isInteger(index) || index < 0 || index >= this.count) return null;
    return idAt(this.years[index], this.numbers[index]);
  }

  /**
   * One row, decoded: the id, the priority at the file's thresholds, the
   * selected CVSS (null with its version code 0), the exact EPSS and its
   * percentile (null at their "none" values), the flag bits and the status
   * the description gives: rejected (bit 64), else awaiting analysis (bit
   * 256), else ok.
   */
  rowAt(index) {
    if (!Number.isInteger(index) || index < 0 || index >= this.count) return null;
    const c = this.columns;
    const flags = c.flags[index];
    const cvssVersion = c.cvssVersion[index];
    const epss100000 = c.epss100000[index];
    const percentile10000 = c.percentile10000[index];
    const code = c.priority[index];
    return {
      index,
      cve: idAt(this.years[index], this.numbers[index]),
      year: this.years[index],
      number: this.numbers[index],
      priorityCode: code,
      priority: PRIORITY_BY_CODE[code],
      cvss10: c.cvss10[index],
      cvssVersion,
      cvss:
        cvssVersion === 0
          ? null
          : { score: c.cvss10[index] / 10, version: VERSION_BY_CODE[cvssVersion] },
      epss100000,
      epss: epss100000 === NO_EPSS ? null : epss100000 / 100000,
      percentile10000,
      percentile: percentile10000 === NO_PERCENTILE ? null : percentile10000 / 10000,
      flags,
      kev: !!(flags & FLAGS.KEV),
      automatable: !!(flags & FLAGS.AUTOMATABLE),
      impactTotal: !!(flags & FLAGS.IMPACT_TOTAL),
      network: !!(flags & FLAGS.NETWORK),
      estimatedAutomatable: !!(flags & FLAGS.EST_AUTOMATABLE),
      estimatedImpact: !!(flags & FLAGS.EST_IMPACT),
      rejected: !!(flags & FLAGS.REJECTED),
      noScore: !!(flags & FLAGS.NO_SCORE),
      awaiting: !!(flags & FLAGS.AWAITING),
      // the "public exploit" bit (task 69): a fact beside the priority, never
      // a rule; old files never hold the bit, so it is false there
      exploit: !!(flags & FLAGS.EXPLOIT),
      status: flags & FLAGS.REJECTED ? 'rejected' : flags & FLAGS.AWAITING ? 'awaiting analysis' : 'ok',
    };
  }

  /**
   * The row of one CVE id, or null. The lookup is a binary search: the rows
   * stand in ascending id order. A wrongly written id is null, never an
   * answer for another row.
   */
  findById(id) {
    if (typeof id !== 'string' || !CVE_ID_RE.test(id)) return null;
    let lo = 0;
    let hi = this.count - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const midId = idAt(this.years[mid], this.numbers[mid]);
      if (midId === id) return this.rowAt(mid);
      if (midId < id) lo = mid + 1;
      else hi = mid - 1;
    }
    return null;
  }

  /**
   * The inputs of one row for the priority rules: kev is the KEV bit,
   * attacked is always false in the export, cvss is cvss10 / 10 or null,
   * epss is epss100000 / 100000 or null at 0xFFFFFFFF.
   */
  inputsOf(row) {
    return {
      kev: row.kev,
      attacked: false,
      cvss: row.cvss ? row.cvss.score : null,
      epss: row.epss,
    };
  }

  /**
   * A whole list in rank order, as a function of its own: priority code
   * ascending, then inside P2 the leading ones first (task 78), then
   * likelihood by epss100000 (0xFFFFFFFF last, then descending), then id
   * ascending. The page sorts a /score answer itself; this is for the lists
   * that come ranked. rows are decoded rows (rowAt); the sort never mutates
   * the input.
   */
  rankRows(rows, thresholds = null) {
    const limits = thresholds
      ? { cvss: thresholds.cvss_threshold, epss: thresholds.epss_threshold }
      : null;
    const keyed = rows.map((row) => {
      let code = row.priorityCode;
      if (limits) {
        // With other thresholds the page works the priority out itself from
        // the row's inputs.
        const inputs = this.inputsOf(row);
        const named = prioritize(
          inputs.kev,
          inputs.attacked,
          inputs.cvss,
          inputs.epss,
          limits.cvss,
          limits.epss
        );
        code = CODE_BY_PRIORITY[named.priority];
      }
      const noEpss = row.epss100000 === NO_EPSS;
      return {
        row,
        code,
        noEpss: noEpss ? 1 : 0,
        epss: noEpss ? 0 : row.epss100000,
        leads: leadsRow(row, code),
      };
    });
    keyed.sort((a, b) => {
      if (a.code !== b.code) return a.code - b.code;
      // Inside P2 the leading ones come first (task 78), then the order as
      // it was: likelihood, then id.
      const lead = (b.leads ? 1 : 0) - (a.leads ? 1 : 0);
      if (lead) return lead;
      if (a.noEpss !== b.noEpss) return a.noEpss - b.noEpss;
      if (a.epss !== b.epss) return b.epss - a.epss;
      return a.row.cve < b.row.cve ? -1 : a.row.cve > b.row.cve ? 1 : 0;
    });
    return keyed.map((k) => k.row);
  }
}

/**
 * The order inside P2 (task 78), the same rule as leadsP2 in site/logic.js,
 * on a decoded row of the score table: the code is the priority of the
 * request's limits (the row's own when there are none), and the row holds the
 * two CISA answers as facts of task 69 carry them: automatable, impactTotal,
 * and neither estimatedAutomatable nor estimatedImpact. Pure.
 */
export function leadsRow(row, code) {
  if (!row || code !== CODE_BY_PRIORITY.P2) return false;
  return !!row.automatable && !!row.impactTotal && !row.estimatedAutomatable && !row.estimatedImpact;
}

/**
 * normalizeIds(ids) trims, uppercases and deduplicates the asked-for ids,
 * keeping the order of the first ask, and cuts wrongly written ones to the
 * 64 characters the contract allows. Wrongly written texts are trimmed and
 * uppercased too, as the library does ("nonsense" becomes "NONSENSE"). Gives
 * {valid, invalid}: the valid ids in ask order without duplicates, and the
 * invalid texts, also without duplicates.
 */
export function normalizeIds(ids) {
  if (!Array.isArray(ids)) badFile('A list of CVEs must be a list.');
  const valid = [];
  const invalid = [];
  const seenValid = new Set();
  const seenInvalid = new Set();
  const keepInvalid = (text) => {
    if (!seenInvalid.has(text)) {
      seenInvalid.add(text);
      invalid.push(text);
    }
  };
  for (const raw of ids) {
    if (typeof raw !== 'string') {
      keepInvalid(String(raw ?? '').trim().toUpperCase().slice(0, 64));
      continue;
    }
    const asked = raw.trim().toUpperCase();
    if (CVE_ID_RE.test(asked)) {
      if (!seenValid.has(asked)) {
        seenValid.add(asked);
        valid.push(asked);
      }
    } else {
      keepInvalid(asked.slice(0, 64));
    }
  }
  return { valid, invalid };
}

/** The default thresholds: the files always hold them, whatever the settings. */
const DEFAULT_THRESHOLDS = Object.freeze({ cvss_threshold: 6.0, epss_threshold: 0.2 });

// The summary a score answer starts from; the one shape scoreList answers
// with, and site/local.js merges its chunks into.
export const EMPTY_SUMMARY = Object.freeze({
  submitted: 0,
  'P1+': 0,
  P1: 0,
  P2: 0,
  P3: 0,
  P4: 0,
  Unscored: 0,
});

/**
 * The CISA facts of one row, from its flag bits and the CWE of weakness.bin.
 * null for a rejected CVE (the caller gives that), and weakness is null when
 * the weakness file was not read or the CVE names none. The last key, exploit
 * (task 69), is true when the public-exploit bit stands and null when it does
 * not: never false, and never a rule. estimated never names it.
 * The detail of one CVE reads the same shape from here (details.js).
 */
export function factsOf(row, weakness) {
  const estimated = [];
  if (row.estimatedAutomatable) estimated.push('automatable');
  if (row.estimatedImpact) estimated.push('impact');
  const cwe = weakness && Number.isInteger(row.index) ? weakness[row.index] : 0;
  return {
    kev: row.kev,
    automatable: row.automatable,
    impact: row.impactTotal ? 'total' : 'partial',
    estimated,
    network: row.network,
    weakness: cwe ? 'CWE-' + cwe : null,
    exploit: row.exploit ? true : null,
  };
}

/** The Result of one found row, in the form POST /score gives it. */
function resultOf(row, { names, kev, weakness, facts, limits }) {
  const inputs = {
    kev: row.kev,
    attacked: false,
    cvss: row.cvss ? row.cvss.score : null,
    epss: row.epss,
  };
  const named = prioritize(
    inputs.kev,
    inputs.attacked,
    inputs.cvss,
    inputs.epss,
    limits.cvss_threshold,
    limits.epss_threshold
  );
  // A rejected CVE keeps no vendor and product, as the library answers it.
  const pair = row.rejected ? { vendor: null, product: null } : names ? names.of(row.index) : { vendor: null, product: null };
  const result = {
    cve: row.cve,
    priority: named.priority,
    reason: named.reason,
    status: row.status,
    cvss: row.cvss
      ? {
          score: row.cvss.score,
          version: row.cvss.version,
          severity: severityOf(row.cvss.score, row.cvss.version),
          vector: null,
          source: null,
        }
      : null,
    epss: row.epss == null ? null : { score: row.epss, percentile: row.percentile },
    kev: kev ? kev[row.cve] || null : null,
    vendor: pair.vendor,
    product: pair.product,
    published: null,
  };
  if (facts) result.facts = row.rejected ? null : factsOf(row, weakness);
  return result;
}

/** The Result of an id the snapshot does not know, word for word as the library gives it. */
function unknownResult(id, facts) {
  const result = {
    cve: id,
    priority: 'Unscored',
    reason: 'CVSS and EPSS score missing',
    status: 'not found',
    cvss: null,
    epss: null,
    kev: null,
    vendor: null,
    product: null,
    published: null,
  };
  if (facts) result.facts = null;
  return result;
}

/**
 * The answer meta of one list or lookup: what the index says of the build and
 * the EPSS date, the thresholds the answer worked with, and the CVSS version
 * the files hold (3 when the index does not say).
 */
export function metaOf(index, limits) {
  return {
    built_at: index && index.built_at != null ? index.built_at : null,
    epss_date: index && index.epss_date != null ? index.epss_date : null,
    cvss_threshold: limits.cvss_threshold,
    epss_threshold: limits.epss_threshold,
    cvss_version:
      index && index.defaults && typeof index.defaults.cvss_version === 'number'
        ? index.defaults.cvss_version
        : 3,
  };
}

/**
 * scoreList(table, ids, options) answers for every CVE that was asked for, in
 * the exact form of POST /score: {meta, summary, invalid, results}.
 *
 * options: {names, kev, weakness, facts, thresholds, maxCves, index}.
 * - names: a NameTable (vendor and product); without it both are null.
 * - kev: the map of kev.json (id to the KEV entry); without it kev is null.
 * - weakness: the Uint32Array of weakness.bin, for the facts; without it the
 *   facts carry weakness null.
 * - facts: true adds the facts of every row, null for rejected and unknown.
 * - thresholds: {cvss_threshold, epss_threshold} used; without it the file's
 *   own defaults stand (6.0 and 0.2).
 * - maxCves: the list limit; over it throws too_many_cves.
 * - index: the loaded index.json, for meta.
 *
 * results has exactly one entry per different valid id, in REQUEST order;
 * the page sorts it itself. Wrongly written texts are only in invalid. Every
 * row the file does not know gets the library's unknown Result: Unscored,
 * "CVSS and EPSS score missing", "not found", everything else null. summary
 * counts the results; summary.submitted is their number.
 */
export function scoreList(table, ids, options = {}) {
  if (!(table instanceof ScoreTable)) badFile('The CVE table is not readable.');
  const {
    names = null,
    kev = null,
    weakness = null,
    facts = false,
    thresholds = null,
    maxCves = null,
    index = null,
  } = options;
  const { valid, invalid } = normalizeIds(ids);
  if (maxCves != null) {
    if (!Number.isSafeInteger(maxCves) || maxCves <= 0) badFile('The list limit is wrong.');
    if (ids.length > maxCves) {
      fail(ERROR_CODES.TOO_MANY_CVES, 'That is more CVEs than one answer may name.');
    }
  }
  const limits = limitsOf(thresholds, DEFAULT_THRESHOLDS);
  const meta = metaOf(index, limits);
  const results = [];
  const summary = { ...EMPTY_SUMMARY };
  const context = { names, kev, weakness, facts, limits };
  for (const id of valid) {
    const row = table.findById(id);
    const result = row === null ? unknownResult(id, facts) : resultOf(row, context);
    results.push(result);
    if (Object.prototype.hasOwnProperty.call(summary, result.priority)) {
      summary[result.priority] += 1;
    }
  }
  summary.submitted = results.length;
  return { meta, summary, invalid, results };
}
