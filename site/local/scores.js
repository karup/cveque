// scores.bin: every CVE of the snapshot as typed arrays, one row each, in
// ascending CVE id order (the order the ids read in, text order: the real
// export holds "CVE-2002-20002" before "CVE-2002-2001", so a binary search
// compares the rebuilt id as text). The seven columns, their widths, the
// delta encoding, the flag bits and the ranking are exactly as
// tasks/data-40/data-files.md describes them. Weakness.bin is the same
// columnar format with one uint32 column; a ranking page does not need it,
// but the reader is here and checked like the rest.

import { LocalError, ERROR_CODES } from './errors.js';
import { prioritize, PRIORITY_BY_CODE, CODE_BY_PRIORITY, VERSION_BY_CODE } from './rules.js';

const FORMAT = 1;
const MAX_ROWS = 0x7fffffff; // both the year and the number are below 2^31

// The flag bits of scores.bin.
export const FLAGS = Object.freeze({
  KEV: 1,
  AUTOMATABLE: 2,
  IMPACT_TOTAL: 4,
  NETWORK: 8,
  EST_AUTOMATABLE: 16,
  EST_IMPACT: 32,
  REJECTED: 64,
  NO_SCORE: 128,
});

// The id the contract accepts, the same shape site/logic.js reads out of text.
const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

function fail(code, message) {
  throw new LocalError(code, message);
}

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
 * The columnar format, checked before anything is read: the format number,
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
    badFile('The file is format ' + format + '; the page reads format 1.');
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
    out[columnSpec[i].name] = columnView(bytes, spans[i].offset, spans[i].length, spans[i].type, spans[i].width);
  }
  return { count, columns: out };
}

const SCORE_COLUMNS = [
  { name: 'yearDelta', type: Int32Array, width: 4 },
  { name: 'numberDelta', type: Int32Array, width: 4 },
  { name: 'priority', type: Uint8Array, width: 1 },
  { name: 'cvss10', type: Uint16Array, width: 2 },
  { name: 'cvssVersion', type: Uint8Array, width: 1 },
  { name: 'epss10000', type: Uint16Array, width: 2 },
  { name: 'flags', type: Uint8Array, width: 1 },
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
    // The rows stand in ascending CVE id order, so a lookup can search.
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
  const { count, columns } = readColumnar(bytes, [{ name: 'weakness', type: Uint32Array, width: 4 }], MAX_ROWS);
  return columns.weakness;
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
   * selected CVSS (null with its version code 0), the EPSS (null at 0xFFFF),
   * the flag bits and the status the description gives ("rejected" at the
   * rejected bit, "ok" otherwise).
   */
  rowAt(index) {
    if (!Number.isInteger(index) || index < 0 || index >= this.count) return null;
    const c = this.columns;
    const flags = c.flags[index];
    const cvssVersion = c.cvssVersion[index];
    const epss10000 = c.epss10000[index];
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
      cvss: cvssVersion === 0 ? null : { score: c.cvss10[index] / 10, version: VERSION_BY_CODE[cvssVersion] },
      epss10000,
      epss: epss10000 === 0xffff ? null : epss10000 / 10000,
      flags,
      kev: !!(flags & FLAGS.KEV),
      automatable: !!(flags & FLAGS.AUTOMATABLE),
      impactTotal: !!(flags & FLAGS.IMPACT_TOTAL),
      network: !!(flags & FLAGS.NETWORK),
      estimatedAutomatable: !!(flags & FLAGS.EST_AUTOMATABLE),
      estimatedImpact: !!(flags & FLAGS.EST_IMPACT),
      rejected: !!(flags & FLAGS.REJECTED),
      noScore: !!(flags & FLAGS.NO_SCORE),
      status: flags & FLAGS.REJECTED ? 'rejected' : 'ok',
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
   * epss is epss10000 / 10000 or null at 0xFFFF.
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
   * A whole list, in the order the description gives: priority code
   * ascending, then EPSS (0xFFFF last, then descending), then id ascending.
   * rows are decoded rows (rowAt); the sort never mutates the input.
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
      return {
        row,
        code,
        noEpss: row.epss10000 === 0xffff ? 1 : 0,
        epss: row.epss10000 === 0xffff ? 0 : row.epss10000,
      };
    });
    keyed.sort((a, b) => {
      if (a.code !== b.code) return a.code - b.code;
      if (a.noEpss !== b.noEpss) return a.noEpss - b.noEpss;
      if (a.epss !== b.epss) return b.epss - a.epss;
      return a.row.cve < b.row.cve ? -1 : a.row.cve > b.row.cve ? 1 : 0;
    });
    return keyed.map((k) => k.row);
  }
}

/**
 * normalizeIds(ids) trims, uppercases and deduplicates the asked-for ids,
 * keeping the order of the first ask, and cuts wrongly written ones to the
 * 64 characters the contract allows. Gives {valid, invalid}: the valid ids in
 * ask order without duplicates, and the invalid texts as they came (cut),
 * also without duplicates.
 */
export function normalizeIds(ids) {
  if (!Array.isArray(ids)) badFile('A list of CVEs must be a list.');
  const valid = [];
  const invalid = [];
  const seenValid = new Set();
  const seenInvalid = new Set();
  for (const raw of ids) {
    if (typeof raw !== 'string') {
      const text = String(raw ?? '').slice(0, 64);
      if (!seenInvalid.has(text)) {
        seenInvalid.add(text);
        invalid.push(text);
      }
      continue;
    }
    const id = raw.trim().toUpperCase();
    if (CVE_ID_RE.test(id)) {
      if (!seenValid.has(id)) {
        seenValid.add(id);
        valid.push(id);
      }
    } else {
      const text = raw.slice(0, 64);
      if (!seenInvalid.has(text)) {
        seenInvalid.add(text);
        invalid.push(text);
      }
    }
  }
  return { valid, invalid };
}

const EMPTY_SUMMARY = Object.freeze({
  submitted: 0,
  'P1+': 0,
  P1: 0,
  P2: 0,
  P3: 0,
  P4: 0,
  Unscored: 0,
});

/** The default thresholds: the files always hold them, whatever the settings. */
const DEFAULT_THRESHOLDS = Object.freeze({ cvss_threshold: 6.0, epss_threshold: 0.2 });

/**
 * scoreList(table, ids, options) answers for every CVE that was asked for:
 * one row each, also the unknown, the rejected and the wrongly written ones,
 * with the status the description gives ("rejected" at the rejected bit,
 * "not found" for the rest the file does not know, "ok" otherwise).
 * options: {thresholds, maxCves}. thresholds is {cvss_threshold,
 * epss_threshold}; without it the file's own defaults stand (6.0 and 0.2),
 * so a caller with the index should pass index.defaults.
 *
 * The found rows stand in the order the description gives (priority code,
 * EPSS, id); the rows the file does not know follow in ask order, and so do
 * the wrongly written ones. summary counts every row returned; invalid lists
 * the wrongly written texts, cut to 64 characters, as the contract does.
 */
export function scoreList(table, ids, { thresholds = null, maxCves = null } = {}) {
  if (!(table instanceof ScoreTable)) badFile('The CVE table is not readable.');
  const { valid, invalid } = normalizeIds(ids);
  if (maxCves != null) {
    if (!Number.isSafeInteger(maxCves) || maxCves <= 0) badFile('The list limit is wrong.');
    if (ids.length > maxCves) {
      fail(ERROR_CODES.TOO_MANY_CVES, 'That is more CVEs than one answer may name.');
    }
  }
  let limits = DEFAULT_THRESHOLDS;
  if (thresholds) {
    const cvss = thresholds.cvss_threshold;
    const epss = thresholds.epss_threshold;
    if (typeof cvss !== 'number' || !Number.isFinite(cvss) || typeof epss !== 'number' || !Number.isFinite(epss)) {
      badFile('The thresholds are wrong.');
    }
    limits = { cvss_threshold: cvss, epss_threshold: epss };
  }
  const found = [];
  const unknown = [];
  for (const id of valid) {
    const row = table.findById(id);
    if (row === null) unknown.push(id);
    else found.push(row);
  }
  const ranked = table.rankRows(found, limits);
  const results = [];
  const summary = { ...EMPTY_SUMMARY };
  const count = (priority) => {
    if (Object.prototype.hasOwnProperty.call(summary, priority)) summary[priority] += 1;
  };
  for (const row of ranked) {
    const inputs = table.inputsOf(row);
    const named = prioritize(
      inputs.kev,
      inputs.attacked,
      inputs.cvss,
      inputs.epss,
      limits.cvss_threshold,
      limits.epss_threshold
    );
    results.push({
      cve: row.cve,
      priority: named.priority,
      reason: named.reason,
      status: row.status,
      cvss: row.cvss,
      epss: row.epss == null ? null : { score: row.epss },
      kev: row.kev,
    });
    count(named.priority);
  }
  for (const id of unknown) {
    results.push({
      cve: id,
      priority: 'Unscored',
      reason: 'Not in the local snapshot.',
      status: 'not found',
      cvss: null,
      epss: null,
      kev: false,
    });
    count('Unscored');
  }
  for (const text of invalid) {
    results.push({
      cve: text,
      priority: 'Unscored',
      reason: 'Not a CVE id.',
      status: 'not found',
      cvss: null,
      epss: null,
      kev: false,
    });
    count('Unscored');
  }
  summary.submitted = results.length;
  return { results, invalid, summary };
}
