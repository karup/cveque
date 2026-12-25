// At which candidate versions does a CVE stay open? The answer is the one of
// judge() in versions.js at every candidate for every row; this file only
// avoids asking when the order of the versions already says "no" or "yes".
// The Linux kernel has about a thousand candidates and six thousand CVEs, so
// asking every time takes seconds.
//
// A version is plain when all its tokens are whole numbers without leading
// zeros. Plain versions have one full order, and there the text rule "is only
// the beginning of" and the order agree. For a plain range the open
// candidates are one stretch, found by halving. The candidates where a rule
// may say something else (equal to a limit, only its beginning, or in another
// numbering with it) and everything that is not plain are judged one by one.
//
// Below openAt, the update advice of the library (service.py, task 57 and the
// review rules of task 63): the candidates, the difference-array count of the
// repairs, the re-judged search for the best, the walk up the version line and
// the leave-the-line step, ported function by function.

import {
  compareVersions,
  isBeginning,
  judge,
  better,
  morePreciseListed,
  tokenize,
  otherNumbering,
  foreignNumbering,
  inVersionLine,
  sameWalkLine,
} from './versions.js';

const PLAIN_TOKEN = /^(?:0|[1-9][0-9]{0,14})$/;

function isPlain(text) {
  const tokens = tokenize(text);
  return tokens.length > 0 && tokens.every((t) => PLAIN_TOKEN.test(t));
}

const clean = (value) => (typeof value === 'string' ? value.trim() : '');

/**
 * openAt(candidates, rowsPerCve) gives, for every candidate, how many CVEs
 * are not repaired there: at least one row does not say "no".
 * candidates: [{text, laterThan}]; rowsPerCve: per CVE its [{row, exacts}].
 */
export function openAt(candidates, rowsPerCve) {
  const n = candidates.length;
  const plain = [];
  const odd = [];
  candidates.forEach((cand, at) => (isPlain(cand.text) ? plain : odd).push(at));
  plain.sort((a, b) => compareVersions(candidates[a].text, candidates[b].text));
  // plain candidates by their numbers, to find the beginnings of a limit
  const byTokens = new Map();
  for (const at of plain) {
    const key = tokenize(candidates[at].text).join('.');
    if (!byTokens.has(key)) byTokens.set(key, []);
    byTokens.get(key).push(at);
  }

  // the first place in plain whose version is at or above (or above) text
  function firstPlace(text, above) {
    let lo = 0;
    let hi = plain.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const c = compareVersions(candidates[plain[mid]].text, text);
      if (above ? c > 0 : c >= 0) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  }

  function beginningsOf(text) {
    const tokens = tokenize(text);
    const out = [];
    for (let k = 1; k < tokens.length; k++) out.push(...(byTokens.get(tokens.slice(0, k).join('.')) || []));
    return out;
  }

  function maskOf(row, exacts) {
    const mask = new Uint8Array(n);
    const ask = (at) => {
      const cand = candidates[at];
      mask[at] = judge(row, cand.text, exacts, cand.laterThan).verdict === 'no' ? 0 : 1;
    };
    const start = clean(row.start);
    const end = clean(row.end);
    const field = clean(row.version);
    const limits = start || end ? [start, end].filter((t) => t !== '') : [field];
    if (!limits.every(isPlain)) {
      for (let at = 0; at < n; at++) ask(at);
      return mask;
    }
    for (const at of odd) ask(at);
    if (start || end) {
      const from = start ? firstPlace(start, false) : 0;
      const to = end ? firstPlace(end, true) : plain.length;
      for (let i = from; i < to; i++) mask[plain[i]] = 1;
    } else {
      // an exact version: itself and what is more precise than it
      for (let i = firstPlace(field, true); i < plain.length; i++) {
        if (!isBeginning(field, candidates[plain[i]].text)) break;
        ask(plain[i]);
      }
    }
    for (const limit of limits) {
      const to = firstPlace(limit, true);
      for (let i = firstPlace(limit, false); i < to; i++) ask(plain[i]);
      for (const at of beginningsOf(limit)) ask(at);
      // A candidate in another numbering than this limit is no "no" any more
      // (judge keeps it a maybe), and the stretch and the shortcuts above do
      // not know that rule, so those candidates are judged one by one too.
      for (const at of plain) {
        if (otherNumbering(candidates[at].text, limit)) ask(at);
      }
    }
    return mask;
  }

  // many rows name the same range or the same version
  const masks = new Map();
  function maskFor({ row, exacts }) {
    const range = clean(row.start) || clean(row.end);
    const key = range
      ? JSON.stringify([clean(row.start), !!row.start_incl, clean(row.end), !!row.end_incl])
      : JSON.stringify([clean(row.version), morePreciseListed(exacts, clean(row.version))]);
    let mask = masks.get(key);
    if (!mask) masks.set(key, (mask = maskOf(row, exacts)));
    return mask;
  }

  const open = new Uint32Array(n);
  const here = new Uint8Array(n);
  for (const rows of rowsPerCve) {
    if (rows.length === 1) {
      const mask = maskFor(rows[0]);
      for (let at = 0; at < n; at++) open[at] += mask[at];
      continue;
    }
    here.fill(0);
    for (const mask of new Set(rows.map(maskFor))) {
      for (let at = 0; at < n; at++) here[at] |= mask[at];
    }
    for (let at = 0; at < n; at++) open[at] += here[at];
  }
  return open;
}

// ---------------------------------------------------------------------------
// The update advice of the library (service.py), ported function by function.
//
// The candidates of one system are the ends of the rows of its affected CVEs
// above the system's version; the count of the repairs at every candidate is
// a difference array over the stretches where a row is not "no" (an estimate,
// never below the truth); the search judges the candidates again, row by row,
// in order of the estimate and stops when the estimate cannot win any more;
// the walk moves the answer up its version line while the data allows; the
// leave-the-line step moves it off the line when the advice is attacked there
// and a scorer is there. Every function keeps the shape of the library, down
// to the order of the lists.
// ---------------------------------------------------------------------------

// A stored text field trimmed, or null when it names nothing (the library's
// versions._text).
function textOf(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  return text === '' ? null : text;
}

// The exact versions a CVE's rows name: the version text of every row that
// carries no range (service.py, _exact_versions).
function exactVersions(rows) {
  const out = new Set();
  for (const row of rows) {
    if (textOf(row.start) !== null) continue;
    if (textOf(row.end) !== null) continue;
    const field = textOf(row.version);
    if (field !== null) out.add(field);
  }
  return out;
}

/**
 * versionOrder(a, b) orders two candidate versions semantically: the
 * compare_versions order, and a plain text order for texts that cannot be
 * compared, so the sort stays total and never raises (service.py,
 * _version_order).
 */
export function versionOrder(a, b) {
  const found = compareVersions(a, b);
  if (found !== null) return found;
  return (a > b ? 1 : 0) - (a < b ? 1 : 0);
}

const byVersionOrder = (a, b) => versionOrder(a, b);

/**
 * repairCandidates(rowsByCve, version) gives the candidate versions of one
 * system: {exclusive, inclusive}, both sorted, from the ends of the rows of
 * its affected CVEs that lie above the system's version. An exclusive end is
 * a candidate at that version; an inclusive end is a candidate just past it.
 * A candidate in another numbering than the version is no candidate (a build
 * number is not an update to a version); without a version nothing is skipped
 * (service.py, _repair_candidates).
 */
export function repairCandidates(rowsByCve, version) {
  const exclusive = new Set();
  const inclusive = new Set();
  for (const rows of rowsByCve.values()) {
    for (const row of rows) {
      const end = textOf(row.end);
      if (end === null) continue;
      if (version !== null && version !== undefined) {
        if (compareVersions(end, version) !== 1) continue;
        if (otherNumbering(end, version)) continue;
      }
      if (row.end_incl) inclusive.add(end);
      else exclusive.add(end);
    }
  }
  return {
    // in plain text order first, as the library: two spellings of one version
    // are equal to the version order, and the first in text order stands
    exclusive: [...exclusive].sort().sort(byVersionOrder),
    inclusive: [...inclusive].sort().sort(byVersionOrder),
  };
}

/**
 * namedVersionTexts(rows) gives the version texts these affects rows name
 * anywhere (the version, start and end fields), without the texts that name
 * no version (service.py, named_version_texts).
 */
export function namedVersionTexts(rows) {
  const texts = new Set();
  for (const row of rows) {
    for (const field of ['version', 'start', 'end']) {
      const text = textOf(row[field]);
      if (text === null || text === '*' || text === '-') continue;
      texts.add(text);
    }
  }
  // in plain text order, as the library reads them: of two spellings of one
  // version, and of two that cannot be compared, both take the same one
  return new Set([...texts].sort());
}

// The candidate index ranges where an exact-version row is not "no": equal, a
// beginning, a beginning of, in another numbering, or not comparable. The runs
// are cached per field and per precise flag (service.py,
// _exact_not_no_spans).
function exactNotNoSpans(cand, field, cache, precise) {
  let byPrecise = cache.get(field);
  if (!byPrecise) {
    byPrecise = new Map();
    cache.set(field, byPrecise);
  }
  const hit = byPrecise.get(precise);
  if (hit !== undefined) return hit;
  const runs = [];
  let lo = null;
  let hi = null;
  for (let i = 0; i < cand.length; i++) {
    const found = compareVersions(cand[i], field);
    const notNo =
      found === null ||
      found === 0 ||
      otherNumbering(cand[i], field) ||
      (!precise && (isBeginning(cand[i], field) || isBeginning(field, cand[i])));
    if (notNo) {
      if (lo === null) {
        lo = hi = i;
      } else {
        hi = i;
      }
    } else if (lo !== null) {
      runs.push([lo, hi]);
      lo = hi = null;
    }
  }
  if (lo !== null) runs.push([lo, hi]);
  byPrecise.set(precise, runs);
  return runs;
}

function sameSpans(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) return false;
  }
  return true;
}

// The candidate index ranges where this row is not "no" (service.py,
// _not_no_spans). later_than judges a version just past a candidate, so an
// inclusive end at the candidate no longer holds the version and an exact
// version is never landed on.
function notNoSpans(row, cand, laterThan, exactCache, exacts) {
  const n = cand.length;
  if (n === 0) return [];
  const hasRange = textOf(row.start) !== null || textOf(row.end) !== null;
  if (!hasRange) {
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '' || field === '*' || field === '-') return [[0, n - 1]];
    if (laterThan) return [];
    const spans = exactNotNoSpans(cand, field, exactCache, false);
    const strict = exactNotNoSpans(cand, field, exactCache, true);
    if (!sameSpans(spans, strict) && morePreciseListed(exacts, field)) return strict;
    return spans;
  }
  const start = textOf(row.start);
  const end = textOf(row.end);
  let lo = 0;
  if (start !== null) lo = lowerBound(cand, start, !!row.start_incl);
  let hi = n - 1;
  if (end !== null) {
    hi = laterThan ? lowerBound(cand, end, true) - 1 : lowerBound(cand, end, !row.end_incl) - 1;
  }
  if (lo > hi) return [];
  return [[lo, hi]];
}

// The first candidate index at or above value (inclusive) or above it
// (exclusive); an incomparable candidate counts as below, so the search stays
// total (service.py, _lower_bound).
function lowerBound(cand, value, inclusive) {
  let lo = 0;
  let hi = cand.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const found = compareVersions(cand[mid], value);
    const atOrAbove = found !== null && (inclusive ? found >= 0 : found > 0);
    if (atOrAbove) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

// A list of [lo, hi] ranges, merged where they overlap or touch, sorted by lo
// (service.py, _merge_ranges).
function mergeRanges(ranges) {
  if (ranges.length === 0) return [];
  const sorted = [...ranges].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const [lo, hi] = sorted[i];
    if (lo <= out[out.length - 1][1] + 1) {
      out[out.length - 1][1] = Math.max(out[out.length - 1][1], hi);
    } else {
      out.push([lo, hi]);
    }
  }
  return out;
}

/**
 * groupRepairs(rowsByCve, cand, laterThan, of) gives repairs[j]: how many of
 * the of affected CVEs are "no" at candidate j. Every row covers a contiguous
 * stretch of the candidates in which it is not "no"; the stretches of one CVE
 * are joined and added up with a difference array, so the whole group costs
 * one pass over the rows, never one judge per CVE per candidate. The count is
 * an upper bound on the truth, never below it (service.py, _group_repairs).
 */
export function groupRepairs(rowsByCve, cand, laterThan, of) {
  const n = cand.length;
  const repairs = new Array(n).fill(0);
  if (n === 0 || of === 0) return repairs;
  const diff = new Int32Array(n + 1);
  const exactCache = new Map();
  for (const rows of rowsByCve.values()) {
    const exacts = exactVersions(rows);
    const ranges = [];
    for (const row of rows) {
      for (const span of notNoSpans(row, cand, laterThan, exactCache, exacts)) {
        ranges.push(span);
      }
    }
    for (const [lo, hi] of mergeRanges(ranges)) {
      diff[lo] += 1;
      diff[hi + 1] -= 1;
    }
  }
  let blocked = 0;
  for (let j = 0; j < n; j++) {
    blocked += diff[j];
    repairs[j] = of - blocked;
  }
  return repairs;
}

/**
 * rejudge(rowsByCve, candVersion, laterThan) gives {repairs, maybe, ids}: the
 * exact counts at one candidate, judged row by row with judge and better, the
 * ids the ones the candidate repairs (service.py, _rejudge). later_than
 * judges a version just past the candidate.
 */
export function rejudge(rowsByCve, candVersion, laterThan) {
  let repairs = 0;
  let maybe = 0;
  const ids = new Set();
  for (const [cve, rows] of rowsByCve) {
    const precise = exactVersions(rows);
    let best = null;
    for (const row of rows) {
      const judged = judge(row, candVersion, precise, laterThan);
      best = best === null ? judged : better(best, judged);
    }
    const verdict = best === null ? 'no' : best.verdict;
    if (verdict === 'no') {
      repairs += 1;
      ids.add(cve);
    } else if (verdict === 'maybe') {
      maybe += 1;
    }
  }
  return { repairs, maybe, ids };
}

/**
 * worsePair(a, b): the worse of two [repairs, maybe] judgements, the fewer
 * repairs with its maybes, and of two with the same repairs the more maybes
 * (service.py, _worse_pair).
 */
export function worsePair(a, b) {
  if (b[0] < a[0] || (b[0] === a[0] && b[1] > a[1])) return b;
  return a;
}

/**
 * judgeCandidate(rowsByCve, version, laterThan, nextVersion) gives
 * {repairs, maybe, ids} at one candidate. A candidate at an inclusive end is
 * judged just past it, and when the rows name a real version above it
 * (next_version) it is judged there too; the answer is the worse of the two
 * and a CVE is repaired only when both say so (service.py, _judge_candidate).
 */
export function judgeCandidate(rowsByCve, version, laterThan, nextVersion) {
  if (!laterThan) return rejudge(rowsByCve, version, false);
  const past = rejudge(rowsByCve, version, true);
  if (nextVersion === null || nextVersion === undefined) return past;
  const at = rejudge(rowsByCve, nextVersion, false);
  const [repairs, maybe] = worsePair([past.repairs, past.maybe], [at.repairs, at.maybe]);
  const ids = new Set();
  for (const cve of past.ids) if (at.ids.has(cve)) ids.add(cve);
  return { repairs, maybe, ids };
}

/**
 * rowMayBeAffected(row, text, past) is true when this row can be judged
 * affected at text: a quick necessary condition, so a pass over the rows
 * skips the rows that cannot be affected and judges the survivors in full
 * (service.py, _row_may_be_affected).
 */
export function rowMayBeAffected(row, text, past) {
  if (row.platform) return false;
  let update = textOf(row.version_update);
  if (update === null || update === '*' || update === '-') update = null;
  if (update !== null && (typeof text !== 'string' || !text.endsWith(update))) return false;
  const start = textOf(row.start);
  const end = textOf(row.end);
  if (start === null && end === null) {
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '' || field === '*') return true;
    if (field === '-') return false;
    if (compareVersions(text, field) === 0) return true;
    return update !== null && text === update;
  }
  if (end !== null) {
    const found = compareVersions(text, end);
    if (past) {
      if (found !== -1) return false;
    } else if (!(row.end_incl ? found === -1 || found === 0 : found === -1)) {
      return false;
    }
  }
  if (start !== null) {
    const found = compareVersions(text, start);
    if (past) {
      if (found !== 0 && found !== 1) return false;
    } else if (!(row.start_incl ? found === 0 || found === 1 : found === 1)) {
      return false;
    }
  }
  return true;
}

function computeAffected(rowsByCve, version, past) {
  const out = new Map();
  for (const [cve, rows] of rowsByCve) {
    for (const row of rows) {
      if (!rowMayBeAffected(row, version, past)) continue;
      if (judge(row, version, null, past).verdict === 'affected') {
        out.set(cve, rows);
        break;
      }
    }
  }
  return out;
}

/**
 * affectedRows(rowsByCve, version, past, cache) gives {cve: rows} for the
 * CVEs these rows judge affected at version, the certain ones. cache, when
 * given, keeps the answers by (version, past): the walk and the own counts
 * ask for the same version more than once (service.py, _affected_rows).
 */
export function affectedRows(rowsByCve, version, past = false, cache = null) {
  if (cache !== null && cache !== undefined) {
    let byVersion = cache.get(version);
    if (!byVersion) {
      byVersion = new Map();
      cache.set(version, byVersion);
    }
    const hit = byVersion.get(past);
    if (hit !== undefined) return hit;
    const out = computeAffected(rowsByCve, version, past);
    byVersion.set(past, out);
    return out;
  }
  return computeAffected(rowsByCve, version, past);
}

/**
 * lowerVersionWins(version, laterThan, otherVersion, otherLater): (version,
 * later_than) is the lower of the two candidates by the order the answer
 * uses, the lowest version, and of one version the candidate at it beats the
 * one just past it (service.py, _lower_version_wins).
 */
export function lowerVersionWins(version, laterThan, otherVersion, otherLater) {
  const found = compareVersions(version, otherVersion);
  if (found !== null && found !== 0) return found < 0;
  if (found === 0) return !laterThan && !!otherLater;
  return false;
}

/**
 * searchBest(cands, rowsByCve) gives the best of one set of candidates:
 * [repairs, maybe, version, later_than, next], the most repairs, with equal
 * repairs the fewest maybes, then the lowest version; of one version, the
 * candidate at it beats the one just past it. The candidates are judged again
 * in order of the estimate, from the highest: once the estimate falls below
 * the best true count found so far, the search stops (service.py,
 * _search_best). cands: [version, later_than, estimate, next].
 */
export function searchBest(cands, rowsByCve) {
  if (!cands || cands.length === 0) return null;
  const counted = [...cands].sort((a, b) => b[2] - a[2]);
  const survivors = [];
  let floor = 0;
  for (const item of counted) {
    if (item[2] < floor) break;
    const judged = judgeCandidate(rowsByCve, item[0], item[1], item[3]);
    if (judged.repairs === 0) continue;
    survivors.push([judged.repairs, judged.maybe, item[0], item[1], item[3]]);
    if (judged.repairs > floor) floor = judged.repairs;
  }
  if (survivors.length === 0) return null;
  let topRep = survivors[0][0];
  for (const item of survivors) if (item[0] > topRep) topRep = item[0];
  let tied = survivors.filter((item) => item[0] === topRep);
  let topMay = tied[0][1];
  for (const item of tied) if (item[1] < topMay) topMay = item[1];
  tied = tied.filter((item) => item[1] === topMay);
  let best = tied[0];
  for (let i = 1; i < tied.length; i++) {
    if (lowerVersionWins(tied[i][2], tied[i][3], best[2], best[3])) best = tied[i];
  }
  return best;
}

/**
 * pickBest(candInfo, rowsByCve, of, lineVersion, sysVersion) gives the best
 * candidate with the line and the numbering rules of the advice: line_version
 * restricts to the candidates in the system's version line (null for all); a
 * candidate in another product's numbering (foreign_numbering against
 * sys_version) is taken only when no other candidate repairs at least one CVE
 * (service.py, _pick_best).
 */
export function pickBest(candInfo, rowsByCve, of, lineVersion, sysVersion) {
  if (!candInfo || candInfo.length === 0 || of === 0) return null;
  const normal = [];
  const foreign = [];
  for (const item of candInfo) {
    if (lineVersion !== null && lineVersion !== undefined && !inVersionLine(item[0], lineVersion)) {
      continue;
    }
    if (foreignNumbering(item[0], sysVersion)) foreign.push(item);
    else normal.push(item);
  }
  const best = searchBest(normal, rowsByCve);
  if (best !== null) return best;
  return searchBest(foreign, rowsByCve);
}

/**
 * effAt(version, laterThan, nxt) gives the version the answer stands for and
 * whether it is judged just past it: a "later than" candidate with a next
 * real version stands for that version, one without it for a version just
 * past it, an ordinary candidate for itself (service.py, _eff_at).
 */
export function effAt(version, laterThan, nxt) {
  if (laterThan) return nxt ? [nxt, false] : [version, true];
  return [version, false];
}

/**
 * nextRealVersion(texts, above, version) gives the lowest version text above
 * above that the rows name anywhere and that is in the same numbering as
 * version, or null (service.py, _next_real_version).
 */
export function nextRealVersion(texts, above, version) {
  let best = null;
  for (const text of texts) {
    if (compareVersions(text, above) !== 1) continue;
    if (otherNumbering(text, version)) continue;
    if (best === null || compareVersions(text, best) === -1) best = text;
  }
  return best;
}

/**
 * nextRealVersionInLine(texts, above, version): the same, in the version line
 * of version only (service.py, _next_real_version_in_line).
 */
export function nextRealVersionInLine(texts, above, version) {
  let best = null;
  for (const text of texts) {
    if (compareVersions(text, above) !== 1) continue;
    if (!inVersionLine(text, version)) continue;
    if (best === null || compareVersions(text, best) === -1) best = text;
  }
  return best;
}

// The lowest text of texts above above by the compare order, or null.
function lowestAbove(texts, above) {
  let best = null;
  for (const text of texts) {
    if (compareVersions(text, above) !== 1) continue;
    if (best === null || compareVersions(text, best) === -1) best = text;
  }
  return best;
}

/**
 * walkAnswer(rowsByCve, ownRows, texts, chosen, lineVersion, sysVersion,
 * options, cache) walks the chosen answer up its line while the data allows:
 * at each step the CVEs of ownRows that affect the version the answer stands
 * for are found; if there are any, their own candidates in the version line
 * are taken and the one that repairs the most of them moves the answer there,
 * when it still repairs at least as many with no more maybes. At most 8
 * steps; a candidate seen before stops the walk. options: {followVersion,
 * wideLine, nextInLine} as the library names them (service.py, _walk_answer).
 * chosen: [repairs, maybe, version, later_than, next].
 */
export function walkAnswer(
  rowsByCve,
  ownRows,
  texts,
  chosen,
  lineVersion,
  sysVersion,
  options,
  cache
) {
  const { followVersion = false, wideLine = false, nextInLine = false } = options || {};
  let [rep, may, version, laterThan, nxt] = chosen;
  let line = lineVersion;
  const lineCheck = wideLine ? sameWalkLine : inVersionLine;
  // the candidate seen before stops the walk; the answer it starts from is
  // seen from the first step, so a line that cannot end ends the walk
  const seen = new Map();
  seen.set(version, new Set([laterThan]));
  for (let step = 0; step < 8; step++) {
    const [eff, past] = effAt(version, laterThan, nxt);
    const affected = affectedRows(ownRows, eff, past, cache);
    if (affected.size === 0) break;
    const { exclusive, inclusive } = repairCandidates(affected, eff);
    let cands = exclusive.map((v) => [v, false]).concat(inclusive.map((v) => [v, true]));
    cands = cands.filter(
      ([v, l]) => lineCheck(v, line) && !foreignNumbering(v, sysVersion)
    );
    if (cands.length === 0) break;
    const scored = [];
    for (const [v, l] of cands) {
      let nxtV = null;
      if (l) {
        nxtV = nextInLine
          ? nextRealVersionInLine(texts, v, sysVersion)
          : nextRealVersion(texts, v, sysVersion);
      }
      const judged = judgeCandidate(affected, v, l, nxtV);
      scored.push([judged.repairs, judged.maybe, v, l, nxtV]);
    }
    let topRep = scored[0][0];
    for (const item of scored) if (item[0] > topRep) topRep = item[0];
    let topMay = Infinity;
    for (const item of scored) {
      if (item[0] === topRep && item[1] < topMay) topMay = item[1];
    }
    const top = scored.filter((item) => item[0] === topRep && item[1] === topMay);
    let pick = top[0];
    for (let i = 1; i < top.length; i++) {
      if (lowerVersionWins(top[i][2], top[i][3], pick[2], pick[3])) pick = top[i];
    }
    // the guard: the step must still repair at least rep of the first CVEs,
    // with no more maybes
    const guard = judgeCandidate(rowsByCve, pick[2], pick[3], pick[4]);
    if (guard.repairs < rep || guard.maybe > may) break;
    let seenAt = seen.get(pick[2]);
    if (seenAt !== undefined && seenAt.has(pick[3])) break;
    if (!seenAt) {
      seenAt = new Set();
      seen.set(pick[2], seenAt);
    }
    seenAt.add(pick[3]);
    rep = guard.repairs;
    may = guard.maybe;
    version = pick[2];
    laterThan = pick[3];
    nxt = pick[4];
    if (followVersion) line = version;
  }
  return [rep, may, version, laterThan, nxt];
}

/**
 * repairFromRows(rowsByCve, of, version, allRows, allTexts, ownScorer) gives
 * {update, near, repairedBy}: the update, the near and the repaired_by of one
 * system from the rows of its affected CVEs, already grouped by CVE.
 * allRows are the rows of every CVE of these products (the walk, the own
 * counts and the next real version read them); null works those over the
 * affected rows alone. allTexts are the version texts those rows name
 * anywhere; null reads them from rowsByCve. ownScorer gives back the urgent
 * own CVEs (P1+ or P1 at the request's options); null leaves own_urgent null
 * and skips the leave-the-line step, as the library does without a scorer.
 * The answers carry own and own_urgent at the version the answer stands for
 * (service.py, _repair_from_rows).
 */
export function repairFromRows(rowsByCve, of, version, allRows = null, allTexts = null, ownScorer = null) {
  const repairedBy = new Map();
  for (const cve of rowsByCve.keys()) repairedBy.set(cve, { update: false, near: false });
  const empty = { update: null, near: null, repairedBy };
  if (of === 0 || rowsByCve.size === 0) return empty;
  const { exclusive, inclusive } = repairCandidates(rowsByCve, version);
  if (exclusive.length === 0 && inclusive.length === 0) return empty;
  const ownRows = allRows !== null && allRows !== undefined ? allRows : rowsByCve;
  let texts = allTexts;
  if (texts === null || texts === undefined) {
    const rows = [];
    for (const list of rowsByCve.values()) rows.push(...list);
    texts = namedVersionTexts(rows);
  }
  // The affected rows of one version are asked for more than once (the walk,
  // the leave-the-line step, the own counts), always over these same ownRows,
  // so they are computed once and kept here.
  const affectedCache = new Map();

  // After the walk, when the advice is attacked there (own_urgent above 0),
  // leave the line for a version that still repairs the same with fewer
  // urgent CVEs of its own (service.py, _leave_line). Skipped without a
  // scorer.
  function leaveLine(chosen) {
    if (ownScorer === null || ownScorer === undefined) return chosen;
    let [rep, may, ver, laterThan, nxt] = chosen;
    for (let round = 0; round < 3; round++) {
      const [eff, past] = effAt(ver, laterThan, nxt);
      const urgent = ownScorer([...affectedRows(ownRows, eff, past, affectedCache).keys()]);
      if (!urgent || urgent.length === 0) break; // not attacked
      const urgentRows = new Map();
      for (const cve of urgent) {
        if (ownRows.has(cve)) urgentRows.set(cve, ownRows.get(cve));
      }
      const { exclusive: uExcl, inclusive: uIncl } = repairCandidates(urgentRows, eff);
      let cands = uExcl.map((v) => [v, false]).concat(uIncl.map((v) => [v, true]));
      cands = cands.filter(([v]) => !foreignNumbering(v, version));
      if (cands.length === 0) break;
      // [repairs, maybe, version, later_than, next, urgent ones repaired]
      const kept = [];
      for (const [v, l] of cands) {
        const nxtV = l ? nextRealVersion(texts, v, version) : null;
        const first = judgeCandidate(rowsByCve, v, l, nxtV);
        if (first.repairs < rep || first.maybe > may) continue; // the step must not lose a repair or add a maybe
        const urgentJudged = judgeCandidate(urgentRows, v, l, nxtV);
        kept.push([first.repairs, first.maybe, v, l, nxtV, urgentJudged.ids.size]);
      }
      if (kept.length === 0) break;
      kept.sort((a, b) => b[5] - a[5] || versionOrder(a[2], b[2]));
      let best = null; // [own_urgent, chosen]
      for (const item of kept.slice(0, 5)) {
        const walked = walkAnswer(
          rowsByCve,
          ownRows,
          texts,
          [item[0], item[1], item[2], item[3], item[4]],
          item[2],
          version,
          { followVersion: true, wideLine: true },
          affectedCache
        );
        const [wEff, wPast] = effAt(walked[2], walked[3], walked[4]);
        const wUrgent = ownScorer([...affectedRows(ownRows, wEff, wPast, affectedCache).keys()]).length;
        if (best === null || wUrgent < best[0]) best = [wUrgent, walked];
      }
      if (best === null || best[0] >= urgent.length) break; // nothing with fewer urgent CVEs of its own
      rep = best[1][0];
      may = best[1][1];
      ver = best[1][2];
      laterThan = best[1][3];
      nxt = best[1][4];
    }
    return [rep, may, ver, laterThan, nxt];
  }

  // The "later than" answer's next real version: the lowest text the rows
  // name above the candidate. The two filters - the update's other_numbering
  // and the near's version line - depend only on the text and the system's
  // version, so every text is filtered once per product here, not once per
  // candidate.
  const anywhereTexts =
    version === null || version === undefined
      ? [...texts]
      : [...texts].filter((t) => !otherNumbering(t, version));
  const lineTexts =
    version === null || version === undefined
      ? null
      : [...texts].filter((t) => inVersionLine(t, version));

  // An inclusive end is a real version, so it is a candidate at itself too.
  const atItself = [...new Set([...exclusive, ...inclusive])].sort().sort(byVersionOrder);
  const expRepairs = groupRepairs(rowsByCve, atItself, false, of);
  const incRepairs = groupRepairs(rowsByCve, inclusive, true, of);

  const updateCand = atItself.map((v, i) => [v, false, expRepairs[i], null]);
  for (const [i, v] of inclusive.entries()) {
    updateCand.push([v, true, incRepairs[i], lowestAbove(anywhereTexts, v)]);
  }
  let nearCand = null;
  if (version !== null && version !== undefined) {
    nearCand = atItself.map((v, i) => [v, false, expRepairs[i], null]);
    for (const [i, v] of inclusive.entries()) {
      nearCand.push([v, true, incRepairs[i], lowestAbove(lineTexts, v)]);
    }
  }

  let update = pickBest(updateCand, rowsByCve, of, null, version);
  let near = nearCand === null ? null : pickBest(nearCand, rowsByCve, of, version, version);
  if (update !== null) {
    // The walk on in the line of the version: the newest version the data
    // knows, as long as it still repairs what the answer counts; a version
    // with exactly two numbers reads its line one number wide, and then the
    // leave-the-line step moves it off the line when the advice is attacked
    // there.
    update = walkAnswer(
      rowsByCve,
      ownRows,
      texts,
      update,
      update[2],
      version,
      { followVersion: true, wideLine: true },
      affectedCache
    );
    update = leaveLine(update);
  }
  if (near !== null) {
    // The near walks inside the system's own line, and its next real version
    // stays in that line.
    near = walkAnswer(rowsByCve, ownRows, texts, near, version, version, { nextInLine: true }, affectedCache);
  }
  if (
    near !== null &&
    update !== null &&
    compareVersions(near[2], update[2]) === 0 &&
    near[3] === update[3]
  ) {
    near = null;
  }

  // The answer of one walked choice: the counts of the last judgment, own and
  // own_urgent at the version the answer stands for, and the CVEs it repairs.
  function final(chosen) {
    const [rep, may, ver, lt, nx] = chosen;
    const answer = { version: ver, later_than: lt, repairs: rep, maybe: may, of, own: null, own_urgent: null };
    const judged = judgeCandidate(rowsByCve, ver, lt, nx);
    if (lt && (nx === null || nx === undefined)) return [answer, judged.ids]; // no real version: own stays null
    const [eff, past] = effAt(ver, lt, nx);
    const affected = affectedRows(ownRows, eff, past, affectedCache);
    answer.own = affected.size;
    if (ownScorer !== null && ownScorer !== undefined) {
      answer.own_urgent = ownScorer([...affected.keys()]).length;
    }
    return [answer, judged.ids];
  }

  if (update !== null) {
    const [answer, ids] = final(update);
    for (const cve of ids) repairedBy.get(cve).update = true;
    empty.update = answer;
  }
  if (near !== null) {
    const [answer, ids] = final(near);
    for (const cve of ids) repairedBy.get(cve).near = true;
    empty.near = answer;
  }
  return empty;
}
