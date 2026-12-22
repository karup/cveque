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
// may say something else (equal to a limit, or only its beginning) and
// everything that is not plain are judged one by one.

import { compareVersions, isBeginning, judge, morePreciseListed, tokenize } from './versions.js';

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
