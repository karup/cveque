// The first page in numbers and words, without any DOM: the hash, the
// headline, the legend, the rows and the filter of the field. The parts that
// count and filter live here so unit tests can hold them (tests/latest-
// model.test.js); site/latest/page.js only puts the results on the page.
// Priority always comes from the answer; nothing here invents one.

import { fmtInt } from '../logic.js';

export const PERIODS = ['week', 'month', 'year'];
export const PERIOD_WORDS = {
  week: 'this week',
  month: 'this month',
  year: 'this year',
};

// The views of the page. Part 1 knows the ranked layout only; the layouts
// (SaaS, App, Company, Way in) come with part 2 and join this list then.
export const LAYOUT_IDS = ['rank'];
export const DEFAULT_LAYOUT = 'rank';
export const DEFAULT_PERIOD = 'week';

// The way in, from the CVSS vector, as the data's `way` values.
export const WAY_TEXT = {
  direct: 'Straight in: no account, no click',
  account: 'Needs an account',
  click: 'Someone has to click',
  open: 'Someone opens a file',
  near: 'From the same network',
  in: 'Already on the machine',
  none: 'The CVE does not say',
};

// What a kind of library is, in words, for "Where it sits".
const LIB_TEXT = {
  'lib-frame': 'web framework',
  'lib-page': 'library for the page in the browser',
  'lib-data': 'library that talks to databases',
  'lib-sign': 'library for sign-in or encryption',
  'lib-parse': 'library that reads data others send',
  'lib-file': 'library for files and images',
  'lib-call': 'library that calls other services',
  'lib-log': 'logging library',
  lib: 'library',
};

// The legend: the name goes with the priority, and the shape tells red from
// orange (a diamond for P1+, circles for the rest).
export const LEGEND = [
  { key: 'P1+', name: 'P1+ seen in attacks', shape: 'diamond', var: '--p1x' },
  { key: 'P1', name: 'P1 severe and likely', shape: 'circle', var: '--p1' },
  { key: 'P2', name: 'P2 severe, not likely', shape: 'circle', var: '--p2' },
  { key: 'P3', name: 'P3 likely, less severe', shape: 'circle', var: '--p3' },
  { key: 'P4', name: 'P4 can wait', shape: 'circle', var: '--p4' },
];

/**
 * The hash of the page: "" and "#latest" start here, ranked, on the week;
 * "#latest/<layout>/<period>" carries the view and the period; the other
 * views keep their own hash. An unknown layout or period falls back to the
 * defaults, never to an error.
 */
export function parseHash(hash) {
  const parts = String(hash || '')
    .replace(/^#/, '')
    .split('/')
    .filter(Boolean);
  if (parts[0] === 'environment') return { view: 'environment' };
  if (parts[0] === 'list') return { view: 'list' };
  const layout = LAYOUT_IDS.includes(parts[1]) ? parts[1] : DEFAULT_LAYOUT;
  const period = PERIODS.includes(parts[2]) ? parts[2] : DEFAULT_PERIOD;
  return { view: 'latest', layout, period };
}

export function latestHash(layout, period) {
  const l = LAYOUT_IDS.includes(layout) ? layout : DEFAULT_LAYOUT;
  const p = PERIODS.includes(period) ? period : DEFAULT_PERIOD;
  return '#latest/' + l + '/' + p;
}

// The headline and its second sentence, from the numbers of the data.
export function headlineFew(firstTotal) {
  const n = Number(firstTotal) || 0;
  return n > 0 ? 'Fix these ' + fmtInt(n) + ' first.' : 'Nothing urgent in this period.';
}

// A chance in per cent, the way the list page says it: 99 at the top, whole
// numbers from 10, one decimal below.
export function pct(value) {
  if (value == null || value === '') return '—';
  const e = Number(value);
  if (!Number.isFinite(e)) return '—';
  if (e > 0.99) return '99%';
  if (e * 100 >= 10) return Math.round(e * 100) + '%';
  return (e * 100).toFixed(1) + '%';
}

// The date of a KEV listing, as a person would read it.
export function fmtDay(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(date);
}

function packagesText(t) {
  const pk = (t.packages || []).map((p) => p.name + ' (' + p.ecosystem + ')');
  let text = pk.join(', ');
  const extra = (t.packages_total || 0) - pk.length;
  if (extra > 0) text += (text ? ', ' : '') + '+' + fmtInt(extra) + ' more';
  return text;
}

function whyText(t) {
  const seen = t.kev_added
    ? 'CISA saw attacks and listed it on ' + fmtDay(t.kev_added) + '.'
    : 'No attacks confirmed yet, but it is both severe and likely.';
  const severity = t.cvss == null ? 'not rated' : t.cvss + ' of 10';
  return seen + ' ' + pct(t.epss) + ' chance of attacks in the next 30 days, severity ' + severity + '.';
}

/**
 * One row of the ranked list, in the words the row and its opened part use.
 * `can` null shows nothing in its place: the record simply has no word for
 * it, which is not the same as "the record does not say".
 */
export function rowModel(t) {
  const kind = typeof t.kind === 'string' ? t.kind : null;
  const lib = kind !== null && kind.startsWith('lib-');
  return {
    cve: t.cve,
    priority: t.priority,
    name: t.name || t.cve,
    kind,
    doText: t.can ? 'Attackers can ' + t.can : '',
    pctText: pct(t.epss),
    isLib: lib,
    kindText: lib ? LIB_TEXT[kind] || 'library' : '',
    packagesText: packagesText(t),
    whyText: whyText(t),
    wayText: WAY_TEXT[kind === null ? 'none' : t.way] || WAY_TEXT.none,
    descText: t.description || '',
    epss: Number(t.epss),
    cvss: t.cvss == null ? null : Number(t.cvss),
  };
}

// The legend with its counts: only the priorities that hold something, then
// the CVEs that are not rated yet, counted like the mock.
export function legendEntries(counts, unscored) {
  const out = [];
  for (const entry of LEGEND) {
    const n = (counts && counts[entry.key]) || 0;
    if (n > 0) out.push({ key: entry.key, name: entry.name, shape: entry.shape, var: entry.var, count: n });
  }
  out.push({
    key: 'unscored',
    name: 'not rated yet',
    shape: 'circle',
    var: '--p4',
    count: unscored || 0,
    plain: true,
  });
  return out;
}

/**
 * The field of the first page: CVE IDs go to the list (the page decides that
 * and calls the list machinery); a product name filters the ranked list. The
 * filter looks at the product name only, case and surrounding space aside.
 */
export function filterRows(rows, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return rows;
  return rows.filter((r) => r.name.toLowerCase().includes(q));
}

export function shownRows(rows, shown) {
  const n = Math.max(0, Number(shown) || 0);
  return rows.slice(0, n);
}

// The quiet line of the list when it holds nothing: a filter that found
// nothing says what it looked for, so nothing disappears silently.
export function emptyText(query) {
  const q = String(query || '').trim();
  return q ? 'Nothing new for ' + q + ' yet.' : 'Nothing here needs fixing first.';
}