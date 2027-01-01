// The first page in numbers and words, without any DOM: the hash, the
// headline, the legend, the rows and the filter of the field. The parts that
// count and filter live here so unit tests can hold them (tests/latest-
// model.test.js); site/latest/page.js only puts the results on the page.
// Priority always comes from the answer; nothing here invents one.

import { fmtInt, capFirst } from '../logic.js';
import { fmtDay } from '../env-page/dom.js';

// The one short day formatter of the page (env-page/dom.js), re-exported for
// the row words and their tests.
export { fmtDay };

export const PERIODS = ['day', 'week', 'month', 'year'];
export const PERIOD_WORDS = {
  day: 'in 24 hours',
  week: 'this week',
  month: 'this month',
  year: 'this year',
};

// The views of the page, in the order the tabs show them. "levels" is the
// first page (the picture of ways and places); "rank" is the dot chart; the
// layouts come from the environment answer; "deps" is built from the rows
// themselves. "way" is gone as a tab (Levels says the same and more) but an
// old "#latest/way/..." address still opens Levels.
export const LAYOUT_IDS = ['levels', 'rank', 'saas', 'app', 'deps', 'office'];
export const DEFAULT_LAYOUT = 'levels';
export const DEFAULT_PERIOD = 'week';

// The old addresses that still open a view under a new name.
const LAYOUT_ALIAS = { way: 'levels' };

// The name of a tab: the levels and ranked views are ours, the layouts are
// named by the answer, and "deps" is the Dependencies view.
export function tabName(id, layouts) {
  if (id === 'levels') return 'Levels';
  if (id === 'rank') return 'Ranked';
  if (id === 'deps') return 'Dependencies';
  const layout = (layouts || []).find((l) => l.id === id);
  return layout ? layout.name : id;
}

// The period a view starts on: the levels and ranked views on the week, the
// others on the year until someone chooses.
export function defaultPeriod(layout) {
  return layout === 'rank' || layout === 'levels' ? 'week' : 'year';
}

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
  { key: 'P1+', name: 'P1+ attacked', shape: 'diamond', var: '--p1x' },
  { key: 'P1', name: 'P1 severe and likely', shape: 'circle', var: '--p1' },
  { key: 'P2', name: 'P2 severe, not likely', shape: 'circle', var: '--p2' },
  { key: 'P3', name: 'P3 likely, less severe', shape: 'circle', var: '--p3' },
  { key: 'P4', name: 'P4 can wait', shape: 'circle', var: '--p4' },
];

/**
 * The hash of the page: "" and "#latest" start here, ranked, on the week;
 * "#latest/<layout>/<period>" carries the view and the period; the other
 * views keep their own hash. "#how" opens the page that says how
 * the order comes about and what it cannot tell. An unknown layout or period
 * falls back to the defaults, never to an error. An old "#queue" (the fix
 * queue is gone) opens the environment, so a bookmark still lands
 * somewhere true.
 */
export function parseHash(hash) {
  const parts = String(hash || '')
    .replace(/^#/, '')
    .split('/')
    .filter(Boolean);
  if (parts[0] === 'environment') return { view: 'environment' };
  if (parts[0] === 'queue') return { view: 'environment' };
  if (parts[0] === 'compare') return { view: 'compare' };
  if (parts[0] === 'list') return { view: 'list' };
  if (parts[0] === 'how') return { view: 'how' };
  // an old "#latest/way/..." opens Levels, so a bookmark still lands true
  const asked = LAYOUT_ALIAS[parts[1]] || parts[1];
  const layout = LAYOUT_IDS.includes(asked) ? asked : DEFAULT_LAYOUT;
  const period = PERIODS.includes(parts[2]) ? parts[2] : null;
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

// The sentence that says why a view opened on the year: the page chose the
// period itself when no period was chosen, and one week is too thin for the
// layouts. It stands in the line under the headline, only then.
export const YEAR_WHY = 'A year, because one week is too thin for this picture.';

// The line under the headline: whose CVEs these are, what the period counts
// and the order of the list. The date is the first day of the period, as the
// answer gives it. When that day is not in the data's year, the year is
// written with it. `autoYear` is true when the page chose the year itself,
// and then the line says why. `builtAt` is the day the data was made: the line
// begins with it, so the first day of the period is not read as the last one.
// It stays on one line of a wide window; the line below it names the order.
export function ledeText(since, year, autoYear, builtAt = null) {
  const base = since
    ? 'Worldwide: new, or newly attacked, since ' + fmtDayYear(since, year) + '. Attacked ones first.'
    : 'Worldwide: attacked ones first, then the most likely.';
  const updated = builtAt ? 'Updated ' + fmtDayYear(builtAt, year) + '. ' : '';
  return updated + (autoYear ? base + ' ' + YEAR_WHY : base);
}

// The year of the data, the newest CVE year in it, so a day outside it is told
// apart from a day inside it.
export function newestYear(rows) {
  let max = null;
  for (const t of rows || []) {
    const m = /^CVE-(\d{4})-/.exec(String(t.cve || ''));
    if (m) {
      const y = Number(m[1]);
      if (max === null || y > max) max = y;
    }
  }
  return max;
}

// The year of a CVE id, for telling a CVE of the period from an old one that
// CISA listed inside it.
function yearOf(cve) {
  const m = /^CVE-(\d{4})-/.exec(String(cve || ''));
  return m ? Number(m[1]) : null;
}

// A chance in per cent, the way the list page says it: whole per cent, "over
// 99%" above 99 and "under 1%" below 1, where a whole number would promise
// too much or too little. The exact number lives in the details and the CSV.
export function pct(value) {
  if (value == null || value === '') return '·';
  const e = Number(value);
  if (!Number.isFinite(e)) return '·';
  if (e > 0.99) return 'over 99%';
  if (e < 0.01) return 'under 1%';
  return Math.round(e * 100) + '%';
}

/** The chance beside a row and the small word under it. A new CVE can have no chance yet. */
export function likely(epss) {
  return epss == null ? ['–', 'not known'] : [pct(epss), 'likely'];
}

// The day as the page reads it (the one fmtDay, env-page/dom.js), with the
// year added when it is not the data's year, so "since 22 Dec 2025" is told
// apart from "since 22 Dec".
export function fmtDayYear(iso, year) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  const base = fmtDay(iso);
  if (Number.isFinite(year) && date.getUTCFullYear() !== year) return base + ' ' + date.getUTCFullYear();
  return base;
}

function packagesText(t) {
  const pk = (t.packages || []).map((p) => p.name + ' (' + p.ecosystem + ')');
  let text = pk.join(', ');
  const extra = (t.packages_total || 0) - pk.length;
  if (extra > 0) text += (text ? ', ' : '') + '+' + fmtInt(extra) + ' more';
  return text;
}

// The first sentence of "Why here" for a row CISA has not listed, in the
// words of the priority: what the priority is, as the legend and the how page
// say it. A row the data has not rated says so. A P1+ row is attacked, so it
// keeps the P1 words; the KEV sentence below takes it in practice.
const SEEN_BY_PRIORITY = {
  'P1+': 'No known attacks yet, but it is both severe and likely.',
  P1: 'No known attacks yet, but it is both severe and likely.',
  P2: 'No known attacks. Severe, but an attack is less likely.',
  P3: 'No known attacks. Likely, but less severe.',
  P4: 'No known attacks. Less severe, and an attack is less likely.',
};

function whyText(t) {
  const seen = t.kev_added
    ? 'CISA listed it as attacked on ' + fmtDay(t.kev_added) + '.'
    : SEEN_BY_PRIORITY[t.priority] || 'No known attacks. Not rated yet.';
  const severity = t.cvss == null ? 'not rated yet' : t.cvss + ' of 10';
  // the chance opens its own sentence, so a word like "over" stands capital
  const chance = (t.epss == null ? 'Chance of attacks not known yet' : capFirst(pct(t.epss)) + ' chance of attacks in the next 30 days') + ', severity ' + severity + '.';
  return seen + ' ' + chance;
}

// A description of the data can be cut in the middle of a word, without an
// ellipsis, as the export leaves the longest ones. Here a long one ends at a
// word and with an ellipsis; one that was not cut stays as it is, even
// without a full stop.
const CUT_AT = 329;
const TERMINAL = /[.!?…"'`]$/;

function description(t) {
  return descriptionText(t.description);
}

/** The text of a record, cut at a word when the data cut it. */
export function descriptionText(text) {
  const s = String(text ?? '');
  const trimmed = s.trimEnd();
  if (s.length < CUT_AT || TERMINAL.test(trimmed)) return trimmed;
  const cut = trimmed.slice(0, trimmed.lastIndexOf(' '));
  return (cut.trim() ? cut : trimmed) + ' …';
}

/**
 * One row of the overview in the shape the list export writes (logic.js,
 * toCsv): the score and the chance as objects, the readable product name, the
 * day CISA listed it. The overview does not say more, so the rest stays empty.
 */
export function exportRow(t) {
  return {
    priority: t.priority,
    cve: t.cve,
    vendor: '',
    product: t.name || '',
    cvss: t.cvss == null ? null : { score: t.cvss },
    epss: t.epss == null ? null : { score: t.epss },
    kev: t.kev_added ? { added: t.kev_added, due: null, ransomware: null } : null,
    status: 'ok',
    reason: '',
  };
}

/**
 * One row of the ranked list, in the words the row and its opened part use.
 * `can` null shows nothing in its place: the record simply has no word for
 * it, which is not the same as "the record does not say". `since` is the
 * first day of the period: a CVE older than the period that CISA listed
 * inside it says so, quietly, instead of borrowing the period's words.
 */
export function rowModel(t, since, year) {
  const kind = typeof t.kind === 'string' ? t.kind : null;
  const lib = kind !== null && kind.startsWith('lib-');
  const year2 = yearOf(t.cve);
  // `since` is an ISO day; its first four digits are its year
  const from = since ? Number(String(since).slice(0, 4)) : null;
  const old = !!(t.kev_added && Number.isFinite(year2) && Number.isFinite(from) && year2 < from);
  return {
    cve: t.cve,
    priority: t.priority,
    name: t.name || t.cve,
    kind,
    doText: t.can ? 'Attackers can ' + t.can : '',
    oldText: old ? 'attacked since ' + fmtDayYear(t.kev_added, year) : '',
    likely: likely(t.epss),
    isLib: lib,
    kindText: lib ? LIB_TEXT[kind] || 'library' : '',
    packagesText: packagesText(t),
    whyText: whyText(t),
    wayText: WAY_TEXT[kind === null ? 'none' : t.way] || WAY_TEXT.none,
    descText: description(t),
    epss: t.epss == null ? null : Number(t.epss),
    cvss: t.cvss == null ? null : Number(t.cvss),
    // the public exploit, carried from the row: true or false,
    // and the label function decides where it stands
    exploit: t.exploit === true,
  };
}

// The two dashed lines of the picture, named once in the key: the severity
// limit and the likelihood limit, as the picture draws them.
export const KEY_LINES = [
  { dir: 'h', text: 'severe from 6.0' },
  { dir: 'v', text: 'likely from 20%' },
];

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

// The quiet line of the list when it holds nothing: a filter that found
// nothing says what it looked for, so nothing disappears silently.
export function emptyText(query) {
  const q = String(query || '').trim();
  return q ? 'Nothing new for ' + q + ' yet.' : 'Nothing here needs fixing first.';
}

// The suggestion a submit takes when none was chosen: the one whose name
// equals the text (without case) wins over one that only begins alike; -1
// when none equals it, and then the first suggestion stands and the page
// says what was made of the text. Pure.
export function exactSuggestionAt(suggestions, text) {
  const low = String(text || '').trim().toLowerCase();
  if (!low) return -1;
  return (suggestions || []).findIndex((o) => String((o && o.label) || '').trim().toLowerCase() === low);
}

// What the page says when no suggestion equals the text and it made a
// product of it anyway: "Added WordPress for "wordpres"." Pure.
export function addedForText(name, text) {
  return 'Added ' + name + ' for "' + String(text) + '".';
}

// The "Next up" section: the P2 CVEs that CISA itself calls easy to automate
// with full control. The data carries it in `next` and `next_total`; older
// data has neither key, and the page then shows nothing new and no error.
// The words never say "urgent" and never say "attacked": these CVEs are
// neither P1+ nor listed as attacked.

// The quiet line under the "Next up" heading. When a row of the short list
// has a public exploit, the line says so: these CVEs are not on CISA's list
// of attacked ones, but some have a public exploit.
export const NEXT_UP_LINE = 'Severe, and CISA calls them easy to automate with full control. No known attacks.';
export const NEXT_UP_LINE_EXPLOIT =
  'Severe, and CISA calls them easy to automate with full control. Not on CISA’s list of attacked ones, but some have a public exploit.';

// The line of the rows the section holds: the exploit sentence when one of
// them has a public exploit, else the quiet one. Pure.
export function nextUpLine(rows) {
  return (rows || []).some((t) => t && t.exploit === true) ? NEXT_UP_LINE_EXPLOIT : NEXT_UP_LINE;
}

/**
 * The "Next up" part of the answer, or null when the data has no such keys
 * (older data): {total, rows}, the whole of the short list and the first 40
 * of it, highest EPSS first. Pure.
 */
export function nextUpOf(d) {
  if (!d || typeof d.next_total !== 'number' || !Number.isFinite(d.next_total)) return null;
  return {
    total: Math.max(0, Math.trunc(d.next_total)),
    rows: Array.isArray(d.next) ? d.next : [],
  };
}

// The quiet line under the short list: how many severe CVEs are beyond it and
// how many are not rated yet, only the parts above 0. `p2` is the counts' P2
// and `nextTotal` the whole of the short list. Pure.
export function moreLine(counts, nextTotal, unscored) {
  const parts = [];
  const more = (Number(counts && counts.P2) || 0) - (Number(nextTotal) || 0);
  if (more > 0) parts.push(fmtInt(more) + (more === 1 ? ' more is' : ' more are') + ' severe, with no known attacks');
  const notRated = Number(unscored) || 0;
  if (notRated > 0) parts.push(fmtInt(notRated) + (notRated === 1 ? ' is' : ' are') + ' not rated yet');
  return parts.length ? parts.join('. ') + '.' : '';
}

// The line that names the cut of the short list, when the whole is more than
// the list the data holds: "40 of 206 shown, the highest EPSS first.". Pure.
export function shownLine(total, count) {
  const t = Number(total) || 0;
  const n = Number(count) || 0;
  return t > n ? fmtInt(n) + ' of ' + fmtInt(t) + ' shown, the highest EPSS first.' : '';
}

// The rows of the ranked top that one place holds: its accepts values on the
// field the layout arranges by, kind or way.
export function placeItems(layout, rows, place) {
  const by = layout && layout.by === 'way' ? 'way' : 'kind';
  const accepts = (place && place.accepts) || [];
  return (rows || []).filter((t) => accepts.includes(t[by]));
}

// The rows the picture shows: every row one of the places holds, in the
// order of the list. The list beside a layout holds exactly these.
export function pictureRows(layout, rows) {
  if (!layout || !layout.rows) return rows || [];
  const held = new Set();
  for (const line of (layout && layout.rows) || []) {
    for (const place of line) {
      for (const t of placeItems(layout, rows, place)) held.add(t);
    }
  }
  return (rows || []).filter((t) => held.has(t));
}

// The libraries the Dependencies view shows: all of them, each with up to
// two of its packages in the middle column. The list beside the flow holds
// exactly these rows.
export function depsSplit(rows) {
  const libs = (rows || []).filter((t) => typeof t.kind === 'string' && t.kind.startsWith('lib-'));
  return { libs };
}

// The name of a package in the flow: the short name, or the whole name with
// its group when the short name stands for more than one package. A name
// that is too long for the column is cut in the middle; the whole name goes
// with the point, for the hover and the focus.
export function pkgLabel(name, dup) {
  const full = String(name ?? '');
  const short = full.replace(/^.*:/, '');
  const base = dup ? full : short;
  if (base.length > 22) return { text: base.slice(0, 11) + '…' + base.slice(-10), full };
  return { text: base, full };
}