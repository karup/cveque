// The view file: one file that holds a view, so a person can give their view
// to a colleague and it is made and read in the browser, with no server. It
// holds the input and the view, not the results: opened later it is judged
// with the data of that day. Nothing is trusted; the limits give a short
// sentence, unknown fields are ignored, and a newer version is refused.
//
// A view file is:
//   { format: "cveque-view", version: 1, saved, data_date, view,
//     filters, options, environment, cves, repos, note, counts }
//
// The repos are the lines of the last repo check, kept so an opened view
// fills the box again; an older file without them opens as before.

import { readRepoLines } from './repos/address.js';

// The mark of a view file and the version it is written with.
export const VIEW_FORMAT = 'cveque-view';
export const VIEW_VERSION = 1;

// The same limit a saved environment carries: over it, a view file is refused.
export const MAX_VIEW_FILE_LENGTH = 1024 * 1024; // 1 MiB of text
const MAX_NOTE = 500;
const MAX_FIELD = 64;
// The views this version knows. An older view file may name a view that is
// gone (a file saved as the queue): it is not known here, and
// readViewFile falls back to 'environment', so the file still opens as Your
// environment and keeps everything it holds.
const KNOWN_VIEWS = ['latest', 'environment', 'compare', 'list'];

function cutNote(note) {
  if (note == null) return null;
  const text = String(note);
  return text.length > MAX_NOTE ? text.slice(0, MAX_NOTE) : text;
}

// The counts by priority, kept so a view opened later can say how many CVEs
// joined or left each priority since it was saved.
function readCounts(value) {
  if (!value || typeof value !== 'object') return null;
  const out = {};
  let any = false;
  for (const key of ['p1plus', 'p1', 'p2', 'p3', 'p4', 'unscored']) {
    const n = value[key];
    if (typeof n === 'number' && Number.isFinite(n) && n >= 0) {
      out[key] = Math.floor(n);
      any = true;
    }
  }
  return any ? out : null;
}

// The options a view carries: the two limits and the CVSS version. Numbers are
// kept as they are; anything else is left out, so an unknown option is ignored.
function readOptions(value) {
  if (!value || typeof value !== 'object') return null;
  const out = {};
  const cvss = value.cvss_threshold;
  if (typeof cvss === 'number' && cvss >= 0 && cvss <= 10) out.cvss_threshold = cvss;
  const epss = value.epss_threshold;
  if (typeof epss === 'number' && epss >= 0 && epss <= 1) out.epss_threshold = epss;
  const version = value.cvss_version;
  if (version === 2 || version === 3) out.cvss_version = version;
  return Object.keys(out).length ? out : null;
}

// The filters of a view: a plain object of small values, or null. Unknown
// fields are kept as they are given; the page reads only what it knows.
function readFilters(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return value;
}

// The CVE list of a view: a list of strings of a sane length, or null.
function readCves(value) {
  if (!Array.isArray(value)) return null;
  const out = [];
  for (const cve of value) {
    if (typeof cve === 'string' && cve && cve.length <= MAX_FIELD) out.push(cve);
    if (out.length >= 10000) break;
  }
  return out.length ? out : null;
}

// The repo lines of a view, with the same care as the CVE list: a list of
// strings, each whole line a repo for readRepoLines and nothing else, at most
// 200 of them; a line that is no repo is left out. Or null when the file
// holds none or nothing worth keeping.
const MAX_REPO_LINES = 200;

function readRepos(value) {
  if (!Array.isArray(value)) return null;
  const out = [];
  for (const line of value) {
    if (typeof line !== 'string' || line.trim() === '') continue;
    const read = readRepoLines(line);
    if (read.repos.length !== 1 || read.rest !== '') continue;
    out.push(read.repos[0].line);
    if (out.length >= MAX_REPO_LINES) break;
  }
  return out.length ? out : null;
}

/**
 * Build a view file. Takes the pieces of the current view and gives the JSON
 * text, with the mark, the version and the time. The environment is the saved
 * environment file (an object) or null; the cves are the list's ids or null;
 * the repos are the repo lines of the list or null.
 */
export function buildViewFile({
  view,
  filters = null,
  options = null,
  environment = null,
  cves = null,
  repos = null,
  note = null,
  dataDate = null,
  counts = null,
  saved = null,
} = {}) {
  const file = {
    format: VIEW_FORMAT,
    version: VIEW_VERSION,
    saved: saved || new Date().toISOString(),
    data_date: dataDate || null,
    view: KNOWN_VIEWS.includes(view) ? view : 'environment',
    filters: filters || null,
    options: options || null,
    environment: environment || null,
    cves: cves || null,
    repos: repos || null,
    note: cutNote(note),
    counts: counts || null,
  };
  return JSON.stringify(file, null, 2) + '\n';
}

/**
 * Read a view file back. Nothing is trusted: the size, the mark and the
 * version are checked, and a newer version is refused with a sentence. Gives
 * {view, filters, options, environment, cves, repos, note, saved, dataDate,
 * counts}, with null for what the file does not hold.
 */
export function readViewFile(text) {
  if (String(text ?? '').length > MAX_VIEW_FILE_LENGTH) {
    throw new Error('That view file is too large');
  }
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error('That is not valid JSON');
  }
  if (!file || typeof file !== 'object' || Array.isArray(file)) {
    throw new Error('That is not a view file');
  }
  if (file.format !== VIEW_FORMAT) throw new Error('That is not a view file');
  if (typeof file.version !== 'number') {
    throw new Error('That view file has no version');
  }
  if (file.version > VIEW_VERSION) {
    throw new Error('That view file was saved with a newer version');
  }
  const environment =
    file.environment && typeof file.environment === 'object' && !Array.isArray(file.environment)
      ? file.environment
      : null;
  return {
    view: KNOWN_VIEWS.includes(file.view) ? file.view : 'environment',
    filters: readFilters(file.filters),
    options: readOptions(file.options),
    environment,
    cves: readCves(file.cves),
    repos: readRepos(file.repos),
    note: cutNote(file.note),
    saved: typeof file.saved === 'string' ? file.saved : null,
    dataDate: typeof file.data_date === 'string' ? file.data_date : null,
    counts: readCounts(file.counts),
  };
}

// Is this text a view file? Used by the one reader that tells a view file from
// a saved environment, a compose file and a report.
export function isViewFile(text) {
  try {
    const file = JSON.parse(text);
    return !!file && file.format === VIEW_FORMAT;
  } catch {
    return false;
  }
}

// The file name a view saves under, with the day: cveque-view-2026-12-22.json.
// The day is the reader's own local day, not the UTC one: in the evening the
// file must not carry tomorrow's date.
export function viewFileName(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `cveque-view-${y}-${m}-${d}.json`;
}