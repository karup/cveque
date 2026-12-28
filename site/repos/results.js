// The results screen of a repo check: the model behind the rows, the order of
// them, the words of each row and the sentence under the headline. Pure
// functions, no DOM and no fetch; page.js builds the rows and app.js draws the
// headline, the table and the counts.

import { cvesOf, bestStep, harmfulSure } from './fix.js';
import { versionName, repairsText, ownText } from '../version-text.js';
import { fmtInt } from '../logic.js';
import { UNREAD_NOTE_MARK } from './packages.js';

// Whether a repo has an answer to show: it was read, or, without a package
// list, OSV still knows flaws of the project itself (a tag of curl).
export function isChecked(repo) {
  if (!repo) return false;
  if (repo.status === 'ok' || repo.status === 'partial') return true;
  return Array.isArray(repo.findings) && repo.findings.length > 0;
}

// Whether our own data answered for the product of a repo: the product field
// stands and the lookup did not fail. A repo that is a product this way is a
// known row whatever happened to its packages. Pure.
export function productAnswered(repo) {
  const product = repo && repo.product;
  if (!product || typeof product !== 'object') return false;
  return product.failed !== true;
}

// The one rule of "known": the packages were read, or our own data answered
// for the product of the repo. The row, the order, the summary, the headline
// and the clean rule all read this one function. Pure.
export function isKnown(repo) {
  return isChecked(repo) || productAnswered(repo);
}

// The only repo that may be called clean: read in full, a version for every
// package, no note and no flaw of any kind. A product that failed or holds a
// CVE to check by hand is never clean: the data could not say or is not
// certain, so the result promises nothing here.
export function isClean(entry) {
  const repo = entry.repo;
  return (
    repo.status === 'ok' &&
    entry.counts.total === 0 &&
    entry.without.length === 0 &&
    entry.notes.length === 0 &&
    !(repo.noVersion > 0) &&
    !productUnsure(repo)
  );
}

// True when the product a repo is could not be checked, has no version to
// judge the CVEs with, or holds a CVE to check by hand. Pure.
function productUnsure(repo) {
  const product = repo && repo.product;
  if (!product || typeof product !== 'object') return false;
  if (product.failed === true) return true;
  // a product without a version leaves its CVEs to the version: never clean
  if (!product.version) return true;
  return Array.isArray(product.maybe) && product.maybe.length > 0;
}

// True when a checked repo holds packages but not one of them has an exact
// version, so nothing could be checked: no CVE, no harmful package and no
// flaw without a CVE number. The drawing keeps the number of the packages,
// a check their list. Pure, so the row of the list and the first line of the
// card read this one rule.
export function nothingChecked(entry) {
  if (!entry || !entry.checked) return false;
  const repo = entry.repo || {};
  const packages = Array.isArray(repo.packages) ? repo.packages.length : repo.packages || 0;
  if (!(packages > 0) || !(repo.noVersion >= packages)) return false;
  return entry.counts.total === 0 && entry.malware.length === 0 && entry.without.length === 0;
}

// True when a package of this repo was checked: the check was read and not
// every package lacks an exact version (the one rule of nothingChecked). The
// sentence under the headline of the results asks this of every entry, so the
// sentence never stands while no package of any repo was checked. Pure.
export function packagesChecked(entry) {
  if (!entry || !entry.checked) return false;
  return !nothingChecked(entry);
}

// A ref of 7 to 40 hex digits is a commit; any other ref is a tag.
const COMMIT_REF_RE = /^[0-9a-f]{7,}$/i;

// The ids that may stand in an osv.dev address, as ask.js accepts them.
export const ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$/;

// The hour and minute of an ISO time, as the person's clock shows it.
export function clock(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// The quiet ref of a row: "latest" when there is no ref (the branch is not
// known), else "tag <ref>" or "commit <ref>". Pure, so a test reads it.
export function refText(repo) {
  const ref = repo && repo.ref;
  if (typeof ref !== 'string' || ref === '') return 'latest';
  return COMMIT_REF_RE.test(ref) ? 'commit ' + ref : 'tag ' + ref;
}

// A Maven name is group:artifact; the row shows the part after the last ":",
// the table keeps the whole name. Pure, so a test reads it.
export function packageText(name) {
  const text = typeof name === 'string' ? name : '';
  const at = text.lastIndexOf(':');
  return at === -1 ? text : text.slice(at + 1);
}

// The counts of one repo over the ranked rows: the six slots and the total.
// A CVE the ranking does not know counts as not rated yet. Pure.
export function countsOf(repo, advisories, priorityOf) {
  const out = { 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0, total: 0 };
  const per = cvesOf(repo, advisories);
  for (const cve of per.keys()) {
    const priority = typeof priorityOf === 'function' ? priorityOf(cve) : null;
    const key =
      typeof priority === 'string' && priority !== 'total' && Object.prototype.hasOwnProperty.call(out, priority)
        ? priority
        : 'Unscored';
    out[key] += 1;
    out.total += 1;
  }
  return out;
}

// The harmful packages of one repo: the findings whose advisory is marked as
// malware, each name and version once. Every entry carries `sure`: whether the
// advisory's own entries hold this exact version (harmfulSure in fix.js), so
// the page never calls a harmless package that only shares a name with a
// harmful one attacked. Several advisories for one name and version: sure when
// one of them is. Pure.
export function malwareOf(repo, advisories) {
  const out = [];
  const at = new Map();
  const findings = repo && Array.isArray(repo.findings) ? repo.findings : [];
  for (let i = 0; i < findings.length; i++) {
    const finding = findings[i];
    if (!finding || typeof finding !== 'object') continue;
    const advisory = advisories && typeof advisories.get === 'function' ? advisories.get(finding.advisory) : null;
    if (!advisory || advisory.malware !== true) continue;
    const key = String(finding.name) + '\u0000' + String(finding.version);
    const sure = harmfulSure(advisory, finding);
    if (at.has(key)) {
      if (sure) out[at.get(key)].sure = true;
      continue;
    }
    at.set(key, out.length);
    out.push({ name: finding.name, version: finding.version, sure });
  }
  return out;
}

// The line of the harmful names of one repo that are not sure: one name says
// itself ("scheduler-0-13 0.13.0 has the name of a harmful package. Check
// where it comes from."), several stand together as one line with three names
// and the count of the rest ("4 packages have the names of harmful packages:
// eslint-v7, eslint-v9, scheduler-0-13 and 1 more. Check where they come
// from."). Pure, so the row of "Your list" and the card read the one rule.
export function harmfulUnsureText(entries) {
  // two versions of one package are one name
  const byName = new Map();
  for (const m of Array.isArray(entries) ? entries : []) {
    const name = packageText(m && m.name);
    byName.set(name, byName.has(name) ? '' : (m && m.version) || '');
  }
  const list = [...byName.keys()];
  if (list.length === 0) return '';
  if (list.length === 1) {
    const version = byName.get(list[0]);
    return (
      list[0] + (version ? ' ' + version : '') + ' has the name of a harmful package. Check where it comes from.'
    );
  }
  const shown = list.slice(0, 3);
  const more = list.length - shown.length;
  const names =
    more > 0
      ? shown.join(', ') + ' and ' + fmtInt(more) + ' more'
      : shown.slice(0, -1).join(', ') + ' and ' + shown[shown.length - 1];
  return fmtInt(list.length) + ' packages have the names of harmful packages: ' + names + '. Check where they come from.';
}

// Whether a check holds a repo that GitHub's own list gave (the SBOM, read
// without a tag: the result carries source 'github') and that has a
// CVE or a harmful name: the results then say that GitHub's lists also count
// test and example folders. Pure.
export function githubListHolds(entries) {
  for (const entry of Array.isArray(entries) ? entries : []) {
    const repo = entry && entry.repo;
    if (!repo || repo.source !== 'github') continue;
    if ((entry.counts && entry.counts.total > 0) || (entry.malware && entry.malware.length > 0)) return true;
  }
  return false;
}

const moreUrgent = (a, b) => (a['P1+'] - b['P1+'] || a.P1 - b.P1) > 0;

// The first line of a project whose own CVEs stand in the list: the update the
// library names, its repairs and the CVEs it still has, in the words of the
// environment page. Nothing here works a version out from the CVEs. Pure.
function ownLine(own) {
  const repairs = repairsText(own.update);
  const still = ownText(own.update);
  return {
    lead: 'First: update ' + own.name + ' itself to ' + versionName(own.update) + '.',
    rest: (repairs ? ' ' + repairs.charAt(0).toUpperCase() + repairs.slice(1) + '.' : '') + (still ? ' ' + still : ''),
  };
}

// The first line of a checked row: the update that helps most, in the words of
// the task, as { lead, rest } with the lead in bold; or { plain } when there is
// no step; or null when the row has nothing to say here. Pure.
export function firstLineText(entry) {
  const step = entry.step;
  // a project whose own CVEs are more urgent than the ones the package's
  // update clears comes first
  if (step && entry.ownStep && moreUrgent(entry.ownStep.counts, step.counts)) return ownLine(entry.ownStep);
  if (step) {
    const among = [];
    if (step.counts['P1+'] > 0) among.push(fmtInt(step.counts['P1+']) + ' P1+');
    if (step.counts.P1 > 0) among.push(fmtInt(step.counts.P1) + ' P1');
    return {
      lead: 'First: update ' + packageText(step.name) + ' ' + step.version + ' to ' + step.to + '.',
      rest:
        ' It clears ' +
        fmtInt(step.clears) +
        (step.clears === 1 ? ' CVE' : ' CVEs') +
        (among.length > 0 ? ', among them ' + among.join(' and ') : '') +
        '.',
    };
  }
  if (entry.ownStep) return ownLine(entry.ownStep);
  if (entry.counts.total > 0) {
    // a product without a version waits for its tag: the line above says so,
    // and nobody knows yet whether a newer release exists
    if (entry.ownOnly && entry.repo.product && !entry.repo.product.version) return null;
    // for flaws of the project itself the data names no version that repairs
    return { plain: entry.ownOnly ? 'These are flaws of the project itself: look for a newer release.' : 'No fixed version is known yet.' };
  }
  if (isClean(entry)) return { plain: 'No known CVEs.' };
  // beside "Harmful package" a line about CVEs would only calm; and the words
  // "nothing could be checked" never stand on a row with a product
  if (entry.known && entry.malware.length === 0 && !productAnswered(entry.repo)) {
    return {
      plain: nothingChecked(entry)
        ? 'Nothing could be checked: no package has an exact version.'
        : 'No CVE found in what could be checked.',
    };
  }
  return null;
}

// The note of the package lists a repo holds but the page cannot read, when
// the repo has one: the notes of the check that name unread lists ("Not
// read: mix.lock (Elixir)."), or ''. Pure, so a row and a card read the one
// rule of "which note is it".
export function unreadNoteText(repo) {
  const notes = Array.isArray(repo && repo.notes) ? repo.notes : [];
  for (const note of notes) {
    if (typeof note === 'string' && note.slice(0, UNREAD_NOTE_MARK.length) === UNREAD_NOTE_MARK) return note;
  }
  return '';
}

// What happened to the packages of a repo, in one quiet line: the two shapes
// of a list that was not read, and the same shape for every other state. The
// words "nothing could be checked" never stand here, save the sentence of a
// repo that holds unread lists and no packages at all, which names them. Pure.
export function packagesLine(repo) {
  if (repo && repo.status === 'no-packages') {
    return unreadNoteText(repo) || 'Its packages: no package list found.';
  }
  return 'Its packages were not checked: ' + notCheckedText(repo);
}

// The quiet lines of a checked row: the packages and the ones without an exact
// version, and the notes of a repo that was not checked in full. The flaws
// without a CVE number stand as their own opener beside the row. Pure.
export function quietLines(entry) {
  const out = [];
  const repo = entry.repo;
  // a row whose product our data answered for keeps its package state as one
  // quiet line, in the words of packagesLine, whatever the repo check did
  if (repo.status !== 'ok' && repo.status !== 'partial') {
    return [packagesLine(repo)];
  }
  // a drawing keeps the number of the packages, a check their list
  const packages = Array.isArray(repo.packages) ? repo.packages.length : repo.packages || 0;
  let line = fmtInt(packages) + (packages === 1 ? ' package' : ' packages');
  if (repo.noVersion > 0) {
    line += ', ' + fmtInt(repo.noVersion) + ' without an exact version: check by hand';
  }
  out.push(line);
  if (repo.status === 'partial') {
    for (const note of Array.isArray(repo.notes) ? repo.notes : []) out.push(String(note));
  }
  return out;
}

// Why a repo that was not checked says it: the words of the row, one per
// state, with the ref of a no-ref and the hour of a limit. Pure.
export function notCheckedText(repo) {
  switch (repo && repo.status) {
    case 'not-found':
      return 'GitHub does not show this repo: it is private or the name is wrong.';
    case 'no-ref':
      return (
        'This repo has no tag or commit' +
        (typeof repo.ref === 'string' && repo.ref !== '' ? ' "' + repo.ref + '"' : '') +
        '.'
      );
    case 'no-packages':
      // the check ran and GitHub answered: there was no package list to read,
      // so the row and the card say that, never "Not checked"; a repo that
      // holds lists the page cannot read names them, for "No package list
      // found" would be false (task 108)
      return unreadNoteText(repo) || 'No package list found, so nothing could be checked.';
    case 'limit':
      return (
        'GitHub allows 60 questions an hour.' +
        (repo.limitUntil ? ' Try again after ' + clock(repo.limitUntil) + '.' : '')
      );
    case 'too-many':
      return 'Only 50 repos at once.';
    default:
      return 'GitHub did not answer.';
  }
}

// Whether a repo that was not checked may be asked again: the limit and the
// failure are the two states a second ask can repair. Pure.
export function canRest(repo) {
  return !!repo && (repo.status === 'limit' || repo.status === 'failed');
}

// The update of the project itself, as the library names it for the version of
// the tag, with the P1+ and P1 among its certain CVEs: { name, update, counts }
// or null when the library names none. Pure.
function ownStepOf(repo, priorityOf) {
  const product = repo && repo.product;
  if (!product || product.failed === true || !product.update || !product.update.version) return null;
  const counts = { 'P1+': 0, P1: 0 };
  for (const entry of product.sure || []) {
    const priority = priorityOf(entry.cve);
    if (priority in counts) counts[priority] += 1;
  }
  return { name: String(repo.name || ''), update: product.update, counts };
}

// One entry per asked repo: what the row shows. Pure.
function entryOf(repo, check, priorityOf) {
  const advisories = check.advisories;
  const without = cvesOf(repo, advisories).withoutCve;
  const entry = {
    repo,
    key: repo.key,
    checked: isChecked(repo),
    known: isKnown(repo),
    counts: countsOf(repo, advisories, priorityOf),
    malware: malwareOf(repo, advisories),
    without,
    notes: Array.isArray(repo.notes) ? repo.notes : [],
    step: null,
    first: null,
    ownStep: ownStepOf(repo, priorityOf),
  };
  entry.ownOnly = [...cvesOf(repo, advisories).values()].every((rows) => rows.every((row) => row.own));
  entry.step = bestStep(repo, advisories, priorityOf);
  entry.first = firstLineText(entry);
  entry.quiet = entry.known ? quietLines(entry) : [];
  return entry;
}

// The order of the rows: the sure harmful packages first of all, then the
// known repos by most P1+, then P1, then P2, then the name, and the repos that
// are neither known last by their name. A repo with only names that are not
// sure stands among the known repos, never before a repo with attacked CVEs:
// its names may be harmless ones that only share a name. Pure, so a
// test holds the order.
export function orderEntries(entries) {
  const byName = (a, b) =>
    String(a.repo.name).toLowerCase() < String(b.repo.name).toLowerCase()
      ? -1
      : String(a.repo.name).toLowerCase() > String(b.repo.name).toLowerCase()
        ? 1
        : String(a.key) < String(b.key)
          ? -1
          : 1;
  const sureHarmful = (e) => e.malware.some((m) => m && m.sure !== false);
  const harmful = entries.filter(sureHarmful).sort(byName);
  const checked = entries
    .filter((e) => e.known && !sureHarmful(e))
    .sort(
      (a, b) =>
        b.counts['P1+'] - a.counts['P1+'] ||
        b.counts.P1 - a.counts.P1 ||
        b.counts.P2 - a.counts.P2 ||
        byName(a, b)
    );
  const unchecked = entries.filter((e) => !e.known).sort(byName);
  return harmful.concat(checked, unchecked);
}

// The name of a repo as the words show it: "flask", or as much more as it takes
// to tell it from another asked repo: "pallets/flask" beside a fork, "flask
// 2.2.0" beside another state of the same repo. Pure.
export function repoNameText(repo, repos) {
  const low = (r, key) => String((r && r[key]) || '').toLowerCase();
  const name = String((repo && repo.name) || '');
  const twins = (Array.isArray(repos) ? repos : []).filter((r) => r !== repo && low(r, 'name') === name.toLowerCase());
  const fork = twins.some((r) => low(r, 'owner') !== low(repo, 'owner'));
  const state = twins.some((r) => low(r, 'owner') === low(repo, 'owner'));
  return (fork ? repo.owner + '/' : '') + name + (state ? ' ' + (repo.ref || 'latest') : '');
}

// The repos of a check by key, for the words of the packages. Pure.
export function repoByKey(repos) {
  const out = new Map();
  for (const repo of Array.isArray(repos) ? repos : []) {
    if (repo) out.set(repo.key, repo);
  }
  return out;
}

// The repos of one package as the words show them: the one name, "a and b",
// "a, b and c", or the count over three ("5 repos"), the names of a longer
// list standing in the row's detail. Pure.
export function repoListOf(keys, byKey, max = 3) {
  const all = byKey instanceof Map ? Array.from(byKey.values()) : [];
  const names = [];
  for (const key of Array.isArray(keys) ? keys : []) {
    const repo = byKey instanceof Map ? byKey.get(key) : null;
    names.push(repo ? repoNameText(repo, all) : String(key));
  }
  if (names.length > max) return fmtInt(names.length) + ' repos';
  if (names.length < 2) return names.join('');
  return names.slice(0, -1).join(', ') + ' and ' + names[names.length - 1];
}

// The name of a flaw of the project itself: the repo it stands in ("curl"),
// from the repos of the row or, when the key is unknown, the last part of its
// name. Pure.
export function ownNameOf(row, byKey) {
  const repo = byKey instanceof Map ? byKey.get(row && row.repos && row.repos[0]) : null;
  if (repo) return String(repo.name);
  const name = String((row && row.name) || '');
  const at = name.lastIndexOf('/');
  return at === -1 ? name : name.slice(at + 1);
}

// The line under a package: the fixed version and the repos that hold it;
// "No fixed version known" when the data names no version; and the advice of
// the project itself, for a flaw of its own which no version repairs, unless
// the answer of the lookup names a fixed version for it, in which case it stands the way a package's fixed version stands. Pure.
export function fixedLine(row, byKey, max) {
  if (row.own && row.fixed == null) return 'Look for a newer release';
  const fix = row.fixed == null ? 'No fixed version known' : 'Fixed in ' + row.fixed;
  return fix + ', in ' + repoListOf(row.repos, byKey, max);
}

// The rows of the pressed repo first, then the rest, each once. Pure.
export function orderPackages(rows, pressedKey) {
  const list = Array.isArray(rows) ? rows : [];
  if (!pressedKey) return list.slice();
  const holds = (row) => !!row.repos && row.repos.indexOf(pressedKey) !== -1;
  return list.filter(holds).concat(list.filter((row) => !holds(row)));
}

// The packages of one CVE as the column shows them: the first package in bold
// with how many more, and the fixed line under it; the rows of the pressed
// repo first. { lead, sub, more }, or null when the CVE is in no repo. Pure.
export function packageCell(rows, byKey, pressedKey) {
  const list = orderPackages(rows, pressedKey);
  if (list.length === 0) return null;
  const first = list[0];
  return {
    lead: first.own ? ownNameOf(first, byKey) + ' itself' : String(first.name) + ' ' + first.version,
    sub: fixedLine(first, byKey),
    more: list.length > 1 ? 'and ' + (list.length - 1) + ' more' : null,
  };
}

// The search text of one CVE's packages: the package names, whole and short,
// and the repos that hold them, so the filter finds a row by its package or
// by its repo. Pure, and worked out once per answer, not per key press.
export function packageHay(rows, byKey) {
  const parts = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    parts.push(String(row.name), packageText(row.name));
    for (const key of (row && row.repos) || []) {
      const repo = byKey instanceof Map ? byKey.get(key) : null;
      if (repo) parts.push(String(repo.name));
    }
  }
  return parts.join(' ');
}

// The lines of the "In your repos" part of the detail: one per package, its
// name with its version and the line under it, as the column shows them. Pure.
export function repoPartLines(rows, byKey) {
  const out = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    out.push({
      name: row.own ? ownNameOf(row, byKey) + ' itself' : String(row.name) + ' ' + row.version,
      detail: fixedLine(row, byKey, Infinity), // every repo by name
    });
  }
  return out;
}

// The export cells of one CVE row: the packages, their versions, their fixed
// versions and their repos, each a list with one entry per package, and null
// where the data names none. Pure.
export function repoExportCells(rows, byKey) {
  const all = byKey instanceof Map ? Array.from(byKey.values()) : [];
  const packages = [];
  const versions = [];
  const fixed = [];
  const repos = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    packages.push(row.own ? ownNameOf(row, byKey) : String(row.name));
    versions.push(row.version == null ? null : String(row.version));
    fixed.push(row.fixed == null ? null : String(row.fixed));
    for (const key of (row && row.repos) || []) {
      const repo = byKey instanceof Map ? byKey.get(key) : null;
      const label = repo ? repoNameText(repo, all) : String(key);
      if (repos.indexOf(label) === -1) repos.push(label);
    }
  }
  return { packages, versions, fixed, repos };
}

// The name of the headline: the worst known repo that has a P1+ or a P1, in
// the order of the rows; its name, with the ref when another asked repo shares
// the name. null when no repo has either. Pure.
export function headlineRepo(entries) {
  const worst = entries.find((e) => e.known && (e.counts['P1+'] > 0 || e.counts.P1 > 0));
  if (!worst) return null;
  return { name: repoNameText(worst.repo, entries.map((e) => e.repo)) };
}

// The sentence under the headline: the repos, the known and the not, the
// CVEs and the attacked ones, and the ids of the box that are not in the repos.
// Pure, so a test reads every form of it.
export function summaryLine(entries, submitted, attacked, extra) {
  const n = entries.length;
  let checked = 0;
  for (const e of entries) if (e.known) checked += 1;
  return (
    fmtInt(n) +
    (n === 1 ? ' repo: ' : ' repos: ') +
    fmtInt(checked) +
    ' checked, ' +
    fmtInt(n - checked) +
    ' not. ' +
    fmtInt(submitted) +
    (submitted === 1 ? ' CVE, attackers use ' : ' CVEs, attackers use ') +
    fmtInt(attacked) +
    ' of them' +
    (extra > 0 ? ', ' + fmtInt(extra) + ' more from your list' : '') +
    '.'
  );
}

// The model of one check: the entries in the order of the rows, and the set of
// the CVEs the repos hold, for the extra ids of the box. Pure.
export function repoModel(check, rows) {
  const byCve = new Map();
  for (const row of Array.isArray(rows) ? rows : []) byCve.set(row.cve, row.priority);
  const priorityOf = (cve) => (byCve.has(cve) ? byCve.get(cve) : null);
  const repos = check && Array.isArray(check.repos) ? check.repos : [];
  const entries = repos.map((repo) => entryOf(repo, check, priorityOf));
  const ordered = orderEntries(entries);
  const repoCves = new Set();
  for (const repo of repos) for (const cve of cvesOf(repo, check.advisories).keys()) repoCves.add(cve);
  return { entries: ordered, repoCves };
}
