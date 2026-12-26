// The results screen of a repo check: the model behind the rows, the order of
// them, the words of each row and the sentence under the headline. Pure
// functions, no DOM and no fetch; page.js builds the rows and app.js draws the
// headline, the table and the counts.

import { cvesOf, bestStep } from './fix.js';
import { fmtInt } from '../logic.js';

// Whether a repo has an answer to show: it was read, or, without a package
// list, OSV still knows flaws of the project itself (a tag of curl).
export function isChecked(repo) {
  if (!repo) return false;
  if (repo.status === 'ok' || repo.status === 'partial') return true;
  return Array.isArray(repo.findings) && repo.findings.length > 0;
}

// The only repo that may be called clean: read in full, a version for every
// package, no note and no flaw of any kind.
export function isClean(entry) {
  const repo = entry.repo;
  return (
    repo.status === 'ok' &&
    entry.counts.total === 0 &&
    entry.without.length === 0 &&
    entry.notes.length === 0 &&
    !(repo.noVersion > 0)
  );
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
// malware, each name and version once. Pure.
export function malwareOf(repo, advisories) {
  const out = [];
  const seen = new Set();
  const findings = repo && Array.isArray(repo.findings) ? repo.findings : [];
  for (let i = 0; i < findings.length; i++) {
    const finding = findings[i];
    if (!finding || typeof finding !== 'object') continue;
    const advisory = advisories && typeof advisories.get === 'function' ? advisories.get(finding.advisory) : null;
    if (!advisory || advisory.malware !== true) continue;
    const key = String(finding.name) + '\u0000' + String(finding.version);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: finding.name, version: finding.version });
  }
  return out;
}

// The first line of a checked row: the update that helps most, in the words of
// the task, as { lead, rest } with the lead in bold; or { plain } when there is
// no step; or null when the row has nothing to say here. Pure.
export function firstLineText(entry) {
  const step = entry.step;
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
  if (entry.counts.total > 0) {
    // for flaws of the project itself the data names no version that repairs
    return { plain: entry.ownOnly ? 'These are flaws of the project itself: look for a newer release.' : 'No fixed version is known yet.' };
  }
  if (isClean(entry)) return { plain: 'No known CVEs.' };
  // beside "Harmful package" a line about CVEs would only calm
  return entry.checked && entry.malware.length === 0 ? { plain: 'No CVE found in what could be checked.' } : null;
}

// The quiet lines of a checked row: the packages and the ones without an exact
// version, and the notes of a repo that was not checked in full. The flaws
// without a CVE number stand as their own opener beside the row. Pure.
export function quietLines(entry) {
  const out = [];
  const repo = entry.repo;
  if (repo.status !== 'ok' && repo.status !== 'partial') {
    return [notCheckedText(repo)];
  }
  const packages = Array.isArray(repo.packages) ? repo.packages.length : 0;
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
      return 'No package list found in this repo.';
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

// One entry per asked repo: what the row shows. Pure.
function entryOf(repo, check, priorityOf) {
  const advisories = check.advisories;
  const without = cvesOf(repo, advisories).withoutCve;
  const entry = {
    repo,
    key: repo.key,
    checked: isChecked(repo),
    counts: countsOf(repo, advisories, priorityOf),
    malware: malwareOf(repo, advisories),
    without,
    notes: Array.isArray(repo.notes) ? repo.notes : [],
    step: null,
    first: null,
  };
  entry.ownOnly = [...cvesOf(repo, advisories).values()].every((rows) => rows.every((row) => row.own));
  entry.step = bestStep(repo, advisories, priorityOf);
  entry.first = firstLineText(entry);
  entry.quiet = entry.checked ? quietLines(entry) : [];
  return entry;
}

// The order of the rows: the harmful packages first of all, then the checked
// repos by most P1+, then P1, then P2, then the name, and the repos that were
// not checked last by their name. Pure, so a test holds the order.
export function orderEntries(entries) {
  const byName = (a, b) =>
    String(a.repo.name).toLowerCase() < String(b.repo.name).toLowerCase()
      ? -1
      : String(a.repo.name).toLowerCase() > String(b.repo.name).toLowerCase()
        ? 1
        : String(a.key) < String(b.key)
          ? -1
          : 1;
  const harmful = entries.filter((e) => e.malware.length > 0).sort(byName);
  const checked = entries
    .filter((e) => e.checked && e.malware.length === 0)
    .sort(
      (a, b) =>
        b.counts['P1+'] - a.counts['P1+'] ||
        b.counts.P1 - a.counts.P1 ||
        b.counts.P2 - a.counts.P2 ||
        byName(a, b)
    );
  const unchecked = entries.filter((e) => !e.checked).sort(byName);
  return harmful.concat(checked, unchecked);
}

// The name of the headline: the worst repo that has a P1+ or a P1, in the
// order of the rows; its name, with the ref when another asked repo shares the
// name. null when no repo has either. Pure.
export function headlineRepo(entries) {
  const worst = entries.find((e) => e.checked && (e.counts['P1+'] > 0 || e.counts.P1 > 0));
  if (!worst) return null;
  const name = String(worst.repo.name);
  const shared = entries.some(
    (e) => e !== worst && String(e.repo.name).toLowerCase() === name.toLowerCase()
  );
  const ref = shared && typeof worst.repo.ref === 'string' && worst.repo.ref !== '' ? ' ' + worst.repo.ref : '';
  return { name: name + ref };
}

// The sentence under the headline: the repos, the checked and the not, the
// CVEs and the attacked ones, and the ids of the box that are not in the repos.
// Pure, so a test reads every form of it.
export function summaryLine(entries, submitted, attacked, extra) {
  const n = entries.length;
  let checked = 0;
  for (const e of entries) if (e.checked) checked += 1;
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
