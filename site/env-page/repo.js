// The repo systems on the environment page: the branch sign and the name a
// person reads, the card and the list details, the check line with its Stop,
// and the words of the rows. The rules stay in site/env and site/repos; this
// file only draws them, and it holds the pace of the check line: at most four
// draws a second, and only that line.

import { el, svgEl, fmtInt, toast } from './dom.js';
import {
  repoNameText,
  firstLineText,
  quietLines,
  notCheckedText,
  packageText,
  packagesLine,
  isClean,
  nothingChecked,
  clock,
  harmfulUnsureText,
} from '../repos/results.js';
import { tagExampleOf } from '../repos/product.js';
import { setRepoRef } from '../env/graph.js';
import { repoKey, isRepoAddress } from '../repos/address.js';
import { tileStateText } from './clean.js';
import { removeButton } from './details.js';

// The branch sign of a repo system: a line icon in the style of the others.
export function branchIcon() {
  const box = el('span', 'icon');
  box.setAttribute('aria-hidden', 'true');
  const svg = svgEl('svg', { viewBox: '0 0 24 24' });
  const line = {
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 1.6,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
  };
  svg.append(svgEl('path', Object.assign({ d: 'M6 6v12' }, line)));
  svg.append(svgEl('circle', Object.assign({ cx: 6, cy: 4.4, r: 2.2 }, line)));
  svg.append(svgEl('circle', Object.assign({ cx: 6, cy: 19.6, r: 2.2 }, line)));
  svg.append(svgEl('circle', Object.assign({ cx: 18, cy: 6.4, r: 2.2 }, line)));
  svg.append(svgEl('path', Object.assign({ d: 'M18 8.6a9 9 0 0 1-9 9' }, line)));
  box.append(svg);
  return box;
}

// The repo systems of a drawing, in drawing order.
export function repoSystems(st) {
  return ((st && st.drawing && st.drawing.systems) || []).filter((s) => s.repo);
}

// The name a person reads: the repo's name, and as much more as it takes to
// tell it from another repo of the drawing beside it (the fork, the ref).
export function displayName(st, system) {
  if (!system) return '';
  if (!system.repo) return system.name || '';
  return repoNameText(
    system.repo,
    repoSystems(st).map((s) => s.repo)
  );
}

const DAY = 86400000;
function dayStart(time) {
  const d = new Date(time);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

// The days since the check ran, by whole days: 0 on the day itself, negative
// for a check of tomorrow. null when there is no readable check. Pure, and the
// one rule of "days since", so a test reads it.
export function checkedDaysAgo(repo, now) {
  const at = repo && repo.checked ? new Date(repo.checked) : null;
  if (!at || Number.isNaN(at.getTime())) return null;
  return Math.round((dayStart(now === undefined ? Date.now() : now) - dayStart(at.getTime())) / DAY);
}

// When the check ran, as the card says it: the hour today, the days since, and
// the warning once the days grow past a week. Pure, so a test reads it.
export function checkedLine(repo, now) {
  const days = checkedDaysAgo(repo, now);
  if (days === null) return '';
  if (days <= 0) return 'Checked today, ' + clock(repo.checked) + '.';
  if (days === 1) return 'Checked yesterday.';
  if (days <= 7) return 'Checked ' + days + ' days ago.';
  return 'Checked ' + days + ' days ago. New flaws may be missing.';
}

// One step of the ask, in the words of the check line. Pure.
export function progressText(step, done, total) {
  if (step === 'github') return 'asking GitHub, ' + fmtInt(done) + ' of ' + fmtInt(total) + ' repos';
  if (step === 'osv') return 'asking OSV, ' + fmtInt(done) + ' of ' + fmtInt(total) + ' packages';
  return 'reading ' + fmtInt(done) + ' of ' + fmtInt(total) + ' advisories';
}

// The line of the page while a check runs: "Checking juice-shop: asking OSV,
// 500 of 1,900 packages". Pure.
export function checkLineText(names, step, done, total) {
  const who = names.length === 1 ? names[0] : fmtInt(names.length) + ' repos';
  return 'Checking ' + who + ': ' + progressText(step, done, total);
}

// The entry of the words of site/repos/results.js, read on the drawing's own
// repo: the first line and the quiet lines of the card are theirs, never a
// second set of rules. Pure.
export function entryFor(st, system) {
  const repo = (system && system.repo) || {};
  const rows = Array.isArray(repo.cves) ? repo.cves : [];
  const checked =
    repo.status === 'ok' ||
    repo.status === 'partial' ||
    rows.length > 0 ||
    (repo.without || 0) > 0 ||
    ((repo.harmful || []).length > 0);
  return {
    repo,
    checked,
    // the drawing's repo system holds no product: the words of site/repos/
    // results.js read one rule of "known", and here it is checked
    known: checked,
    // the rows of the check, not the judged findings: while our own data has
    // not answered yet there are none, and the card must not say "No known CVEs"
    // (a CVE of two packages has two rows and counts once)
    counts: { total: new Set(rows.map((r) => r[0])).size },
    malware: Array.isArray(repo.harmful) ? repo.harmful : [],
    // only whether there are any: the words need no more
    without: (repo.without || 0) > 0 || (repo.more || 0) > 0 ? [true] : [],
    notes: Array.isArray(repo.notes) ? repo.notes : [],
    ownOnly: rows.length > 0 && rows.every((r) => r[1] === ''),
    // the step keeps the counts the results screen would give; the drawing
    // holds no priorities per step, so the among clause stays out
    step: repo.step ? Object.assign({}, repo.step, { counts: { 'P1+': 0, P1: 0 } }) : null,
  };
}

// The version of one CVE's first package, from the drawing's own rows.
export function rowVersion(system, finding) {
  const rows = (system && system.repo && system.repo.cves) || [];
  for (const r of rows) {
    if (r[0] === finding.cve && r[1] === (finding.pkg || '')) return r[2] == null ? null : r[2];
  }
  return null;
}

// "tar 6.2.1": the package of one finding with its version. Pure.
export function rowPkgText(system, finding) {
  if (!finding || !finding.pkg) return '';
  const v = rowVersion(system, finding);
  return packageText(finding.pkg) + (v ? ' ' + v : '');
}

// The fixed part of a row: "fixed in 8.0.0", or the words of the results
// screen when the data names none. Pure.
export function rowFixedText(st, system, finding) {
  const fixed = st && st.fixedIn ? st.fixedIn.get(system.id + '\u0000' + finding.cve) : null;
  return fixed ? 'fixed in ' + fixed : 'no fixed version known';
}

// The quiet line of a CVE row on the card: "tar 6.2.1, fixed in 8.0.0", and
// how many more packages hold it; one that is not certain says "check by
// hand". Pure.
export function cardRowWhere(st, system, finding) {
  // nobody knows yet whether it applies, so no word about a fixed version
  if (finding.sure === false) return (finding.pkg ? rowPkgText(system, finding) + ', ' : '') + 'check by hand';
  if (!finding.pkg) return 'the project itself, ' + rowFixedText(st, system, finding);
  const also = finding.also ? ', and ' + fmtInt(finding.also) + ' more' : '';
  return rowPkgText(system, finding) + ', ' + rowFixedText(st, system, finding) + also;
}

// The line of a list beside the drawing and of the "Fix first" rows:
// "juice-shop · tar 6.2.1". Pure.
export function listRowWhere(st, system, finding) {
  const name = displayName(st, system);
  if (!finding.pkg) return name + ' itself';
  return name + ' · ' + rowPkgText(system, finding);
}

// The line of the CVE panel: the package, the fixed version and the repo.
// Pure.
export function panelRepoText(st, system, finding) {
  const repo = system.repo;
  const where = repo.owner + '/' + repo.name;
  if (!finding.pkg) return 'a flaw of the project itself, in ' + where + '.';
  return rowPkgText(system, finding) + ', ' + rowFixedText(st, system, finding) + ', in ' + where + '.';
}

// The line of the card that says the repo is a product, right under the tag
// field: what the repo is, what its CVEs wait for, or why the data gave no
// answer for them. `product` is the store's {id, name, version, state}, `ref`
// the tag of the repo and `example` a tag to show a person. Pure, so a test
// reads every state of it.
export function productLineText(product, ref, example) {
  const who = 'This repo is ' + product.name + ' itself';
  if (product.state === 'waiting') return who + '. Reading its CVEs.';
  if (product.state === 'failed' || product.state === 'too_many') {
    return who + ', but our own data gave no answer for its CVEs.';
  }
  if (product.version) {
    return who + ', version ' + product.version + '. ' + product.name + "'s own CVEs are in this list too.";
  }
  if (ref) return who + ', but "' + ref + '" names no version. Give a release tag, like ' + example + '.';
  return who + '. Which of its CVEs apply depends on the version: give a tag, like ' + example + '.';
}

// The one line about the packages of a repo that is a product, so it never
// contradicts the list of CVEs below it: its packages, and their own state,
// and never a word for the whole repo. `entry` is the entry of entryFor. Pure.
export function packagesLineText(entry) {
  if (!entry.checked) {
    // a check that found no package list, or that failed, says so
    return entry.repo && entry.repo.status ? packagesLine(entry.repo) : 'Its packages: not checked yet.';
  }
  if (isClean(entry)) return 'Its packages: no known CVEs.';
  if (nothingChecked(entry)) {
    return 'Its packages: nothing could be checked, no package has an exact version.';
  }
  return 'Its packages: no CVE found in what could be checked.';
}

// The state of a repo system in words, with the first letter raised as the
// list rows carry it; the rule is clean.js's, never a second one. `entry` is
// the entry of entryFor on the drawing's own repo, so the tile and the row
// tell the one story of the list of the repos.
export function stateLine(info, counts, entry) {
  const text = tileStateText(info, counts, entry);
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : '';
}

// The tag field: "Tag or commit" with the placeholder "latest", in the place
// of the Version field. A changed tag does not ask: the store empties the old
// result, so the card says "Not checked yet" and the button says "Check".
export function refField(ctx, st, system, opts = {}) {
  const lab = el('label', 'sys-ver');
  if (opts.label) lab.append(el('span', 'sys-ver-name', 'Tag or commit'));
  const input = el('input');
  input.type = 'text';
  input.placeholder = 'latest';
  input.value = (system.repo && system.repo.ref) || '';
  input.dataset.focusKey = (opts.key || '') + 'ref-' + system.id;
  input.setAttribute('aria-label', 'Tag or commit of ' + displayName(st, system));
  input.addEventListener('change', () => {
    const value = input.value.trim();
    const drawing = ctx.store.state.drawing;
    const current = drawing.systems.find((s) => s.id === system.id);
    if (!current || !current.repo || (current.repo.ref || '') === value) return;
    const name = displayName(st, current);
    if (setRepoRef(drawing, system.id, value || null) === drawing) {
      // the text stays, so it can be put right
      toast(
        isRepoAddress(current.repo.owner, current.repo.name, value || null)
          ? 'This repo is there already with "' + (value || 'latest') + '".'
          : '"' + value + '" is no tag or commit.'
      );
      input.setAttribute('aria-invalid', 'true');
      return;
    }
    ctx.setDrawing(
      (drawing) => setRepoRef(drawing, system.id, value || null),
      value ? name + ' tag ' + value : name + ' tag cleared'
    );
  });
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      input.blur();
    }
  });
  lab.append(input);
  return lab;
}

// The state the store gives a system: "checking", "failed", "ok" and so on.
function stateOf(st, system) {
  const info = st.systemInfo && st.systemInfo.get(system.id);
  return info ? info.state : '';
}

// The check button of the card and of the list details: "Check" while the
// repo was not checked, "Check again" once it was, and nothing while the
// check runs.
export function checkButton(ctx, st, system) {
  if (stateOf(st, system) === 'checking') return null;
  const entry = entryFor(st, system);
  const button = el('button', 'btn', entry.checked ? 'Check again' : 'Check');
  button.type = 'button';
  button.dataset.focusKey = 'check-' + system.id;
  button.addEventListener('click', () => ctx.repo.check([system.id]));
  return button;
}

// The lines of the card and of the details above the reach line: the repo
// address as a link, and when the check ran or why it did not.
export function headLines(ctx, st, system) {
  const out = [];
  const repo = system.repo || {};
  const p = el('p', 'map-card-line');
  p.append(document.createTextNode('GitHub repo '));
  const link = el('a', null, repo.owner + '/' + repo.name);
  link.href = 'https://github.com/' + encodeURIComponent(repo.owner || '') + '/' + encodeURIComponent(repo.name || '');
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  p.append(link, document.createTextNode('.'));
  out.push(p);
  const entry = entryFor(st, system);
  let line;
  if (stateOf(st, system) === 'checking') line = 'Being checked…';
  else if (entry.checked) line = checkedLine(repo);
  else if (repo.status) line = notCheckedText(repo);
  else {
    // a repo that is a product: its CVEs are known, only its packages wait,
    // and the line under the tag field says that
    const info = st.systemInfo && st.systemInfo.get(system.id);
    line = info && info.product ? '' : 'Not checked yet';
  }
  if (line) out.push(el('p', 'map-card-line', line));
  return out;
}

// The lines of the card and of the details under the reach line: the tag
// field, the harmful packages first and in red, the first update, the flaws
// without a CVE number, the notes of a partial check or the reason of a check
// that did not read, and the check button.
export function bodyNodes(ctx, st, system, opts = {}) {
  const out = [];
  const repo = system.repo || {};
  out.push(refField(ctx, st, system, { label: true, key: opts.key || 'card-' }));
  // a repo that is a product says so right under the tag field, with the
  // reason its CVEs wait, and "Try again" when the data gave no answer
  const info = st.systemInfo && st.systemInfo.get(system.id);
  const product = info && info.product;
  if (product) {
    const p = el('p', 'map-card-line');
    p.append(
      document.createTextNode(
        productLineText(product, repo.ref, tagExampleOf(st.environment && st.environment.products, product))
      )
    );
    if (product.state === 'failed' || product.state === 'too_many') {
      p.append(document.createTextNode(' '));
      const retry = el('button', 'link', 'Try again');
      retry.type = 'button';
      retry.dataset.focusKey = (opts.key || 'card-') + 'product-retry-' + system.id;
      retry.addEventListener('click', () => ctx.store.retry(system.id));
      p.append(retry);
    }
    out.push(p);
  }
  // the harmful packages: the sure ones as today, one line each and in red;
  // the names that are not sure stand together as one line, and never say
  // "Remove it"
  const harmfulList = Array.isArray(repo.harmful) ? repo.harmful : [];
  const unsureHarmful = [];
  for (const h of harmfulList) {
    if (h && h.sure === false) {
      unsureHarmful.push(h);
      continue;
    }
    out.push(
      el(
        'p',
        'map-card-line repo-harmful',
        'Harmful package: ' + packageText(h && h.name) + (h && h.version ? ' ' + h.version : '') + '. Remove it.'
      )
    );
  }
  if (unsureHarmful.length > 0) {
    out.push(el('p', 'map-card-line repo-harmful', harmfulUnsureText(unsureHarmful)));
  }
  const entry = entryFor(st, system);
  const first = firstLineText(entry);
  if (product && !entry.checked) {
    // the packages were not checked and the CVEs of the product may stand in
    // the list below: the packages say their own state, never a word for the
    // whole repo
    out.push(el('p', 'map-card-line', packagesLineText(entry)));
  } else if (product && first && entry.counts.total === 0) {
    out.push(el('p', 'map-card-line', packagesLineText(entry)));
  } else if (first) {
    const p = el('p', 'map-card-line');
    if (first.lead) p.append(el('b', null, first.lead));
    p.append(document.createTextNode(first.rest || first.plain || ''));
    out.push(p);
  }
  if ((repo.without || 0) > 0) {
    out.push(
      el('p', 'map-card-line', fmtInt(repo.without) + (repo.without === 1 ? ' warning has' : ' warnings have') + ' no CVE number.')
    );
  }
  if (entry.checked) {
    for (const text of quietLines(entry)) out.push(el('p', 'map-card-line repo-quiet', text));
  }
  // GitHub's own list (the SBOM, read without a tag) also counts test and
  // example folders: the quiet line stands only when the repo has CVEs or a
  // harmful name
  if (
    repo.source === 'github' &&
    ((Array.isArray(repo.cves) && repo.cves.length > 0) || harmfulList.length > 0)
  ) {
    out.push(el('p', 'map-card-line repo-quiet', "GitHub's list also counts test and example folders."));
  }
  if (stateOf(st, system) === 'failed') {
    const p = el('p', 'map-card-line repo-quiet', 'Our own data gave no answer for its CVEs. ');
    const retry = el('button', 'link', 'Try again');
    retry.type = 'button';
    retry.dataset.focusKey = (opts.key || 'card-') + 'retry-' + system.id;
    retry.addEventListener('click', () => ctx.store.retry(system.id));
    p.append(retry);
    out.push(p);
  }
  // the check and the remove stand together, as the card and the details show
  const acts = el('p', 'map-card-acts');
  const button = checkButton(ctx, st, system);
  if (button) acts.append(button);
  acts.append(removeButton(ctx, st, st.knowledge, system, {}));
  out.push(acts);
  return out;
}

/**
 * The check line under the headline, with its Stop. ctx is the page's context.
 */
export function createRepoView(ctx) {
  let drawn = null; // the state.repoCheck object last seen
  let timer = 0;
  let line = null;
  let lineText = null;
  // told about every change of the store, also when only the progress of a
  // running check moved: the list of the top bar follows the check from here
  let listener = null;

  function mount() {
    const head = document.querySelector('.env-head-main');
    if (!head || line) return;
    line = el('p', 'env-repo-progress');
    line.id = 'env-repo-progress';
    line.hidden = true;
    lineText = el('span');
    const stop = el('button', 'btn', 'Stop');
    stop.type = 'button';
    stop.dataset.focusKey = 'env-repo-stop';
    stop.addEventListener('click', () => ctx.store.stopCheck());
    line.append(lineText, document.createTextNode(' '), stop);
    head.append(line);
  }

  function drawLine() {
    globalThis.clearTimeout(timer);
    timer = 0;
    const st = ctx.store.state;
    const run = st.repoCheck;
    line.hidden = !run;
    if (!run) return;
    const names = st.drawing.systems
      .filter((s) => s.repo && run.ids.includes(s.id))
      .map((s) => displayName(st, s));
    lineText.textContent = checkLineText(names, run.step, run.done, run.total);
  }

  // Called for every change of the store. True when only the progress of the
  // running check moved: then the line follows, at most four times a second,
  // and the page has nothing to draw. The listener hears every change, so the
  // list of the top bar keeps its own pace there.
  function onlyProgress(st) {
    const before = drawn;
    drawn = st.repoCheck;
    const only = !!(before && drawn && before !== drawn && before.ids === drawn.ids);
    if (only) {
      if (!timer) timer = globalThis.setTimeout(drawLine, 250);
    } else if (line) {
      drawLine();
    }
    if (listener) listener(st, only);
    return only;
  }

  function check(ids) {
    ctx.store.checkRepos(ids);
  }

  // "Check again" of the banner: the repos that have no answer, or, when every
  // repo has one, all of them.
  function checkAgain(st) {
    const all = repoSystems(st);
    const behind = all.filter((s) => !entryFor(st, s).checked);
    check((behind.length ? behind : all).map((s) => s.id));
  }

  return {
    mount,
    check,
    checkAgain,
    onlyProgress,
    onStoreChange(fn) {
      listener = fn || null;
    },
  };
}

// The key of one result of the results screen, as the drawing keeps it.
export function resultKey(result) {
  return repoKey(result.owner, result.name, result.ref == null ? null : String(result.ref));
}

// The repos of a drawing by key, for the renewal of "Add to your repos".
export function keysOf(st) {
  const out = new Set();
  for (const system of repoSystems(st)) out.add(repoKey(system.repo.owner, system.repo.name, system.repo.ref));
  return out;
}