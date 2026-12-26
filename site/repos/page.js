// The repo start screen: the words that change with a repo line, the asking
// with its progress and Stop, and the last repos kept in this browser. The
// page only builds DOM and calls the asks; the ranking of the answer is the
// caller's (onChecked). Nothing is asked before a press on the main button.

import { readRepoLines } from './address.js';
import { checkRepos } from './ask.js';
import { mergeRepos, cvesOf } from './fix.js';
import { el } from '../env-page/dom.js';
import { extractCves, fmtInt } from '../logic.js';

// The one key of the last repos, in this browser only.
export const REPO_STORAGE_KEY = 'cveque-repos';

// The button of the main action: "Check 1 repo", "Check 4 repos", and with CVE
// ids beside them "Check 4 repos and rank 3 CVEs". Pure, so a test reads it.
export function checkLabel(repoCount, cveCount) {
  const repos = repoCount === 1 ? 'Check 1 repo' : 'Check ' + fmtInt(repoCount) + ' repos';
  if (cveCount > 0) {
    return repos + ' and rank ' + (cveCount === 1 ? '1 CVE' : fmtInt(cveCount) + ' CVEs');
  }
  return repos;
}

// The CVE ids that go to the ranking: the CVEs of the repos, then the ids in
// the box, each once. Pure, so a test reads which CVEs go to the ranking.
export function rankCves(repoCheck, boxText) {
  const out = [];
  const seen = new Set();
  const add = (id) => {
    if (typeof id === 'string' && id !== '' && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  };
  if (repoCheck) {
    for (const cve of mergeRepos(repoCheck.repos, repoCheck.advisories).keys()) add(cve);
  }
  for (const id of extractCves(boxText)) add(id);
  return out;
}

// Why a repo is not clean, in one sentence that starts with its name, or null
// when it is: read in full, every package with a version, no advisory at all
// that lacks a CVE. Pure, so a test reads every state.
export function repoReason(repo, advisories) {
  const parts = (Array.isArray(repo.notes) ? repo.notes : []).map((n) => n.replace(/\.$/, ''));
  if (repo.status === 'not-found') parts.push('GitHub does not show this repo, it may be private or misspelt');
  else if (repo.status === 'no-ref') parts.push('this tag, release or commit was not found');
  else if (repo.status === 'no-packages') parts.push('no package list was found in it');
  else if (repo.status === 'limit') parts.push('GitHub answers no more questions ' + (repo.limitUntil ? 'until ' + clock(repo.limitUntil) : 'for now'));
  else if (repo.status === 'too-many') parts.push('not checked, one check takes 50 repos');
  else if (repo.status !== 'ok' && parts.length === 0) parts.push('it could not be checked in full');
  if (repo.noVersion > 0) {
    parts.push(fmtInt(repo.noVersion) + (repo.noVersion === 1 ? ' package has' : ' packages have') + ' no version and could not be checked');
  }
  const without = new Set(cvesOf(repo, advisories).withoutCve.map((a) => a.id)).size;
  if (without > 0) parts.push(fmtInt(without) + (without === 1 ? ' advisory' : ' advisories') + ' without a CVE');
  if (parts.length === 0) return null;
  return repo.owner + '/' + repo.name + (repo.ref ? '@' + repo.ref : '') + ': ' + parts.join('; ') + '.';
}

// the hour and minute of an ISO time, as the person's clock shows it
function clock(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// The lines beside the repos that are neither a repo nor hold a CVE id: a
// mistyped address must not vanish without a word.
export function unreadLines(rest) {
  return rest.split('\n').filter((line) => line.trim() !== '' && !/cve/i.test(line));
}

// The lines of the last check as the storage holds them: the repo lines only.
function readStoredLines(storage) {
  try {
    const raw = storage.getItem(REPO_STORAGE_KEY);
    if (!raw) return [];
    const list = JSON.parse(raw);
    return Array.isArray(list) ? list.filter((x) => typeof x === 'string' && x !== '') : [];
  } catch {
    return [];
  }
}

function writeStoredLines(storage, lines) {
  try {
    storage.setItem(REPO_STORAGE_KEY, JSON.stringify(lines));
  } catch {
    // private mode: the offer simply does not stand next visit
  }
}

// The progress line of one step of the ask, in the words of the task.
function progressText(step, done, total) {
  if (step === 'github') return 'Asking GitHub: ' + fmtInt(done) + ' of ' + fmtInt(total) + ' repos';
  if (step === 'osv') return 'Asking OSV: ' + fmtInt(done) + ' of ' + fmtInt(total) + ' packages';
  return 'Reading ' + fmtInt(done) + ' of ' + fmtInt(total) + ' advisories';
}

export function startRepoPage(ctx) {
  const box = ctx.box;
  const panel = ctx.panel;
  const mainBtn = ctx.mainBtn;
  const announce = ctx.announce;
  const storage = ctx.storage;

  // the two lines that stand above the buttons only while a repo line is here
  const tip = el('p', 'repo-tip');
  tip.hidden = true;
  tip.append(document.createTextNode('One per line. For a tag, a release or a commit: '));
  tip.append(el('b', null, 'owner/name@v1.2'));
  tip.append(document.createTextNode(', or its link from GitHub. Public repos only.'));
  const ask = el('p', 'repo-ask');
  ask.hidden = true;
  ask.append(el('b', null, 'This asks two services.'));
  ask.append(
    document.createTextNode(
      ' GitHub sees which repos you check, and OSV sees the names and versions of their packages. Nothing is sent before you press the button.'
    )
  );

  const unread = el('p', 'repo-unread');
  unread.hidden = true;

  // the progress block and its Stop, in the existing .progress shape
  const progress = el('div', 'progress');
  progress.id = 'repo-progress';
  progress.hidden = true;
  const bar = el('progress');
  bar.max = 100;
  bar.value = 0;
  bar.setAttribute('aria-label', 'Checking repos');
  const ptext = el('span');
  ptext.id = 'repo-progress-text';
  const stopBtn = el('button', 'btn', 'Stop');
  stopBtn.id = 'repo-stop';
  stopBtn.type = 'button';
  progress.append(bar, ptext, stopBtn);

  // the offer of the last repos, when the box is empty
  const last = el('p', 'repo-last');
  last.hidden = true;

  const acts = panel.querySelector('.acts');
  acts.before(progress);
  acts.before(unread);
  acts.before(tip);
  acts.before(ask);
  acts.before(last);

  let busy = false;
  let controller = null;
  let timer = null;
  let run = 0; // the running check; a check that is not it any more says nothing

  const buttons = () => [...panel.querySelectorAll('.acts button')];

  function setBusy(on) {
    busy = on;
    for (const b of buttons()) b.disabled = on;
    box.readOnly = on; // the answer belongs to the text that was asked
    progress.hidden = !on;
    if (on) {
      bar.value = 0;
      ptext.textContent = 'Asking GitHub…';
    }
  }

  function sync() {
    if (busy) return;
    const text = box.value;
    const read = readRepoLines(text);
    const repos = read.repos;
    const cves = extractCves(text);
    const odd = repos.length > 0 ? unreadLines(read.rest) : [];
    unread.hidden = odd.length === 0;
    unread.textContent =
      odd.length === 0
        ? ''
        : (odd.length === 1 ? 'Not a GitHub repo or a CVE ID: ' : fmtInt(odd.length) + ' lines are no GitHub repo or CVE ID, the first: ') +
          (odd[0].length > 80 ? odd[0].slice(0, 80) + '…' : odd[0]);
    if (repos.length > 0) {
      mainBtn.textContent = checkLabel(repos.length, cves.length);
      tip.hidden = false;
      ask.hidden = false;
    } else {
      mainBtn.textContent = 'Rank CVEs';
      tip.hidden = true;
      ask.hidden = true;
    }
    // the offer of the last repos stands only when the box is empty
    const stored = readStoredLines(storage);
    if (text.trim() === '' && stored.length > 0) {
      last.replaceChildren();
      const use = el('button', 'link', 'Use your last ' + stored.length + (stored.length === 1 ? ' repo' : ' repos'));
      use.type = 'button';
      use.addEventListener('click', () => {
        box.value = stored.join('\n');
        sync();
        box.focus();
      });
      const forget = el('button', 'link', 'Forget them');
      forget.type = 'button';
      forget.addEventListener('click', () => {
        try {
          storage.removeItem(REPO_STORAGE_KEY);
        } catch {
          // already gone
        }
        last.hidden = true;
        box.focus();
        announce('The last repos are forgotten.');
      });
      last.append(use, document.createTextNode(' '), forget);
      last.hidden = false;
    } else {
      last.hidden = true;
    }
  }

  async function startCheck(repos) {
    const mine = ++run;
    controller = new AbortController();
    setBusy(true);
    stopBtn.focus(); // the pressed button rests now, the keyboard goes on here
    let result = null;
    try {
      result = await checkRepos(repos, {
        fetch: (url, init) => fetch(url, init),
        signal: controller.signal,
        onProgress: (p) => {
          if (mine !== run) return;
          bar.value = p.total > 0 ? Math.round((p.done / p.total) * 100) : 0;
          ptext.textContent = progressText(p.step, p.done, p.total);
        },
      });
    } catch (err) {
      if (mine !== run) return;
      setBusy(false);
      sync();
      mainBtn.focus();
      announce(err && err.name === 'AbortError' ? 'Stopped.' : 'The repos could not be checked.');
      return;
    }
    if (mine !== run) return;
    setBusy(false);
    // the repo lines of the last check stay in this browser
    writeStoredLines(
      storage,
      repos.map((r) => r.line)
    );
    announce('Checked ' + fmtInt(repos.length) + (repos.length === 1 ? ' repo.' : ' repos.'));
    ctx.onChecked(result);
  }

  // Another text stands in the box: a running check ends without a word, and
  // the button and the lines follow the new text.
  function reset() {
    run++;
    if (busy) {
      controller.abort();
      setBusy(false);
    }
    sync();
  }

  mainBtn.addEventListener('click', () => {
    if (busy) return;
    const repos = readRepoLines(box.value).repos;
    if (repos.length > 0) startCheck(repos);
    else ctx.onRank();
  });

  stopBtn.addEventListener('click', () => {
    if (controller) controller.abort();
  });

  box.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(sync, 150);
  });

  sync();
  return { sync, reset };
}
