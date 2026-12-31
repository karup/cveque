// The list of the top bar: one place to add, check and remove the GitHub repos
// of the drawing, from every page, without changing the page. The repos of this
// list ARE the repo systems of the drawing (site/env/store.js): no second list
// and no second key in localStorage, so the tiles, the lists, the lists of CVEs
// and the counters always agree, because they read the same store. The words
// and the rules are the ones of site/env-page/repo.js, site/repos/results.js
// and site/repos/address.js; this file draws them, holds the pace of the check
// line and the popover, and asks nobody before a press on Check.

import { el } from '../env-page/dom.js';
import {
  branchIcon,
  displayName,
  repoSystems,
  entryFor,
  checkedDaysAgo,
} from '../env-page/repo.js';
import { readRepoLines, repoKey } from './address.js';
import { refText, notCheckedText, isClean, nothingChecked, repoListOf, packageText, unreadNoteText } from './results.js';
import { tagExampleOf } from './product.js';
import { checkLabel, unreadLines, progressText, notRepoText } from './page.js';
import { keptCheck } from './ask.js';
import { removeSystem, restoreSystem, MAX_REPO_SYSTEMS } from '../env/graph.js';
import { fmtInt } from '../logic.js';

// --- the words, pure -------------------------------------------------------

// The quiet line of a row: "pallets/flask, tag 2.2.0", the ref in the words of
// the rows of "Your list". Pure.
export function rowQuietText(repo) {
  if (!repo) return '';
  return repo.owner + '/' + repo.name + ', ' + refText(repo);
}

// The short words of the harmful packages of a row: the sure ones by name,
// and only when there is none, how many packages just have the name of a
// harmful one. Two versions of one package are one name. Pure.
function harmfulWords(malware, total) {
  const cveText = total ? ', ' + fmtInt(total) + (total === 1 ? ' CVE' : ' CVEs') : '';
  const list = Array.isArray(malware) ? malware : [];
  const namesOf = (some) => [...new Set(some.map((m) => packageText(m && m.name)))];
  const names = namesOf(list.filter((m) => !m || m.sure !== false));
  if (names.length === 0) {
    const count = namesOf(list).length;
    return (
      'Check ' +
      fmtInt(count) +
      (count === 1 ? ' package with the name of a harmful one' : ' packages with the names of harmful ones') +
      cveText
    );
  }
  const more = names.length - 1;
  return 'Harmful package: ' + names[0] + (more ? ' and ' + fmtInt(more) + ' more' : '') + cveText;
}

// The state of a row: the CVEs of a checked repo, the clean sentence only when
// the check was read in full and holds no flaw of any kind (the rule of isClean,
// read on the drawing's own repo), the reason of a check that did not read, and
// "not all checked" for a check that was not complete. A harmful package comes
// before every number. The note of the package lists a repo holds but the page
// cannot read stands in the row too, so the row never looks finished (task
// 108). A repo that is a product reads its own row: the CVEs of the product and
// of the check together. Pure.
export function rowStateText(st, system) {
  const info = st.systemInfo && st.systemInfo.get(system.id);
  if (info && info.state === 'checking') return 'Being checked…';
  const entry = entryFor(st, system);
  const product = info && info.product;
  // a product whose lookup has not answered yet says nothing of its own: the
  // words of the check stand
  if (product && product.state !== 'waiting') return productRowText(st, system, entry, product);
  const repo = entry.repo;
  const total = entry.counts.total;
  const unread = unreadNoteText(repo);
  const withUnread = (text) => (unread ? text + '. ' + unread : text);
  if (!entry.checked) {
    // a repo without a package list was checked: GitHub answered, there was
    // just no list to read, so the sentence stands alone, never "Not checked"
    if (repo.status === 'no-packages') return notCheckedText(repo);
    return repo.status == null ? 'Not checked yet' : 'Not checked: ' + notCheckedText(repo);
  }
  const cveText = fmtInt(total) + (total === 1 ? ' CVE' : ' CVEs');
  if (entry.malware.length) {
    return harmfulWords(entry.malware, total);
  }
  if (total === 0) {
    // a product never reads as clean until the lookup answered with a version
    // and holds nothing to check
    if (isClean(entry) && !product) return 'No known CVEs';
    // a repo whose packages all lack an exact version was read, but nothing
    // in it could be checked: that is no good news
    return withUnread(
      nothingChecked(entry)
        ? 'Nothing could be checked: no package has an exact version'
        : 'No CVE found in what could be checked'
    );
  }
  return withUnread(repo.status === 'ok' ? cveText : cveText + ', not all checked');
}

// The row of a repo that is a product: the CVEs of the product, the attacked
// ones among the ones to check by hand, then the CVEs of its packages with
// their own words (a flaw of a package is none of the product), the tag
// the version waits for, and the reason of a lookup that gave no answer. Pure.
function productRowText(st, system, entry, product) {
  // the harmful package comes before everything, as in every row
  if (entry.malware.length) {
    return harmfulWords(entry.malware, entry.counts.total);
  }
  if (product.state === 'failed' || product.state === 'too_many') {
    return product.name + ' itself: could not be checked.';
  }
  // the numbers: the findings and the unsure of the system, each CVE once
  // a finding of the product itself names no package (pkg is empty)
  const sure = new Set();
  const inPackages = new Set();
  for (const row of st.findings || []) {
    if (row.system === system.id) (row.pkg ? inPackages : sure).add(row.cve);
  }
  for (const cve of sure) inPackages.delete(cve);
  const hand = new Set();
  let attacked = 0;
  for (const row of st.unsure || []) {
    if (row.system !== system.id || sure.has(row.cve) || inPackages.has(row.cve) || hand.has(row.cve)) continue;
    hand.add(row.cve);
    if (row.priority === 'P1+') attacked += 1;
  }
  const parts = [];
  if (sure.size) parts.push(fmtInt(sure.size) + (sure.size === 1 ? ' CVE' : ' CVEs'));
  if (hand.size) parts.push(fmtInt(hand.size) + ' to check by hand');
  if (attacked) parts.push(fmtInt(attacked) + ' of them attacked');
  // the packages of the repo were not checked: the row says so, and also when
  // there is no list of them
  const noPackages =
    entry.repo && entry.repo.status === 'no-packages' && !unreadNoteText(entry.repo)
      ? 'no package list found'
      : 'packages not checked';
  if (!entry.checked) parts.push(noPackages);
  const example = tagExampleOf(st.environment && st.environment.products, product);
  const packages = inPackages.size
    ? fmtInt(inPackages.size) + (inPackages.size === 1 ? ' CVE' : ' CVEs') + ' in its packages.'
    : '';
  if (!parts.length && !packages) {
    if (!entry.checked) {
      const nothing = product.name + ' itself: ' + noPackages + '.';
      return product.version ? nothing : nothing + ' Give a tag, like ' + example + '.';
    }
    // "No known CVEs" only when the check was clean and the product answered
    // with a version and holds no CVE and nothing to check
    if (product.state === 'ok' && product.version && isClean(entry)) return 'No known CVEs';
    return nothingChecked(entry)
      ? 'Nothing could be checked: no package has an exact version'
      : 'No CVE found in what could be checked';
  }
  let text = parts.length ? product.name + ' itself: ' + parts.join(', ') + '.' : '';
  // a repo without a version waits for its tag, as every row of a product
  // without one does
  if (!product.version) text += (text ? ' ' : '') + 'Give a tag, like ' + example + '.';
  if (packages) text += (text ? ' ' : '') + packages;
  return text;
}

// True when a repo is asked again: never checked, or checked more than a week
// ago, as the card warns. Pure.
function needsCheck(st, system, now) {
  if (!entryFor(st, system).checked) return true;
  const days = checkedDaysAgo(system.repo, now);
  return days == null ? true : days > 7;
}

// The repos the Check button asks for: those not checked yet or checked more
// than a week ago; when there are none of them, all of them, and the button
// says "Check again". Pure.
export function checkPlan(st, now) {
  const all = repoSystems(st);
  const behind = all.filter((s) => needsCheck(st, s, now));
  if (behind.length) {
    return { ids: behind.map((s) => s.id), label: checkLabel(behind.length, 0) };
  }
  return { ids: all.map((s) => s.id), label: 'Check again' };
}

// The words of the top button while a check runs: "Checking 2 of 3" while the
// repos are asked; after that the steps count packages, which would read as
// repos here, so the number goes. Pure.
export function checkingLabel(run) {
  if (!run) return null;
  if (run.step !== 'github') return 'Checking…';
  return 'Checking ' + fmtInt(run.done) + ' of ' + fmtInt(run.total);
}

// The sentence under the field when the text is no repo line lives in
// site/repos/page.js, the one place the box of "Your list" and this list read
// it from; it is exported from here as before.
export { notRepoText };

// The sentences of an add: the repos that are there already and the ones the
// limit left out. Pure.
export function addWords(twinCount, twinText, leftOut) {
  const out = [];
  if (twinCount === 1) out.push(twinText + ' is in the list already.');
  else if (twinCount > 1) out.push(twinText + ' are in the list already.');
  if (leftOut > 0) {
    out.push(
      fmtInt(leftOut) +
        (leftOut === 1 ? ' repo' : ' repos') +
        ' left out: "Your environment" holds ' + MAX_REPO_SYSTEMS + '.'
    );
  }
  return out;
}

// The line of the list after a removal. Pure.
export function removedText(name) {
  return name + ' removed';
}

// The sentence the list says when a check it asked for ends. Pure.
export function endWords(failed, stopped, count) {
  if (failed) return failed;
  if (stopped) return 'Stopped.';
  return 'Checked ' + fmtInt(count) + (count === 1 ? ' repo.' : ' repos.');
}

// --- the button and the list -----------------------------------------------

/**
 * startRepoList(ctx) builds the button of the top bar and the list below it,
 * and returns {open, close, onStore}. ctx holds: store (the environment's
 * store), say (the announcer of #status), showCves(text, kept),
 * openCard(systemId) and noteAdded(systems) - the page is told of every add,
 * so its line under the headline can say what joined. The button stands before
 * "Export" in every view; the list is a native popover over the open page, and
 * the page, its scroll place and its address do not change while it is open.
 */
export function startRepoList(ctx) {
  const store = ctx.store;

  const btn = el('button', 'quiet git-btn');
  btn.type = 'button';
  btn.id = 'git-repos-btn';
  btn.setAttribute('popovertarget', 'git-repos-pop');
  btn.setAttribute('aria-expanded', 'false');
  const btnText = document.createTextNode('+ Git repos');
  const badge = el('span', 'git-count');
  badge.hidden = true;
  btn.append(branchIcon(), btnText, badge);

  const pop = el('div', 'git-pop');
  pop.id = 'git-repos-pop';
  pop.setAttribute('popover', '');
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', 'Your Git repos');

  const title = el('h2', null, 'Your Git repos');
  const form = el('form', 'git-add');
  // a field, not a line: several pasted lines stay several lines, and Enter
  // adds, as the button does
  const field = el('textarea');
  field.rows = 1;
  field.placeholder = 'owner/name or a GitHub link';
  field.setAttribute('aria-label', 'owner/name or a GitHub link');
  field.autocomplete = 'off';
  field.dataset.focusKey = 'git-field';
  field.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      add();
    }
  });
  const addBtn = el('button', 'btn', '+ Add');
  addBtn.type = 'submit';
  addBtn.dataset.focusKey = 'git-add';
  form.append(field, addBtn);

  const notice = el('p', 'git-notice');
  notice.hidden = true;
  notice.setAttribute('role', 'status');
  const rows = el('ul', 'git-rows');
  const empty = el('p', 'git-empty', 'Add a public repo to see which CVEs apply to it.');
  const progress = el('p', 'git-progress');
  progress.hidden = true;
  const ptext = el('span');
  const stopBtn = el('button', 'btn', 'Stop');
  stopBtn.type = 'button';
  stopBtn.dataset.focusKey = 'git-stop';
  progress.append(ptext, document.createTextNode(' '), stopBtn);
  const acts = el('p', 'git-acts');
  const checkBtn = el('button', 'btn main');
  checkBtn.type = 'button';
  checkBtn.dataset.focusKey = 'git-check';
  const showBtn = el('button', 'btn', 'Show their CVEs');
  showBtn.type = 'button';
  showBtn.dataset.focusKey = 'git-show';
  acts.append(checkBtn, showBtn);
  const removed = el('p', 'git-removed');
  removed.hidden = true;
  const foot = el('p', 'git-foot');
  foot.textContent =
    'They also stand in "Your environment". Adding or checking a repo asks GitHub and OSV.';
  pop.append(title, form, notice, rows, empty, progress, acts, removed, foot);

  const bar = document.querySelector('header.bar');
  if (bar) bar.insertBefore(btn, bar.querySelector('.export-wrap'));
  document.body.append(pop);

  let skipFocus = false; // a press closes the list on purpose: focus goes on
  const ours = new Set(); // the repos the list asked for, until they are answered
  let stopped = false; // the list's Stop was pressed
  let seenRun = null; // the state.repoCheck object last seen
  let progressTimer = 0;

  // The list stands below the button, over the page: under it on a phone, at
  // the right of the page above it. Fixed, so the top layer holds it.
  function place() {
    const r = btn.getBoundingClientRect();
    pop.style.top = Math.round(r.bottom) + 8 + 'px';
    if (window.innerWidth <= 700) {
      pop.style.left = '12px';
      pop.style.right = 'auto';
    } else {
      pop.style.left = 'auto';
      pop.style.right = 'clamp(1rem, 3vw, 2rem)';
    }
  }

  pop.addEventListener('toggle', (event) => {
    const open = event.newState ? event.newState === 'open' : pop.matches(':popover-open');
    btn.setAttribute('aria-expanded', String(open));
    if (open) {
      place();
      field.focus();
      window.addEventListener('scroll', place, true);
      window.addEventListener('resize', place);
      sync();
    } else {
      window.removeEventListener('scroll', place, true);
      window.removeEventListener('resize', place);
      const keep = skipFocus;
      skipFocus = false;
      // the keyboard goes back to the button, but only while nothing else took
      // the focus: a field focused after the close keeps it
      const now = document.activeElement;
      const nowhere = !now || now === document.body || pop.contains(now);
      if (!keep && nowhere) btn.focus();
    }
  });

  function open() {
    if (!pop.matches(':popover-open')) pop.showPopover();
    sync();
  }

  function close(skip) {
    if (!pop.matches(':popover-open')) return;
    skipFocus = !!skip;
    pop.hidePopover();
  }

  function showNotice(text) {
    notice.textContent = text || '';
    notice.hidden = !text;
  }

  // One row: the branch sign, the name (a press opens "Your environment" with
  // its card), the quiet line, the state and the X.
  function drawRows() {
    const st = store.state;
    const systems = repoSystems(st);
    rows.replaceChildren();
    for (const system of systems) {
      const name = displayName(st, system);
      const li = el('li', 'git-row');
      li.dataset.id = system.id;
      const open = el('button', 'git-name');
      open.type = 'button';
      open.dataset.focusKey = 'git-open-' + system.id;
      open.append(branchIcon());
      const main = el('span', 'git-name-main');
      main.append(el('b', null, name), el('span', 'git-quiet', rowQuietText(system.repo)));
      open.append(main);
      open.addEventListener('click', () => {
        close(true);
        ctx.openCard(system.id);
      });
      const words = rowStateText(st, system);
      const state = el('span', 'git-state', words);
      // a long state stands under the name, where it has the room
      if (words.length > 24) li.classList.add('git-long');
      if ((system.repo.harmful || []).length) state.classList.add('git-harmful');
      const x = el('button', 'git-x', '×');
      x.type = 'button';
      x.setAttribute('aria-label', 'Remove ' + name);
      x.dataset.focusKey = 'git-x-' + system.id;
      x.addEventListener('click', () => remove(system.id));
      li.append(open, state, x);
      rows.append(li);
    }
    empty.hidden = systems.length > 0;
  }

  // The X takes the system away, says it in the list with an Undo, and the
  // keyboard goes to the next row, or to the field when there is none.
  function remove(id) {
    const st = store.state;
    const systems = repoSystems(st);
    const at = systems.findIndex((s) => s.id === id);
    if (at === -1) return;
    const name = displayName(st, systems[at]);
    const before = st.drawing;
    store.change((drawing) => removeSystem(drawing, id, st.knowledge), '');
    const after = store.state.drawing;
    const undo = el('button', 'link', 'Undo');
    undo.type = 'button';
    undo.dataset.focusKey = 'git-undo';
    undo.addEventListener('click', () => {
      // anything changed since stays: then only this repo comes back
      if (store.state.drawing === after) store.undo();
      else store.change((drawing) => restoreSystem(drawing, systems[at], before));
      removed.hidden = true;
      field.focus();
    });
    removed.replaceChildren(
      document.createTextNode(removedText(name)),
      document.createTextNode(' '),
      undo
    );
    removed.hidden = false;
    const next = rows.children[at] || null;
    const target = next ? next.querySelector('.git-name') : field;
    if (target) target.focus();
  }

  // The field reads with readRepoLines: @tag and several pasted lines too. A
  // line that is no repo is told and the text stays; the repos that are there
  // already are told; the ones over the limit are told. The new ones
  // are checked at once, after a check that runs already.
  async function add() {
    // the saved drawing is open first, else the repos would join an empty
    // drawing that the saved drawing then replaces
    if (!store.state.ready) await store.start();
    const st = store.state;
    const read = readRepoLines(field.value);
    const bad = unreadLines(read.rest);
    if (!read.repos.length) {
      const typed = field.value.trim();
      showNotice(typed ? notRepoText(bad.length ? bad : [typed]) : null);
      field.focus();
      return;
    }
    const byKey = new Map(
      repoSystems(st).map((s) => [repoKey(s.repo.owner, s.repo.name, s.repo.ref), s.repo])
    );
    const fresh = read.repos.filter((r) => !byKey.has(r.key));
    const twins = read.repos.filter((r) => byKey.has(r.key));
    const had = new Set(repoSystems(st).map((s) => s.id));
    if (fresh.length) store.addRepos(fresh);
    const addedList = repoSystems(st).filter((s) => !had.has(s.id));
    const added = addedList.length;
    const leftOut = fresh.length - added;
    const words = addWords(twins.length, repoListOf(twins.map((t) => t.key), byKey), leftOut);
    // the lines that were read go; a mistyped one stays, to be put right
    field.value = bad.join('\n');
    if (bad.length) words.unshift(notRepoText(bad));
    showNotice(words.join(' '));
    if (added > 0) {
      ctx.say(fmtInt(added) + (added === 1 ? ' repo added.' : ' repos added.'));
      // the page hears of the add: its line under the headline says what was
      // added, and a repo that is a product waits for its tag
      if (ctx.noteAdded) ctx.noteAdded(addedList);
      ask(addedList.map((s) => s.id));
    }
    sync();
  }

  function ask(ids) {
    for (const id of ids) ours.add(id);
    stopped = false;
    store.checkRepos(ids);
  }

  // The check asks for the repos that are not checked yet or checked more than
  // a week ago, else for all; the progress and the Stop stand in the list, and
  // closing the list does not stop the check.
  checkBtn.addEventListener('click', () => {
    const plan = checkPlan(store.state, Date.now());
    if (!plan.ids.length) return;
    showNotice(null);
    ask(plan.ids);
    sync();
    stopBtn.focus(); // the pressed button is gone while the check runs
  });

  stopBtn.addEventListener('click', () => {
    stopped = true;
    store.stopCheck();
  });

  // "Show their CVEs": the repos that have CVEs go into the box of "Your
  // list"; the session's answers show the results at once, else the box stands
  // filled and the button there asks. Nobody is asked by itself.
  showBtn.addEventListener('click', () => {
    const st = store.state;
    const systems = repoSystems(st).filter((s) => (s.repo.cves || []).length > 0);
    if (!systems.length) return;
    const lines = systems.map(
      (s) => s.repo.owner + '/' + s.repo.name + (s.repo.ref ? '@' + s.repo.ref : '')
    );
    const keys = systems.map((s) => ({ key: repoKey(s.repo.owner, s.repo.name, s.repo.ref) }));
    close(true);
    ctx.showCves(lines.join('\n'), keptCheck(keys));
  });

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    add();
  });

  function drawTop() {
    const run = store.state.repoCheck;
    if (run) {
      btnText.nodeValue = checkingLabel(run);
      badge.textContent = '';
      badge.hidden = true;
      return;
    }
    btnText.nodeValue = '+ Git repos';
    const n = repoSystems(store.state).length;
    badge.textContent = n > 0 ? fmtInt(n) : '';
    badge.hidden = n === 0;
  }

  function drawRun() {
    const run = store.state.repoCheck;
    const systems = repoSystems(store.state);
    progress.hidden = !run;
    acts.hidden = !!run || systems.length === 0;
    if (!run) return;
    ptext.textContent = progressText(run.step, run.done, run.total);
  }

  function drawActs() {
    const st = store.state;
    const plan = checkPlan(st, Date.now());
    checkBtn.textContent = plan.label;
    checkBtn.disabled = plan.ids.length === 0;
    const withCves = repoSystems(st).some((s) => (s.repo.cves || []).length > 0);
    showBtn.hidden = !withCves;
  }

  function sync() {
    // the rows are built anew: the keyboard stays where it was
    const at = document.activeElement;
    const key = at && pop.contains(at) ? at.dataset.focusKey : null;
    drawTop();
    drawRows();
    drawActs();
    drawRun();
    if (!key) return;
    const again = key === 'git-stop' && progress.hidden ? checkBtn : pop.querySelector('[data-focus-key="' + key + '"]');
    if (again && again !== document.activeElement) again.focus();
  }

  // The page tells the list about every change of the store, also the progress
  // of a running check; the progress follows at the pace of the check line, at
  // most four draws a second, and the page is not redrawn for it.
  function onStore(st, only) {
    const run = st.repoCheck;
    if (seenRun && !run && seenRun.ids.some((id) => ours.has(id))) {
      // an older result stays when nobody answered, so the reason stands here
      if (st.repoFailed) showNotice(st.repoFailed);
      ctx.say(endWords(st.repoFailed, stopped, seenRun.ids.length));
      if (stopped) ours.clear();
      for (const id of seenRun.ids) ours.delete(id);
      stopped = false;
    }
    seenRun = run;
    if (only) {
      if (!progressTimer) {
        progressTimer = window.setTimeout(() => {
          progressTimer = 0;
          drawTop();
          drawRun();
        }, 250);
      }
      return;
    }
    sync();
  }

  sync();
  return { open, close, onStore };
}