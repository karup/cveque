// The repo start screen: the words that change with a repo line, the asking
// with its progress and Stop, and the last repos kept in this browser. The
// page only builds DOM and calls the asks; the ranking of the answer is the
// caller's (onChecked). Nothing is asked before a press on the main button.

import { readRepoLines, accountOfLine } from './address.js';
import { checkRepos } from './ask.js';
import { mergeRepos } from './fix.js';
import { ADVISORY_ID_RE, canRest, notCheckedText, packageText, packagesLine, refText, harmfulUnsureText } from './results.js';
import { moreText } from './product.js';
import { el, glyph } from '../env-page/dom.js';
import { cutWord, extractCves, findMalformed, fmtInt, priorityText, PRIORITY_ORDER } from '../logic.js';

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

// The CVE ids a person typed: a repo line is no CVE, even one with an id in
// its name ("someone/CVE-2021-44228").
export function typedCves(text) {
  return extractCves(readRepoLines(text).rest);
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
  for (const id of typedCves(boxText)) add(id);
  return out;
}

// The lines beside the repos that are neither a repo nor hold a CVE id: a
// mistyped address must not vanish without a word.
export function unreadLines(rest) {
  return rest.split('\n').filter((line) => line.trim() !== '' && !/cve/i.test(line));
}

// The sentence under the field when the text is no repo line: the first line
// that is not one, cut as the list page cuts it. A github.com address that
// names an account with many repos says so and offers one of its repos. This
// is the sentence of the "+ Git repos" list (site/repos/list.js reads it from
// here); the box of "Your list" uses it for an account too. Pure.
export function notRepoText(bad) {
  const line = (bad && bad[0]) || '';
  const account = accountOfLine(line);
  if (account) {
    return account + ' is an account, not one repo. Add one of its repos: ' + account + '/name.';
  }
  return 'This is no GitHub repo: ' + (line.length > 80 ? line.slice(0, 80) + '…' : line);
}

/**
 * The sentence of the unread lines of the box: the first line that is no repo
 * and holds no CVE id. A github.com address that names an account with many
 * repos says so, in the sentence of the "+ Git repos" list; the rest names the
 * line as today. Pure.
 */
export function unreadText(odd) {
  if (!odd || !odd.length) return '';
  if (accountOfLine(odd[0])) return notRepoText(odd);
  return (
    (odd.length === 1
      ? 'Not a GitHub repo or a CVE ID: '
      : fmtInt(odd.length) + ' lines are no GitHub repo or CVE ID, the first: ') +
    (odd[0].length > 80 ? odd[0].slice(0, 80) + '…' : odd[0])
  );
}

/**
 * The note of a box that holds no CVE ID and no repo line: the lines that are
 * neither are named, the first three and "and N more", with the one advice of
 * the box ("Not recognised: phoenixframework. Type CVE IDs or repos as
 * owner/name."). A text of more than five such lines is a pasted report or a
 * long text: it keeps the quiet sentence of today, and this gives null for it,
 * so the caller's own sentence stands. A long line is cut as a broken id is,
 * and a line of signs alone is not named. Pure, so a test reads every shape.
 */
export function noIdsNote(text) {
  const read = readRepoLines(text);
  const odd = read.rest
    .split('\n')
    .filter((line) => /[\p{L}\p{N}]/u.test(line) && !extractCves(line).length && !findMalformed(line).length);
  if (odd.length === 0 || odd.length > 5) return null;
  const shown = odd.slice(0, 3).map((line) => cutWord(line.trim()));
  const more = odd.length - shown.length;
  return (
    'Not recognised: ' +
    shown.join(', ') +
    (more > 0 ? ' and ' + fmtInt(more) + ' more' : '') +
    '. Type CVE IDs or repos as owner/name.'
  );
}

/**
 * The words of an unchecked row of the results: the state and the quiet line.
 * A repo without a package list was checked: GitHub answered, there was just
 * no list to read, so the row says that sentence and never "Not checked". Pure.
 */
export function uncheckedWords(repo) {
  if (repo && repo.status === 'no-packages') return { state: notCheckedText(repo), quiet: null };
  return { state: 'Not checked', quiet: notCheckedText(repo) };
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

// The progress line of one step of the ask, in the words of the task. The list
// of the top bar draws its progress with the same words.
export function progressText(step, done, total) {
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
  acts.before(progress); // its home; "Check the rest" borrows it for a while
  acts.before(unread);
  acts.before(tip);
  acts.before(ask);
  acts.before(last);

  let busy = false;
  let controller = null;
  let timer = null;
  let run = 0; // the running check; a check that is not it any more says nothing
  // the abort of a step that follows the check (the product lookup of the
  // answer): the Stop and a new text end it too
  let extraStop = null;

  const buttons = () => [...panel.querySelectorAll('.acts button')];

  function setBusy(on) {
    busy = on;
    for (const b of buttons()) b.disabled = on;
    box.readOnly = on; // the answer belongs to the text that was asked
    if (!on) unread.before(progress);
    progress.hidden = !on;
    if (on) {
      bar.value = 0;
      ptext.textContent = 'Asking GitHub…';
    }
  }

  // The product lookup of an answer: the progress block stays with its words
  // while the lookup runs, and the Stop ends it (`onAbort`). The buttons and
  // the box rest meanwhile, as during the check. The page holds the pace only;
  // the rules of the lookup stay in site/app.js.
  function hold(text, onAbort) {
    extraStop = typeof onAbort === 'function' ? onAbort : null;
    busy = true;
    for (const b of buttons()) b.disabled = true;
    box.readOnly = true;
    progress.hidden = false;
    ptext.textContent = text;
    stopBtn.focus();
  }

  // The lookup ended or was dropped: the page goes free again.
  function release() {
    extraStop = null;
    if (!busy) return;
    setBusy(false);
    sync();
  }

  function sync() {
    if (busy) return;
    const text = box.value;
    const read = readRepoLines(text);
    const repos = read.repos;
    const cves = extractCves(read.rest);
    const odd = repos.length > 0 ? unreadLines(read.rest) : [];
    unread.hidden = odd.length === 0;
    unread.textContent = unreadText(odd);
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
  // the button and the lines follow the new text. A product lookup that runs
  // ends too: its answer belongs to the old text.
  function reset() {
    run++;
    const extra = extraStop;
    extraStop = null;
    if (extra) extra();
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
    // a step that follows the check (the product lookup) ends too
    const extra = extraStop;
    extraStop = null;
    if (extra) extra();
  });

  box.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(sync, 150);
  });

  // The ask of the repos that were not checked, from a press on "Check the
  // rest" in the panel `host`: progress and Stop stand there meanwhile. Gives
  // the answer, or null when it was stopped, failed or overtaken.
  async function askRest(repos, host) {
    if (busy) return null;
    const mine = ++run;
    controller = new AbortController();
    setBusy(true);
    host.prepend(progress);
    stopBtn.focus();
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
      if (mine !== run) return null;
      setBusy(false);
      sync();
      announce(err && err.name === 'AbortError' ? 'Stopped.' : 'The repos could not be checked.');
      return null;
    }
    if (mine !== run) return null;
    setBusy(false);
    sync();
    return result;
  }

  sync();
  return { sync, reset, askRest, hold, release };
}

// --- the results panel: "Your repos" beside the chart ----------------------
//
// The panel of the results screen that holds the rows of the repos, in the
// place of the chart, with the switch "Repos | Chart" of the environment's
// switches. The chart view is the panel of today, limits and all; the choice
// is not stored. setModel draws one row per asked repo; the rows keep their
// place and their focus while a row is pressed, so the keyboard stays on the
// button that was pressed.

export function startRepoResults(ctx) {
  const section = ctx.section;
  const mapTop = section.querySelector('.map-top');
  const head = el('div', 'repos-top');
  const title = el('h2', null, 'Your repos');
  title.tabIndex = -1; // the keyboard comes here when "Check the rest" ends
  const seg = el('div', 'seg');
  seg.setAttribute('role', 'group');
  seg.setAttribute('aria-label', 'Form of the results');
  const btnRepos = el('button', null, 'Repos');
  const btnChart = el('button', null, 'Chart');
  btnRepos.type = 'button';
  btnChart.type = 'button';
  seg.append(btnRepos, btnChart);
  // "Add to your repos": the answers this check gave, into the environment;
  // it asks nobody, so it stands beside the switch and the rows
  const addBtn = el('button', 'btn', 'Add to your repos');
  addBtn.type = 'button';
  addBtn.addEventListener('click', () => {
    if (ctx.onAdd) ctx.onAdd();
  });
  head.append(title, seg, addBtn);
  // the chart of today keeps its own place: the limits row stays with it
  const chart = el('div', 'repos-chart');
  const rest = [...section.children].filter((node) => node !== mapTop);
  chart.append(...rest);
  const rows = el('div', 'repos-rows');
  section.replaceChildren(mapTop, head, chart, rows);

  let shown = false;
  let view = 'repos';
  let pressedKey = null;

  function applyView() {
    const reposView = shown && view === 'repos';
    const chartView = shown && !reposView;
    if (!shown) {
      seg.remove();
      section.parentElement.classList.remove('with-repos');
      head.hidden = true;
      mapTop.hidden = false;
      chart.hidden = false;
      rows.hidden = true;
      btnRepos.setAttribute('aria-pressed', 'false');
      btnChart.setAttribute('aria-pressed', 'false');
      return;
    }
    const home = reposView ? head : mapTop;
    if (seg.parentElement !== home) home.append(seg);
    head.hidden = !reposView;
    mapTop.hidden = !chartView;
    chart.hidden = !chartView;
    rows.hidden = !reposView;
    section.parentElement.classList.toggle('with-repos', reposView);
    btnRepos.setAttribute('aria-pressed', String(reposView));
    btnChart.setAttribute('aria-pressed', String(chartView));
  }

  btnRepos.addEventListener('click', () => {
    view = 'repos';
    applyView();
  });
  btnChart.addEventListener('click', () => {
    view = 'chart';
    applyView();
  });

  // The nodes of a row that is a product: its line (what it is, what its CVEs
  // wait for, or why the data gave no answer) and, under it, the urgent CVEs
  // that wait for the version as buttons that open the panel, with the count
  // of the rest. Every button carries the sign of its priority (the P1+
  // diamond or the P1 dot) and the priority in its
  // accessible name. entry.productText and entry.hand come from site/app.js.
  function productNodes(entry) {
    const out = [];
    if (!entry.productText) return out;
    out.push(el('span', 'repo-first', entry.productText));
    if (entry.hand && entry.hand.shown.length > 0) {
      const hand = el('div', 'repo-hand');
      hand.append(el('span', 'repo-hand-label', 'Check by hand:'));
      for (const item of entry.hand.shown) {
        const b = el('button', 'repo-hand-cve');
        b.type = 'button';
        b.append(glyph(item.priority === 'P1+' ? 'p1x' : item.priority === 'Unscored' ? 'none' : String(item.priority || '').toLowerCase()));
        b.append(document.createTextNode(item.cve));
        b.setAttribute(
          'aria-label',
          'Details for ' + item.cve + (item.priority ? ', ' + priorityText(item.priority) : '') + ', to check by hand'
        );
        b.dataset.focusKey = 'hand-' + entry.repo.key + '-' + item.cve;
        b.addEventListener('click', () => ctx.onHand(entry, item));
        hand.append(b);
      }
      if (entry.hand.more > 0) hand.append(el('span', 'repo-hand-more', moreText(entry.hand.more)));
      out.push(hand);
    }
    return out;
  }

  // One row of the panel. A known repo (its packages were read, or our own
  // data answered for its product) is a button that filters the table, the
  // counts and the chart; a repo that is neither is no button, and says why
  // beside a dashed circle. A row with a product never says "nothing could be
  // checked": its packages stand as one quiet line.
  function rowNode(entry) {
    const box = el('div', 'repo-row');
    const product = entry.repo && entry.repo.product && typeof entry.repo.product === 'object' ? entry.repo.product : null;
    if (!entry.known) {
      box.classList.add('repo-unchecked');
      const line = el('div', 'repo-line');
      line.append(el('b', 'repo-name', entry.repo.owner + '/' + entry.repo.name));
      line.append(el('span', 'repo-ref', refText(entry.repo)));
      // a repo without a package list was checked: the row says that, never
      // "Not checked" (uncheckedWords, pure for the tests); a row with a
      // product keeps its package state as the quiet line of packagesLine
      const words = product ? { state: null, quiet: packagesLine(entry.repo) } : uncheckedWords(entry.repo);
      if (words.state) {
        const state = el('span', 'repo-counts repo-state');
        state.append(glyph('none'));
        state.append(el('b', null, words.state));
        line.append(state);
      }
      box.append(line);
      // the quiet line would say the same sentence twice
      if (words.quiet) box.append(el('p', 'repo-quiet', words.quiet));
      // a repo that is a product says so even when its packages were not read
      for (const node of productNodes(entry)) box.append(node);
      if (canRest(entry.repo)) {
        const again = el('button', 'btn repo-rest', 'Check the rest');
        again.type = 'button';
        again.addEventListener('click', () => ctx.onRest(section, title));
        box.append(again);
      }
      return box;
    }
    const button = el('button', 'repo-open');
    button.type = 'button';
    button.setAttribute('aria-pressed', String(pressedKey === entry.key));
    button.dataset.focusKey = 'repo-' + entry.repo.key;
    const line = el('div', 'repo-line');
    line.append(el('b', 'repo-name', entry.repo.owner + '/' + entry.repo.name));
    line.append(el('span', 'repo-ref', refText(entry.repo)));
    const counts = el('span', 'repo-counts');
    for (const key of PRIORITY_ORDER) {
      const n = entry.counts[key];
      if (!(n > 0)) continue;
      const sign = el('span', 'repo-sign');
      sign.append(glyph(key === 'P1+' ? 'p1x' : key === 'Unscored' ? 'none' : key.toLowerCase()));
      sign.append(el('b', null, fmtInt(n)));
      sign.append(el('span', null, key === 'Unscored' ? 'Not rated yet' : key));
      counts.append(sign);
    }
    line.append(counts);
    button.append(line);
    // the harmful packages: the sure ones as today, one line each; the names
    // that are not sure stand together as one line, and never say "Remove it"
    //
    const sureHarmful = [];
    const unsureHarmful = [];
    for (const pkg of entry.malware) {
      if (pkg && pkg.sure === false) unsureHarmful.push(pkg);
      else sureHarmful.push(pkg);
    }
    for (const pkg of sureHarmful) {
      const bad = el('span', 'repo-first');
      bad.append(el('b', null, 'Harmful package: ' + packageText(pkg.name) + ' ' + pkg.version + '. Remove it.'));
      button.append(bad);
    }
    if (unsureHarmful.length > 0) {
      const bad = el('span', 'repo-first');
      bad.append(el('b', null, harmfulUnsureText(unsureHarmful)));
      button.append(bad);
    }
    // the product line stands above the first update: what the repo is and
    // what its CVEs wait for, before what to do with the CVEs it holds
    const productNodesHere = productNodes(entry);
    for (const node of productNodesHere) {
      if (!node.classList || !node.classList.contains('repo-hand')) button.append(node);
    }
    if (entry.first) {
      const first = el('span', 'repo-first');
      if (entry.first.lead) first.append(el('b', null, entry.first.lead));
      first.append(document.createTextNode(entry.first.rest || entry.first.plain || ''));
      button.append(first);
    }
    for (const text of entry.quiet) button.append(el('span', 'repo-quiet', text));
    button.addEventListener('click', () => ctx.onPick(entry));
    box.append(button);
    // the buttons of the CVEs that wait open the panel; they stand beside the
    // row button, never inside it (a button may not hold a button)
    for (const node of productNodesHere) {
      if (node.classList && node.classList.contains('repo-hand')) box.append(node);
    }
    // the flaws without a CVE number open in a list of links to OSV; the
    // opener stands beside the row button, never inside it
    if (entry.without.length > 0) {
      const open = el(
        'button',
        'repo-flaws',
        fmtInt(entry.without.length) + (entry.without.length === 1 ? ' flaw' : ' flaws') + ' without a CVE number'
      );
      open.type = 'button';
      open.setAttribute('aria-expanded', 'false');
      const list = el('ul', 'repo-flaw-list');
      list.hidden = true;
      for (const flaw of entry.without) {
        const li = el('li');
        if (ADVISORY_ID_RE.test(String(flaw.id))) {
          const link = el('a', null, String(flaw.id));
          link.href = 'https://osv.dev/vulnerability/' + flaw.id;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          li.append(link);
        } else {
          li.append(document.createTextNode(String(flaw.id)));
        }
        list.append(li);
      }
      open.addEventListener('click', () => {
        list.hidden = !list.hidden;
        open.setAttribute('aria-expanded', String(!list.hidden));
      });
      box.append(open, list);
    }
    // the ask of the repos that were not checked, as today, even on a known
    // row whose packages were not read
    if (canRest(entry.repo)) {
      const again = el('button', 'btn repo-rest', 'Check the rest');
      again.type = 'button';
      again.addEventListener('click', () => ctx.onRest(section, title));
      box.append(again);
    }
    return box;
  }

  return {
    show(on) {
      shown = on;
      if (!on) {
        pressedKey = null;
        rows.replaceChildren();
      }
      applyView();
    },
    setView(name) {
      view = name === 'chart' ? 'chart' : 'repos';
      applyView();
    },
    setModel(entries, key) {
      pressedKey = key || null;
      rows.replaceChildren();
      for (const entry of entries || []) rows.append(rowNode(entry));
      applyView();
    },
  };
}
