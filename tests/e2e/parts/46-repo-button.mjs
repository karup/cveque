// Part 46: the button "+ Git repos" at the top of every page and its list. The
// button stands before "Export" on all four pages and #how; the list opens
// below it over the open page (page, scroll place and address stay), adds
// through its field and says its three sentences, draws a row per repo in every
// state, removes with Undo, checks with the progress and the Stop of the repo
// check (also while the list is closed and the page changes), shows the CVEs in
// "Your list" (at once when the session holds the answers), takes the repo line
// of "Add a system", and agrees with the tiles at every step. The three hosts
// are answered inside the test (mock/repos/), so no check touches the network.
// estimate: 220 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));

export default async function ({ open, check, servers }) {
  // --- the helpers of the part ---------------------------------------------

  const enter = (pg) =>
    pg
      .send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' })
      .then(() => pg.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }));

  const openPage = (url, opts) => open(servers.main + url, opts);

  // a fresh drawing: the list and the store read the one storage, and every
  // part starts from an empty one of its own
  const fresh = async (pg, url) => {
    await pg.ev('window.localStorage.clear()');
    await pg.send('Page.reload', {});
    await waitFor(pg, '!!window.__cpv', 15000);
  };

  const openList = async (pg) => {
    await pg.ev(`document.getElementById('git-repos-btn').click()`);
    await waitFor(pg, `document.getElementById('git-repos-pop').matches(':popover-open')`);
  };

  const type = (pg, selector, text) =>
    pg.ev(
      `(() => { const i = document.querySelector(${JSON.stringify(selector)}); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
    );

  const add = (pg) => pg.ev(`document.querySelector('[data-focus-key="git-add"]').click()`);

  const rowsInfo = (pg) =>
    pg.ev(
      `[...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => ({
        id: li.dataset.id,
        name: li.querySelector('.git-name b').textContent,
        quiet: li.querySelector('.git-quiet').textContent,
        state: li.querySelector('.git-state').textContent,
        x: li.querySelector('.git-x').getAttribute('aria-label'),
      }))`
    );

  const counters = (pg) =>
    pg.ev(
      `(() => { const out = {}; for (const b of document.querySelectorAll('#env-counters .counter')) out[b.querySelector('.counter-label').textContent] = Number(b.querySelector('.counter-n').textContent.replace(/,/g, '')); return out; })()`
    );

  const fixGroups = (pg) =>
    pg.ev(
      `[...document.querySelectorAll('#fix-list .fix-group')].map((g) => ({
        name: g.querySelector('.fix-head-name').textContent,
        rows: [...g.querySelectorAll('.fix-cve-row')].map((r) => ({
          cve: r.querySelector('.fix-cve-id').textContent,
          pr: r.querySelector('.fix-cve-pr').textContent,
          reason: r.querySelector('.fix-cve-reason').textContent,
        })),
      }))`
    );

  const tilesAgree = async (pg) => {
    const held = await pg.ev(
      `(() => {
        const rows = [...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => li.querySelector('.git-name b').textContent);
        const tiles = [...document.querySelectorAll('#map-area .tile')].map((t) => t.querySelector('.tile-name').textContent);
        return { rows, tiles };
      })()`
    );
    const names = held.tiles.filter((n) => held.rows.includes(n));
    return names.length === held.rows.length && held.tiles.length === held.rows.length + 1;
  };

  // --- the button on every page, and the popover ----------------------------
  {
    const pg = await openPage('/?debug#latest', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, '!!window.__cpv');
      for (const [view, hash] of [
        ['latest', '#latest'],
        ['environment', '#environment'],
        ['compare', '#compare'],
        ['list', '#list'],
        ['how', '#how'],
      ]) {
        await pg.ev(`window.location.hash = ${JSON.stringify(hash)}`);
        await waitFor(pg, `document.body.dataset.view === ${JSON.stringify(view)}`);
        const btn = await pg.ev(
          `(() => {
            const b = document.getElementById('git-repos-btn');
            const exportWrap = document.querySelector('.export-wrap');
            const r = b.getBoundingClientRect();
            return {
              height: r.height,
              before: b.nextElementSibling === exportWrap,
              text: b.textContent,
              // the branch sign: seen, and hidden from a reader
              sign: !!b.querySelector('.icon[aria-hidden="true"] svg') && b.querySelector('.icon').getBoundingClientRect().width === 20,
            };
          })()`
        );
        check('the button wears the branch sign on ' + view, btn.sign === true, JSON.stringify(btn));
        check(
          'the button stands before Export on ' + view,
          btn.height >= 40 && btn.before && btn.text.indexOf('+ Git repos') === 0,
          JSON.stringify(btn)
        );
      }
      // the list over the open page: page, scroll place and address stay
      await pg.ev(`window.location.hash = '#latest'`);
      await waitFor(pg, `document.body.dataset.view === 'latest'`);
      await pg.ev('window.scrollTo(0, 600)');
      await sleep(200);
      const before = await pg.ev(`({ y: window.scrollY, hash: window.location.hash })`);
      await openList(pg);
      const during = await pg.ev(`({ y: window.scrollY, hash: window.location.hash, focus: document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : '' })`);
      check(
        'the list opens over the page without moving it',
        during.y === before.y && during.hash === before.hash && during.focus === 'git-field',
        JSON.stringify({ before, during })
      );
      // Esc closes and the keyboard goes back to the button
      await pg.key('Escape');
      check(
        'Esc closes the list and the keyboard returns to the button',
        await waitFor(
          pg,
          `!document.getElementById('git-repos-pop').matches(':popover-open') && document.activeElement === document.getElementById('git-repos-btn')`
        )
      );
      // the button again closes it
      await openList(pg);
      await pg.ev(`document.getElementById('git-repos-btn').click()`);
      check(
        'the button closes the list and the keyboard returns to it',
        await waitFor(
          pg,
          `!document.getElementById('git-repos-pop').matches(':popover-open') && document.activeElement === document.getElementById('git-repos-btn')`
        )
      );
      // a press outside closes it
      await openList(pg);
      await pg.mouse('mousePressed', 700, 800);
      await pg.mouse('mouseReleased', 700, 800);
      await waitFor(pg, `!document.getElementById('git-repos-pop').matches(':popover-open')`);
      check('a press outside closes the list', true);
      check('nothing is asked before a press on Check', away(pg).length === 0, away(pg).join('|'));
    } finally {
      pg.close();
    }
  }

  // --- add, the three sentences, the rows, remove and undo -------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      await openList(pg);
      check(
        'the empty list says what to add',
        await pg.ev(`!document.querySelector('#git-repos-pop .git-empty').hidden && document.querySelector('#git-repos-pop .git-empty').textContent === 'Add a public repo to see which CVEs apply to it.'`)
      );
      // not a repo: the sentence below the field, and the text stays
      await type(pg, '[data-focus-key="git-field"]', 'not a repo');
      await add(pg);
      // the first add waits for the saved drawing and its data
      await waitFor(pg, `!document.querySelector('#git-repos-pop .git-notice').hidden`, 15000);
      check(
        'a line that is no repo is told and the text stays',
        await pg.ev(
          `document.querySelector('#git-repos-pop .git-notice').textContent === 'This is no GitHub repo: not a repo' && document.querySelector('[data-focus-key="git-field"]').value === 'not a repo'`
        )
      );
      // an account page: the sentence names the account and offers one of its
      // repos, and nobody is asked
      await type(pg, '[data-focus-key="git-field"]', 'https://github.com/php');
      await add(pg);
      check(
        'an account page says the account and offers one of its repos',
        await waitFor(
          pg,
          `document.querySelector('#git-repos-pop .git-notice').textContent === 'php is an account, not one repo. Add one of its repos: php/name.' && document.querySelector('[data-focus-key="git-field"]').value === 'https://github.com/php' && document.querySelectorAll('#git-repos-pop .git-row').length === 0`,
          10000
        )
      );
      // one repo, then the same again
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      check(
        'the repo joins the list',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`)
      );
      // the add is the press: the repo is checked at once
      check(
        'an added repo is checked without another press',
        await waitFor(pg, `[...document.querySelectorAll('#git-repos-pop .git-state')].some((n) => n.textContent === '2 CVEs')`, 15000)
      );
      const one = (await rowsInfo(pg))[0] || {};
      check(
        'the row wears the sign, the name, the quiet line, the state and the X',
        one.name === 'alpha' &&
          one.quiet === 'a/alpha, latest' &&
          one.state === '2 CVEs' &&
          one.x === 'Remove alpha',
        JSON.stringify(one)
      );
      check(
        'the button wears the number of repos',
        await pg.ev(`document.getElementById('git-repos-btn').textContent.includes('1')`)
      );
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      check(
        'the repo that is there already is told',
        await pg.ev(
          `(document.querySelector('#git-repos-pop .git-notice').textContent === 'alpha is in the list already.' && document.querySelectorAll('#git-repos-pop .git-row').length === 1)`
        )
      );
      // several lines at once; the ones that come while one is checked wait
      // for the end of that check
      await type(pg, '[data-focus-key="git-field"]', 'b/beta');
      await add(pg);
      await type(pg, '[data-focus-key="git-field"]', 'd/delta\nc/gamma\ne/eleven');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 5`);
      check('the tiles agree with the list after the add', await tilesAgree(pg));
      // the check, with the progress and the Stop of the repo check
      await waitFor(pg, `!document.querySelector('#git-repos-pop .git-progress').hidden`);
      const during = await pg.ev(`document.querySelector('#git-repos-pop .git-progress').textContent`);
      check(
        'the progress stands in the list with the words of the repo check',
        /Asking (GitHub|OSV): [\d,]+ of [\d,]+ (repos|packages)/.test(during) && during.includes('Stop'),
        during
      );
      check(
        'the check ends and every row says its state',
        await waitFor(
          pg,
          `window.__cpv.store.state.repoCheck === null && [...document.querySelectorAll('#git-repos-pop .git-state')].filter((n) => !/^(Being checked|Not checked yet)/.test(n.textContent)).length === 5`,
          30000
        )
      );
      await sleep(300);
      check(
        'adding asks only the three hosts',
        away(pg).length > 0 && away(pg).every((u) => REPO_HOSTS.includes(new URL(u).hostname)),
        away(pg).join('|')
      );
      check(
        'the button offers the two that gave no answer',
        await pg.ev(`document.querySelector('[data-focus-key="git-check"]').textContent === 'Check 2 repos'`),
        await pg.ev(`document.querySelector('[data-focus-key="git-check"]').textContent`)
      );
      const states = await rowsInfo(pg);
      const of = (name) => (states.find((r) => r.name === name) || {}).state || '';
      check(
        'the row of a checked repo says its CVEs',
        of('alpha') === '2 CVEs' && of('eleven') === '3 CVEs, not all checked',
        JSON.stringify(states)
      );
      // c/gamma met GitHub's limit in this run, so nobody could look for other
      // package lists: part 54 has the clean sentence without a limit
      check(
        'a repo without CVEs is not called clean after the limit',
        of('delta') === 'No CVE found in what could be checked',
        of('delta')
      );
      check(
        'a repo GitHub does not show says why',
        of('beta') === 'Not checked: GitHub does not show this repo: it is private or the name is wrong.',
        of('beta')
      );
      check(
        'a repo under the limit says why',
        of('gamma').startsWith('Not checked: GitHub allows 60 questions an hour.'),
        of('gamma')
      );
      check('the tiles agree with the list after the check', await tilesAgree(pg));
      // HTML in a name stays text: the typed line stands as plain text in the
      // notice, and nothing of an answer turns into markup in the list
      await type(pg, '[data-focus-key="git-field"]', '<img src=x onerror=alert(1)>');
      await add(pg);
      const held = await pg.ev(
        `(() => {
          const n = document.querySelector('#git-repos-pop .git-notice');
          return { text: n.textContent, kids: n.children.length, imgs: document.querySelectorAll('#git-repos-pop img').length };
        })()`
      );
      check(
        'HTML in a name stays text in the list',
        held.text === 'This is no GitHub repo: <img src=x onerror=alert(1)>' && held.kids === 0 && held.imgs === 0,
        JSON.stringify(held)
      );
      // remove with Undo, and the keyboard goes to the next row
      const idsBefore = await pg.ev(
        `[...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => li.dataset.id)`
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-x-t1"]').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 4`);
      const removed = await pg.ev(
        `(() => {
          const line = document.querySelector('#git-repos-pop .git-removed');
          return { text: line.textContent, undo: !!line.querySelector('button'), focus: document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : '' };
        })()`
      );
      check(
        'the X removes the row and says it in the list with Undo',
        removed.text.includes('alpha removed') &&
          removed.undo &&
          removed.focus === 'git-open-' + idsBefore[1],
        JSON.stringify({ ...removed, idsBefore })
      );
      check('the tiles agree with the list after the remove', await tilesAgree(pg));
      await pg.ev(`document.querySelector('[data-focus-key="git-undo"]').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 5`);
      const back = (await rowsInfo(pg)).find((r) => r.name === 'alpha');
      // the lookup after a change draws the rows anew: the keyboard stays
      await pg.ev(`document.querySelector('[data-focus-key="git-x-t1"]').focus()`);
      await sleep(900);
      check(
        'the keyboard stays on its row when the list is drawn again',
        (await pg.ev(`document.activeElement.dataset.focusKey`)) === 'git-x-t1'
      );
      // Undo after another change brings back this repo and keeps the change
      await pg.ev(`document.querySelector('[data-focus-key="git-x-t1"]').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 4`);
      await type(pg, '[data-focus-key="git-field"]', 'n/later\nno repo here');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 5`);
      check(
        'of two lines the repo is added and only the mistyped one stays in the field',
        (await pg.ev(`document.querySelector('[data-focus-key="git-field"]').value`)) === 'no repo here'
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-undo"]').click()`);
      check(
        'Undo after another change brings the repo back and keeps the change',
        await waitFor(pg, `(() => { const t = [...document.querySelectorAll('#git-repos-pop .git-name b')].map((b) => b.textContent); return t.length === 6 && t.includes('alpha') && t.includes('later'); })()`)
      );
      await pg.ev(`[...document.querySelectorAll('#git-repos-pop .git-row')].find((li) => li.textContent.includes('later')).querySelector('.git-x').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 5`);
      await type(pg, '[data-focus-key="git-field"]', '');
      check(
        'Undo brings the repo and its check back',
        !!back && back.state === '2 CVEs',
        JSON.stringify(back)
      );
      // let the sleeping answers of the run finish before the page goes
      await sleep(1200);
    } finally {
      pg.close();
    }
  }

  // --- the check goes on while the list is closed and the page changes -------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg, { delayMs: 1500 });
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      // Stop ends the check without a failure, and says so in #status
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      await waitFor(pg, `!document.querySelector('#git-repos-pop .git-progress').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="git-stop"]').click()`);
      check(
        'Stop ends the check and #status says so',
        await waitFor(
          pg,
          `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.repoFailed === null && document.getElementById('status').textContent === 'Stopped.'`,
          20000
        )
      );
      // the check again, the list closed while it runs, and the page changes
      await openList(pg);
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      await waitFor(pg, `!document.querySelector('#git-repos-pop .git-progress').hidden`);
      await pg.key('Escape');
      await waitFor(pg, `!document.getElementById('git-repos-pop').matches(':popover-open')`);
      check(
        'the button at the top says the progress while the list is closed',
        await waitFor(pg, `document.getElementById('git-repos-btn').textContent.indexOf('Checking 1 of 1') !== -1`, 10000)
      );
      await pg.ev(`window.location.hash = '#latest'`);
      await waitFor(pg, `document.body.dataset.view === 'latest'`);
      check(
        'the check goes on while the page changes and ends once in #status',
        await waitFor(
          pg,
          `window.__cpv.store.state.repoCheck === null && document.getElementById('status').textContent === 'Checked 1 repo.'`,
          20000
        )
      );
      check(
        'the button at the top is back with its number',
        await waitFor(pg, `document.getElementById('git-repos-btn').textContent.indexOf('+ Git repos') === 0 && document.getElementById('git-repos-btn').textContent.includes('1')`)
      );
      await openList(pg);
      const state = (await rowsInfo(pg))[0] || {};
      check('the repo of the run is checked', state.state === '2 CVEs', JSON.stringify(state));
      await sleep(1500);
    } finally {
      pg.close();
    }
  }

  // --- "Show their CVEs": the question, the results at once, else the box ----
  {
    const pg = await openPage('/?debug#list', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#list');
      await answerRepos(pg);
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      check(
        'the repo is checked',
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.systemInfo.get([...document.querySelectorAll('#git-repos-pop .git-row')][0].dataset.id).state === 'ok'`, 20000)
      );
      // a list that is there is not lost without the question
      await type(pg, '#cve-text', 'CVE-2021-44228');
      await pg.ev(`document.querySelector('[data-focus-key="git-show"]').click()`);
      await waitFor(pg, `document.getElementById('view-ask') !== null`);
      const asked = await pg.ev(`document.getElementById('view-ask').textContent`);
      check('the page asks before the list is replaced', asked.includes('Replace it with the repos of your Git repos?'), asked.slice(0, 120));
      await pg.ev(`(() => { const b = [...document.querySelectorAll('#view-ask button')].find((x) => x.textContent === 'Cancel'); b.click(); })()`);
      await sleep(300);
      check(
        'Cancel keeps the list',
        await pg.ev(`document.getElementById('view-ask') === null && document.getElementById('cve-text').value === 'CVE-2021-44228'`)
      );
      // the session holds the answers: the results show at once
      const before = away(pg).length;
      await pg.ev(`document.querySelector('[data-focus-key="git-show"]').click()`);
      await waitFor(pg, `document.getElementById('view-ask') !== null`);
      await pg.ev(`(() => { const b = [...document.querySelectorAll('#view-ask button')].find((x) => x.textContent === 'Replace'); b.click(); })()`);
      check(
        'the results show at once from the answers of the session',
        await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2`, 20000)
      );
      check(
        'showing the CVEs asks nobody',
        away(pg).length === before,
        away(pg).slice(before).join('|')
      );
      check(
        'the box holds the repos and the undo bar stands',
        await pg.ev(`document.getElementById('cve-text').value === 'a/alpha' && document.getElementById('view-undo') !== null && document.getElementById('view-undo').textContent.includes('The list was replaced.')`)
      );
      await pg.ev(`document.querySelector('#view-undo button').click()`);
      await sleep(300);
      check(
        'Undo brings the old list back',
        await pg.ev(`document.getElementById('cve-text').value === 'CVE-2021-44228' && document.getElementById('view-undo') === null`)
      );
      // a new session: the box is filled and the button there asks
      await pg.send('Page.reload', {});
      await waitFor(pg, '!!window.__cpv');
      await type(pg, '#cve-text', '');
      await openList(pg);
      // the store opens the saved drawing a tick after the reload
      await waitFor(pg, `window.__cpv.store.state.ready && document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      const away0 = away(pg).length;
      await pg.ev(`document.querySelector('[data-focus-key="git-show"]').click()`);
      check(
        'else the box is filled and the button there says "Check 1 repo"',
        await waitFor(
          pg,
          `window.location.hash === '#list' && document.getElementById('cve-text').value === 'a/alpha' && !document.getElementById('start-screen').hidden && document.getElementById('rank-btn').textContent === 'Check 1 repo'`,
          10000
        )
      );
      check('the box is filled without asking', away(pg).length === away0, away(pg).slice(away0).join('|'));
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check(
        'the press there checks the repos',
        await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 2`, 20000)
      );
      const askedHosts = away(pg).slice(away0);
      check(
        'the press asks only the three hosts',
        askedHosts.length > 0 && askedHosts.every((u) => REPO_HOSTS.includes(new URL(u).hostname)),
        askedHosts.join('|')
      );
      // let the sleeping answers finish before the page goes
      await sleep(2000);
    } finally {
      pg.close();
    }
  }

  // --- the repo line of "Add a system" ----------------------------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      // the field opens its list only while it holds the focus, as a person's
      // typing does
      await pg.ev(`document.getElementById('empty-q').focus()`);
      await type(pg, '#empty-q', 'pallets/flask@2.2.0');
      await waitFor(pg, `!document.getElementById('empty-listbox').hidden`);
      const options = await pg.ev(
        `[...document.querySelectorAll('#empty-listbox [role=option]')].map((li) => li.textContent)`
      );
      check(
        'a repo line shows one choice in the empty field',
        options.length === 1 && options[0].includes('Add repo pallets/flask, tag 2.2.0'),
        JSON.stringify(options)
      );
      await enter(pg);
      check(
        'the choice adds the repo and opens the list',
        await waitFor(
          pg,
          `document.getElementById('git-repos-pop').matches(':popover-open') && [...document.querySelectorAll('#git-repos-pop .git-row')].some((li) => li.querySelector('.git-quiet').textContent === 'pallets/flask, tag 2.2.0')`,
          10000
        )
      );
      check(
        'a repo added as a system is checked without another press',
        await waitFor(pg, `window.__cpv.store.state.drawing.systems.some((s) => s.repo && s.repo.checked)`, 15000)
      );
      // the same in the add field of the lists
      await pg.key('Escape');
      await pg.ev(`document.getElementById('form-lists').click()`);
      await waitFor(pg, `!!document.querySelector('#add-q').offsetParent`);
      await pg.ev(`document.getElementById('add-q').focus()`);
      await type(pg, '#add-q', 'juice/shop');
      await waitFor(pg, `!document.getElementById('add-listbox').hidden`);
      const more = await pg.ev(
        `[...document.querySelectorAll('#add-listbox [role=option]')].map((li) => li.textContent)`
      );
      check(
        'a repo line shows one choice in the add field',
        more.length === 1 && more[0].includes('Add repo juice/shop, latest'),
        JSON.stringify(more)
      );
      await enter(pg);
      await sleep(500);
      const detail = await pg.ev(
        `(() => ({
          pop: document.getElementById('git-repos-pop').matches(':popover-open'),
          rows: [...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => li.querySelector('.git-quiet').textContent),
          systems: window.__cpv.store.state.drawing.systems.map((s) => (s.repo ? s.repo.owner + '/' + s.repo.name : s.kind)),
          listbox: document.getElementById('add-listbox').hidden,
          active: document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : document.activeElement && document.activeElement.id,
        }))()`
      );
      check('the choice adds it and opens the list on it', detail.pop && detail.rows.length === 2, JSON.stringify(detail));
    } finally {
      pg.close();
    }
  }

  // --- keyboard only -----------------------------------------------------------
  {
    const pg = await openPage('/?debug#latest', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#latest');
      await answerRepos(pg);
      await pg.ev(`document.getElementById('git-repos-btn').focus()`);
      await enter(pg);
      check(
        'Enter on the button opens the list and the keyboard goes to the field',
        await waitFor(
          pg,
          `document.getElementById('git-repos-pop').matches(':popover-open') && document.activeElement.dataset.focusKey === 'git-field'`
        )
      );
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await enter(pg);
      check(
        'Enter in the field adds the repo',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`)
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-x-t1"]').focus()`);
      await enter(pg);
      check(
        'Enter on the X removes the row and the keyboard goes on',
        await waitFor(
          pg,
          `document.querySelectorAll('#git-repos-pop .git-row').length === 0 && document.activeElement.dataset.focusKey === 'git-field'`
        )
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-undo"]').focus()`);
      await enter(pg);
      check(
        'Enter on Undo brings the repo back',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`)
      );
      await pg.ev(`document.getElementById('git-repos-btn').focus()`);
      await enter(pg);
      await pg.key('Escape');
      check(
        'Escape closes and the keyboard returns to the button',
        await waitFor(
          pg,
          `!document.getElementById('git-repos-pop').matches(':popover-open') && document.activeElement === document.getElementById('git-repos-btn')`
        )
      );
    } finally {
      pg.close();
    }
  }

  // --- the contrast in light and dark ------------------------------------------
  const contrastSweep = (pg) =>
    pg.ev(
      `(() => {
        const nums = (s) => (s.match(/-?\\d+(\\.\\d+)?/g) || []).map(Number);
        const rel = (rgb) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]); };
        const bgOf = (node) => { let n = node; while (n && n !== document.documentElement) { const m = getComputedStyle(n).backgroundColor.match(/rgba?\\(([^)]+)\\)/); if (m) { const p = nums(m[1]); if (p.length >= 3 && (p.length < 4 || p[3] > 0.9)) return [p[0], p[1], p[2]]; } n = n.parentElement; } return [255, 255, 255]; };
        const out = [];
        for (const b of document.querySelectorAll('#git-repos-pop button')) {
          const r = b.getBoundingClientRect();
          if (!r.width || !r.height) continue;
          const cs = getComputedStyle(b);
          if (cs.visibility === 'hidden' || cs.display === 'none' || b.hidden) continue;
          const bg = bgOf(b);
          const fg = nums(cs.color);
          const l1 = rel(fg);
          const l2 = rel(bg);
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          if (ratio < 4.5) out.push((b.className || b.tagName) + '=' + ratio.toFixed(2));
        }
        return out;
      })()`
    );
  for (const theme of ['light', 'dark']) {
    const pg = await openPage('/?theme=' + theme + '&debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?theme=' + theme + '&debug#environment');
      await answerRepos(pg);
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      check(
        'the repo is checked in ' + theme,
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.systemInfo.get('t1').state === 'ok'`, 20000)
      );
      const bad = await contrastSweep(pg);
      check(
        'every button of the list keeps its contrast in ' + theme,
        bad.length === 0,
        bad.slice(0, 6).join(' | ')
      );
      await sleep(1200);
    } finally {
      pg.close();
    }
  }

  // --- the phone -----------------------------------------------------------------
  {
    const pg = await openPage('/?debug#latest', { w: 390, h: 844 });
    try {
      await fresh(pg, '/?debug#latest');
      await answerRepos(pg);
      const lines = await pg.ev(
        `(() => {
          const brand = document.querySelector('.brand').getBoundingClientRect();
          const btn = document.getElementById('git-repos-btn').getBoundingClientRect();
          const nav = document.querySelector('.viewnav').getBoundingClientRect();
          return { btn: { top: btn.top, bottom: btn.bottom, height: btn.height }, brand: { top: brand.top, bottom: brand.bottom }, nav: { top: nav.top } };
        })()`
      );
      check(
        'on the phone the button stands in the first line',
        lines.btn.height >= 40 && lines.btn.top < lines.brand.bottom && lines.btn.bottom > lines.brand.top && lines.nav.top >= lines.btn.bottom - 2,
        JSON.stringify(lines)
      );
      await openList(pg);
      const fit = await pg.ev(
        `(() => {
          const r = document.getElementById('git-repos-pop').getBoundingClientRect();
          const pop = document.getElementById('git-repos-pop');
          return {
            left: r.left,
            right: r.right,
            width: window.innerWidth,
            over: document.documentElement.scrollWidth - window.innerWidth,
            popOver: pop.scrollWidth - pop.clientWidth,
            focus: document.activeElement.dataset.focusKey === 'git-field',
          };
        })()`
      );
      check(
        'the list fits the phone and nothing scrolls sideways',
        fit.left >= 0 && fit.right <= fit.width && fit.over <= 0 && fit.popOver <= 0 && fit.focus,
        JSON.stringify(fit)
      );
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      const over = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('the phone still fits with a row', over <= 0, String(over));
    } finally {
      pg.close();
    }
  }

  // --- a repo of which nothing could be checked --------------------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'p/php-src');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      check(
        'the check of the repo ends',
        await waitFor(
          pg,
          `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.systemInfo.get('t1').state === 'ok'`,
          20000
        )
      );
      // four packages, all without an exact version: no CVE could be checked
      check(
        'a repo whose packages all lack an exact version says nothing could be checked',
        await waitFor(
          pg,
          `[...document.querySelectorAll('#git-repos-pop .git-row .git-state')].some((n) => n.textContent === 'Nothing could be checked: no package has an exact version')`,
          10000
        )
      );
      // the card of the repo says the same words with a full stop
      await pg.ev(`document.querySelector('[data-focus-key="git-open-t1"]').click()`);
      check(
        'the card says the same words with a full stop',
        await waitFor(
          pg,
          `!document.getElementById('map-card').hidden && document.getElementById('map-card').textContent.includes('Nothing could be checked: no package has an exact version.')`,
          10000
        )
      );
    } finally {
      pg.close();
    }
  }

  // --- the check the owner asked for by name ------------------------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      await pg.ev(`document.getElementById('empty-example').click()`);
      await waitFor(pg, `document.querySelectorAll('#fix-list .fix-cve-row').length > 0`, 20000);
      // every system of the example has its answer, and the page is drawn
      await waitFor(
        pg,
        `(() => { const all = [...window.__cpv.store.state.systemInfo.values()]; return all.length > 0 && all.every((i) => !['waiting', 'checking'].includes(i.state)); })()`,
        30000
      );
      await sleep(1000);
      const before = await counters(pg);
      const groups0 = await fixGroups(pg);
      const first5 = groups0
        .flatMap((g) => g.rows.map((r) => ({ cve: r.cve, pr: r.pr })))
        .slice(0, 5);
      const preCves = new Set(
        await pg.ev(`window.__cpv.store.state.findings.map((f) => f.cve)`)
      );
      check('the example stands with its counters and its first five', first5.length === 5, JSON.stringify({ before, first5 }));
      // the repo with a P1+, a P2 and a CVE the system has too
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'e/eleven');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      check(
        'the repo is checked',
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null && [...document.querySelectorAll('#git-repos-pop .git-row')].some((li) => li.querySelector('.git-state').textContent === '3 CVEs')`, 20000)
      );
      await sleep(400);
      // the CVEs the repo brings that the drawing did not hold, by priority
      const repoCves = await pg.ev(
        `(() => {
          const s = window.__cpv.store.state;
          const system = s.drawing.systems.find((x) => x.repo);
          return system.repo.cves.map((row) => ({ cve: row[0], priority: s.byCve.get(row[0]) ? s.byCve.get(row[0]).priority : null }));
        })()`
      );
      const after = await counters(pg);
      const grows = { 'P1+': 0, P1: 0, P2: 0 };
      for (const row of repoCves) {
        if (preCves.has(row.cve)) continue;
        if (row.priority === 'P1+' || row.priority === 'P1' || row.priority === 'P2') grows[row.priority] += 1;
      }
      const deltaOk = ['P1+', 'P1', 'P2'].every(
        (label) => (after[label] || 0) - (before[label] || 0) === grows[label]
      );
      check(
        'the counters grow by exactly the new CVEs',
        deltaOk,
        JSON.stringify({ before, after, grows, repoCves })
      );
      // the packages have their versions: nobody is asked for a tag
      const said = await pg.ev(`document.getElementById('env-effect-text').textContent`);
      check('a checked repo with certain CVEs is not asked for its tag', said.includes('eleven added') && !/Give its/.test(said), said);
      // the P1+ stands where the order of the page puts it
      const groups = await fixGroups(pg);
      const at = groups.findIndex((g) => g.rows.some((r) => r.cve === 'CVE-2021-44228' && r.reason.includes('xstream')));
      const head = at >= 0 ? groups[at].rows[0] : null;
      const band = groups.slice(0, Math.max(0, at)).every((g) => g.rows[0] && ['P1+', 'P1'].includes(g.rows[0].pr));
      check(
        'the P1+ of the repo stands where the order of the page puts it',
        at > 0 && head && head.pr === 'P1+' && head.cve === 'CVE-2021-44228' && band,
        JSON.stringify({ at, head, band })
      );
      // each priority is the one "Your list" shows for the same id
      const envPr = {};
      for (const row of groups[at].rows) envPr[row.cve] = row.pr;
      await pg.ev(`window.location.hash = '#list'`);
      await waitFor(pg, `document.body.dataset.view === 'list'`);
      await type(pg, '#cve-text', repoCves.map((r) => r.cve).join('\n'));
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 3`, 20000);
      const listPr = await pg.ev(
        `[...document.querySelectorAll('#table-body tr.row')].map((tr) => ({ cve: tr.querySelector('.c-id').firstChild.textContent, pr: tr.querySelector('.c-pr').textContent }))`
      );
      const same = listPr.every((row) => envPr[row.cve] === row.pr);
      check(
        'each priority is the one "Your list" shows for the same id',
        same,
        JSON.stringify({ envPr, listPr })
      );
      // X brings the old numbers back, Undo the new ones
      const repoId = await pg.ev(`window.__cpv.store.state.drawing.systems.find((s) => s.repo).id`);
      await pg.ev(`window.location.hash = '#environment'`);
      await waitFor(pg, `document.body.dataset.view === 'environment'`);
      await openList(pg);
      await pg.ev(`document.querySelector('[data-focus-key="git-x-${repoId}"]').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 0`);
      await sleep(400);
      const back = await counters(pg);
      check(
        'the X brings the old numbers back',
        JSON.stringify(back) === JSON.stringify(before),
        JSON.stringify({ before, back })
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-undo"]').click()`);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 1`);
      await sleep(400);
      const again = await counters(pg);
      check(
        'Undo brings the new numbers back',
        JSON.stringify(again) === JSON.stringify(after),
        JSON.stringify({ after, again })
      );
      await sleep(1500);
    } finally {
      pg.close();
    }
  }
}