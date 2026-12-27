// Part 54: task 108, a repo check names the package lists it cannot read. The
// phoenix story through "+ Git repos" and through "Your list": a repo whose
// SBOM names only the npm packages, but which holds a mix.lock, is never clean
// and names the list. A repo without CVEs says the hedged sentence and the
// note, never the clean one. The card in "Your environment" names the list. A
// repo with only Package.resolved says the list it could not read, and the
// counts stay right. A reload keeps every note and asks nobody. The three hosts
// are answered inside the test (mock/repos/), so no check touches the network.
// estimate: 200 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));

export default async function ({ open, check, servers }) {
  // --- the helpers of the part ---------------------------------------------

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

  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  const rowsInfo = (pg) =>
    pg.ev(
      `[...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => ({
        name: li.querySelector('.git-name b').innerText,
        state: li.querySelector('.git-state').innerText,
      }))`
    );

  // the three sentences of the story, in the words the rows must wear
  const PHOENIX = '1 CVE, not all checked. Not read: mix.lock (Elixir).';
  const ZERO = 'No CVE found in what could be checked. Not read: mix.lock (Elixir).';
  const YOLO = 'Not read: Package.resolved (Swift), so nothing could be checked.';

  // --- the phoenix story through "+ Git repos", the card and a reload -------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1200 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      await openList(pg);
      // the three repos of the story: phoenix (npm + mix.lock), zero (no CVE,
      // mix.lock), yolo (only Package.resolved)
      await type(pg, '[data-focus-key="git-field"]', 'p/phoenix\nz/zero\ny/yolo');
      await add(pg);
      check(
        'the three repos join the list',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 3`)
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      check(
        'the check of the three repos ends',
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null`, 30000)
      );
      await sleep(300);
      const states = await rowsInfo(pg);
      const of = (name) => (states.find((r) => r.name === name) || {}).state || '';
      check(
        'the phoenix row names the list it cannot read and is not all checked',
        of('phoenix') === PHOENIX,
        of('phoenix')
      );
      check(
        'a repo without CVEs says the hedged sentence and the note, never the clean one',
        of('zero') === ZERO && !of('zero').includes('No known CVEs'),
        of('zero')
      );
      check('a repo with only Package.resolved names the list it could not read', of('yolo') === YOLO, of('yolo'));

      // the card in "Your environment" names the list, and is not clean
      await pg.ev(
        `(() => { const li = [...document.querySelectorAll('#git-repos-pop .git-row')].find((x) => x.querySelector('.git-name b').innerText === 'phoenix'); li.querySelector('.git-name').click(); })()`
      );
      check('the card of phoenix opens', await waitFor(pg, `!document.getElementById('map-card').hidden`, 10000));
      const card = await pg.ev(`document.getElementById('map-card').innerText`);
      check('the card is the one of phoenix', card.includes('p/phoenix'), card.slice(0, 120));
      check('the card names the list it cannot read', card.includes('Not read: mix.lock (Elixir).'), card.slice(0, 240));
      check('the card is not clean', !card.includes('No known CVEs'), card.slice(0, 240));

      // a reload keeps every note and asks nobody
      const awayBefore = away(pg).length;
      await pg.send('Page.reload', {});
      check(
        'the page is back after the reload',
        await waitFor(pg, `!!window.__cpv && window.__cpv.store.state.ready`, 15000)
      );
      await openList(pg);
      check(
        'the list holds the three repos after the reload',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 3`, 10000)
      );
      await sleep(300);
      const after = await rowsInfo(pg);
      const ofAfter = (name) => (after.find((r) => r.name === name) || {}).state || '';
      check(
        'a reload keeps the note of every repo',
        ofAfter('phoenix') === PHOENIX && ofAfter('zero') === ZERO && ofAfter('yolo') === YOLO,
        JSON.stringify(after)
      );
      check('the reload asks nobody', away(pg).length === awayBefore, away(pg).slice(awayBefore).join('|'));
    } finally {
      pg.close();
    }
  }

  // --- a repo that was read in full stays clean ------------------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1200 });
    try {
      await fresh(pg, '/?debug#environment');
      await answerRepos(pg);
      await openList(pg);
      await type(pg, '[data-focus-key="git-field"]', 'a/alpha\nd/delta');
      await add(pg);
      await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 2`);
      await pg.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
      const says = (name, text) =>
        waitFor(
          pg,
          `[...document.querySelectorAll('#git-repos-pop .git-row')].some((li) => li.querySelector('.git-name b').innerText === '${name}' && li.querySelector('.git-state').innerText === '${text}')`,
          30000
        );
      check('a repo without CVEs and without an unread list says the clean sentence', await says('delta', 'No known CVEs'));
      check('a repo that was read in full says only its CVEs', await says('alpha', '2 CVEs'), JSON.stringify(await rowsInfo(pg)));
    } finally {
      pg.close();
    }
  }

  // --- the phoenix story through "Your list" --------------------------------
  {
    const pg = await openPage('/?debug#list', { w: 1440, h: 1200 });
    try {
      await fresh(pg, '/?debug#list');
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'p/phoenix');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check(
        'the repo is checked in "Your list"',
        await waitFor(
          pg,
          `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 1`,
          20000
        )
      );
      await sleep(300);
      const row = await pg.ev(
        `(() => { const r = document.querySelector('.repo-row'); return { text: r.innerText, quiet: [...r.querySelectorAll('.repo-quiet')].map((n) => n.innerText) }; })()`
      );
      check(
        'the row of "Your list" names the list it cannot read',
        row.quiet.includes('Not read: mix.lock (Elixir).'),
        JSON.stringify(row.quiet)
      );
      check('the row of "Your list" is not clean', !row.text.includes('No known CVEs'), row.text.slice(0, 240));
      // the counts of the sentence: one repo, checked (it was read), none not
      const sub = await pg.ev(`document.getElementById('subline').innerText`);
      check('the sentence counts the repo as checked', sub.includes('1 repo: 1 checked, 0 not'), sub);
    } finally {
      pg.close();
    }
  }

  // --- the repo with only Package.resolved, beside one with a CVE ----------
  {
    const pg = await openPage('/?debug#list', { w: 1440, h: 1200 });
    try {
      await fresh(pg, '/?debug#list');
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      // yolo alone holds no CVE, so the screen would not show the counts;
      // beside phoenix, which holds one, the counts stand
      await setBox(pg, 'p/phoenix\ny/yolo');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check(
        'the two repos are checked',
        await waitFor(
          pg,
          `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 2`,
          20000
        )
      );
      await sleep(300);
      const row = await pg.ev(
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.innerText.includes('y/yolo')); return r ? r.innerText : ''; })()`
      );
      check(
        'the repo with only Package.resolved says the list it could not read, never "No package list found"',
        row.includes('Not read: Package.resolved (Swift), so nothing could be checked.') &&
          !row.includes('No package list found'),
        row.slice(0, 240)
      );
      // shown as not checked: the counts keep it out of the checked ones
      const sub = await pg.ev(`document.getElementById('subline').innerText`);
      check('the counts show it as not checked', sub.includes('2 repos: 1 checked, 1 not'), sub);
    } finally {
      pg.close();
    }
  }
}
