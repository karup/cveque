// Part 49: the environment page says that a repo is a product. php/php-src is
// PHP: added through "+ Git repos" only GitHub and OSV are asked, and the row of the
// list, the card and the list beside the drawing say what the repo is, what its
// CVEs wait for and which of them the data holds. "Give php-src a tag" puts the
// focus in the tag field; a version typed is judged and everything follows;
// "main" names no version and is asked for a release tag; a fork (me/php-src)
// says nothing about PHP; the phone at 390 px fits without sideways scrolling.
// estimate: 130 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));
const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];
const onlyRepoHosts = (pg) => away(pg).length > 0 && away(pg).every((u) => REPO_HOSTS.includes(new URL(u).hostname));
// an added repo is checked at once: this waits for the end of it
const CHECKED = `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.drawing.systems.filter((s) => s.repo).every((s) => s.repo.checked)`;

// the row of the list of the top bar, the card and the list beside the drawing
const ROW_NO_TAG =
  'PHP itself: 1 CVE, 34 to check by hand, 3 of them attacked, no package list found. Give a tag, like php-1.2.3.';
const ROW_VERSION = 'PHP itself: 30 CVEs, 5 to check by hand, 1 of them attacked, packages not checked.';
const CARD_NO_TAG =
  'This repo is PHP itself. Which of its CVEs apply depends on the version: give a tag, like php-1.2.3.';
const CARD_VERSION = "This repo is PHP itself, version 8.1.10. PHP's own CVEs are in this list too.";
const CARD_MAIN = 'This repo is PHP itself, but "main" names no version. Give a release tag, like php-1.2.3.';

export default async function ({ open, check, servers }) {
  const openPage = (url, opts) => open(servers.main + url, opts);

  // a fresh drawing: the list and the store read the one storage
  const fresh = async (pg) => {
    await pg.ev('window.localStorage.clear()');
    await pg.send('Page.reload', {});
    await waitFor(pg, '!!window.__cpv', 15000);
  };

  const openList = async (pg) => {
    // the button toggles: open it only when it is shut
    const isOpen = await pg.ev(`document.getElementById('git-repos-pop').matches(':popover-open')`);
    if (!isOpen) await pg.ev(`document.getElementById('git-repos-btn').click()`);
    await waitFor(pg, `document.getElementById('git-repos-pop').matches(':popover-open')`);
  };

  // a repo through the field of the list, as a person adds it
  const addLine = async (pg, line, rowCount) => {
    await openList(pg);
    await pg.ev(
      `(() => { const i = document.querySelector('[data-focus-key="git-field"]'); i.value = ${JSON.stringify(line)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
    );
    await pg.ev(`document.querySelector('[data-focus-key="git-add"]').click()`);
    await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === ${rowCount}`);
  };

  // the expressions of the waits: strings, as waitFor reads them
  const rowIsExpr = (id, text) =>
    `(() => { const li = [...document.querySelectorAll('#git-repos-pop .git-row')].find((x) => x.dataset.id === ${JSON.stringify(id)}); return !!li && li.querySelector('.git-state').textContent === ${JSON.stringify(text)}; })()`;
  const settledExpr = (id) =>
    `(() => { const i = window.__cpv.store.state.systemInfo.get(${JSON.stringify(id)}); return !!i && !!i.product && i.product.state === 'ok'; })()`;

  // the readers of the same things, for the detail of a check
  const rowState = (pg, id) =>
    pg.ev(
      `(() => { const li = [...document.querySelectorAll('#git-repos-pop .git-row')].find((x) => x.dataset.id === ${JSON.stringify(id)}); return li ? li.querySelector('.git-state').textContent : null; })()`
    );
  const cardText = (pg) => pg.ev(`document.getElementById('map-card').textContent`);

  const openCard = async (pg, id) => {
    await pg.ev(`document.querySelector('.tile[data-id="${id}"]').click()`);
    await waitFor(pg, `!document.getElementById('map-card').hidden`);
  };

  const closeCard = async (pg) => {
    await pg.ev(`document.querySelector('#map-card .map-card-close').click()`);
    await waitFor(pg, `document.getElementById('map-card').hidden`);
  };

  const effectText = (pg) => pg.ev(`document.getElementById('env-effect-text').textContent`);

  const countersOf = (pg) =>
    pg.ev(
      `(() => { const out = {}; for (const b of document.querySelectorAll('#env-counters .counter')) out[b.querySelector('.counter-label').textContent] = Number(b.querySelector('.counter-n').textContent.replace(/,/g, '')); return out; })()`
    );

  // --- the wide page: the row, the card, the list, the tag -------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await fresh(pg);
      await addLine(pg, 'php/php-src', 1);
      check('adding the repo asks only the three hosts', await waitFor(pg, CHECKED, 20000) && onlyRepoHosts(pg), away(pg).join('|'));
      check('the lookup of the product answers', await waitFor(pg, settledExpr('t1'), 30000));

      // the row of the list says what the repo is and what its CVEs wait for
      check(
        'the row says the CVEs of PHP and asks for a tag',
        await waitFor(pg, rowIsExpr('t1', ROW_NO_TAG), 10000),
        String(await rowState(pg, 't1'))
      );

      // the card: the product line right under the tag field, and the packages
      await pg.ev(`document.querySelector('[data-focus-key="git-open-t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      const card = await cardText(pg);
      check('the card says the repo is PHP itself and asks for a tag', card.includes(CARD_NO_TAG), card.slice(0, 220));
      check(
        'the card says that the repo has no package list',
        card.includes('Its packages: no package list found.') && !card.includes('Not checked yet'),
        card.slice(0, 220)
      );
      const quiet = await pg.ev(
        `[...document.querySelectorAll('#map-card [data-focus-key^="card-cve-"]')].map((r) => r.textContent)`
      );
      check(
        'the rows of the card say "check by hand", and nothing about a fixed version',
        quiet.length > 3 && quiet.slice(0, 4).every((w) => w.includes('check by hand') && !w.includes('fixed version')),
        JSON.stringify(quiet.slice(0, 3))
      );
      const tile = await pg.ev(`document.querySelector('.tile[data-id="t1"]').getAttribute('aria-label')`);
      check('the tile says the attacked CVEs, not "not checked"', tile.includes('php-src, 3 attacked CVEs to check by hand'), tile);
      const field = await pg.ev(
        `(() => {
          const card = document.getElementById('map-card');
          const f = card.querySelector('.sys-ver');
          const input = f ? f.querySelector('input') : null;
          const next = f ? f.nextElementSibling : null;
          return input
            ? { ph: input.placeholder, aria: input.getAttribute('aria-label'), next: next ? next.textContent : null }
            : null;
        })()`
      );
      check(
        'the product line stands right under the tag field',
        !!field &&
          field.ph === 'latest' &&
          field.aria === 'Tag or commit of php-src' &&
          field.next === CARD_NO_TAG,
        JSON.stringify(field).slice(0, 240)
      );

      // the list beside the drawing: the CVEs to check by hand, the tag button
      await closeCard(pg);
      const titled = await waitFor(
        pg,
        `document.getElementById('map-first-title') && document.getElementById('map-first-title').textContent === 'Check by hand'`,
        10000
      );
      check('the list beside the drawing says "Check by hand"', titled);
      const expected = await pg.ev(`(() => {
        const st = window.__cpv.store.state;
        const held = new Set(st.findings.map((r) => r.cve));
        return (st.unsure || [])
          .filter((r) => (r.priority === 'P1+' || r.priority === 'P1') && !held.has(r.cve))
          .map((r) => r.cve);
      })()`);
      const shown = await pg.ev(
        `[...document.querySelectorAll('#map-first .map-first-row .map-first-idline b')].map((b) => b.textContent)`
      );
      check(
        'the rows are the P1+ and P1 to check by hand, in the order of the store',
        expected.length > 0 && JSON.stringify(shown) === JSON.stringify(expected),
        JSON.stringify({ expected, shown })
      );
      const quids = await pg.ev(
        `(() => {
          const rows = [...document.querySelectorAll('#map-first .map-first-row')];
          return rows.map((r) => { const mid = r.querySelector('.map-first-mid'); return mid && mid.children[1] ? mid.children[1].textContent : null; });
        })()`
      );
      check(
        'the quiet part of every row says "php-src · check by hand", never a deadline',
        quids.length > 0 && quids.every((w) => w === 'php-src · check by hand'),
        JSON.stringify(quids)
      );
      const btn = await pg.ev(
        `(() => { const b = document.querySelector('#map-first .map-first-asks button'); return b ? { text: b.textContent, key: b.dataset.focusKey, n: document.querySelectorAll('#map-first .map-first-asks button').length } : null; })()`
      );
      check(
        'one button asks for the tag of php-src',
        !!btn && btn.text === 'Give php-src a tag' && btn.n === 1 && btn.key === 'first-ver-t1',
        JSON.stringify(btn)
      );

      // the line under the headline and the counters: the CVEs wait, and the
      // sentence asks for the tag; no zero and no "nothing" stands alone
      const effect = await effectText(pg);
      check(
        'the line under the headline says the repo was added and waits for its tag',
        effect.includes('php-src added. Give its tag to see which of 34 CVEs apply.') &&
          !effect.includes('0 CVEs') &&
          !effect.includes('not checked') &&
          !/nothing/i.test(effect),
        effect
      );
      const counters = await countersOf(pg);
      check(
        'the counters say the CVEs to check by hand, never a zero',
        counters['check by hand'] === 34 && counters['P1+'] === undefined,
        JSON.stringify(counters)
      );

      // the press: the card opens with the focus in the tag field
      await pg.ev(`document.querySelector('#map-first .map-first-asks button').click()`);
      const picked = await waitFor(
        pg,
        `!document.getElementById('map-card').hidden && document.activeElement && document.activeElement.dataset && document.activeElement.dataset.focusKey === 'card-ref-t1'`,
        10000
      );
      check('the press selects the system and the focus stands in its tag field', picked);

      // a version typed: the lookup answers again and everything follows
      const awayBefore = away(pg).length;
      await pg.ev(
        `(() => { const i = document.querySelector('#map-card [data-focus-key="card-ref-t1"]'); i.value = 'php-8.1.10'; i.dispatchEvent(new Event('change')); })()`
      );
      const judged = await waitFor(
        pg,
        `(() => { const st = window.__cpv.store.state; const i = st.systemInfo.get('t1'); return !!i && i.product.version === '8.1.10' && i.product.state === 'ok' && st.findings.filter((f) => f.system === 't1').length === 30; })()`,
        30000
      );
      check('the version is judged', judged);
      check('the version asks nobody outside', away(pg).length === awayBefore, away(pg).slice(awayBefore).join('|'));
      check(
        'the row says the CVEs of the version',
        await waitFor(pg, rowIsExpr('t1', ROW_VERSION), 10000),
        String(await rowState(pg, 't1'))
      );
      const card2 = await cardText(pg);
      check(
        'the card says the version and the CVEs of the product stand in the list',
        card2.includes(CARD_VERSION) && card2.includes('Its packages: not checked yet.'),
        card2.slice(0, 220)
      );
      check(
        'the rows of the card read "the project itself" with the fixed version',
        card2.includes('the project itself, fixed in 8.1.29'),
        ''
      );
      const tile2 = await pg.ev(`document.querySelector('.tile[data-id="t1"]').getAttribute('aria-label')`);
      check('the tile says what to fix first, before the packages are checked', /^php-src, [1-9]\d* to fix first/.test(tile2), tile2);
      await closeCard(pg);
      const fixTitle = await waitFor(
        pg,
        `document.getElementById('map-first-title') && document.getElementById('map-first-title').textContent === 'Fix first'`,
        10000
      );
      check('the list beside the drawing says "Fix first" for the version', fixTitle);
      const after = await pg.ev(`(() => {
        const rows = [...document.querySelectorAll('#map-first .map-first-row')];
        return {
          wheres: rows.map((r) => { const mid = r.querySelector('.map-first-mid'); return mid && mid.children[1] ? mid.children[1].textContent : null; }),
          asks: document.querySelectorAll('#map-first .map-first-asks button').length,
        };
      })()`);
      check(
        'the rows read "php-src itself" and no tag is asked any more',
        after.asks === 0 && after.wheres.length === 5 && after.wheres.every((w) => w.startsWith('php-src itself')),
        JSON.stringify(after)
      );

      // a branch names no version: the card and the row ask for a release tag
      await openCard(pg, 't1');
      await pg.ev(
        `(() => { const i = document.querySelector('#map-card [data-focus-key="card-ref-t1"]'); i.value = 'main'; i.dispatchEvent(new Event('change')); })()`
      );
      const back = await waitFor(
        pg,
        `(() => { const i = window.__cpv.store.state.systemInfo.get('t1'); return !!i && i.product.version === null && i.product.state === 'ok'; })()`,
        10000
      );
      check('the branch names no version again', back);
      const card3 = await cardText(pg);
      check('the card says "main" names no version and asks for a release tag', card3.includes(CARD_MAIN), card3.slice(0, 220));
      check(
        'the row asks for a tag again',
        await waitFor(pg, rowIsExpr('t1', ROW_NO_TAG.replace('no package list found', 'packages not checked')), 10000),
        String(await rowState(pg, 't1'))
      );
      await closeCard(pg);
      const handAgain = await waitFor(
        pg,
        `document.getElementById('map-first-title') && document.getElementById('map-first-title').textContent === 'Check by hand'`,
        10000
      );
      const btnAgain = await pg.ev(
        `(() => { const b = document.querySelector('#map-first .map-first-asks button'); return b ? b.textContent : null; })()`
      );
      check(
        'the list asks for the tag again',
        handAgain && btnAgain === 'Give php-src a tag',
        JSON.stringify({ handAgain, btnAgain })
      );
      check('the whole way asks only the three hosts', onlyRepoHosts(pg), away(pg).join('|'));
    } finally {
      pg.close();
    }
  }

  // --- the fork says nothing about PHP ---------------------------------------
  {
    const pg = await openPage('/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await fresh(pg);
      await addLine(pg, 'php/php-src', 1);
      check('the lookup of the product answers', await waitFor(pg, settledExpr('t1'), 30000));
      await addLine(pg, 'me/php-src', 2);
      check('adding the fork asks only the three hosts', await waitFor(pg, CHECKED, 20000) && onlyRepoHosts(pg), away(pg).join('|'));
      // the row of the fork reads as any repo, and says nothing about PHP
      const forkRow = await waitFor(
        pg,
        `(() => { const li = [...document.querySelectorAll('#git-repos-pop .git-row')].find((x) => x.dataset.id === 't3'); return !!li && li.querySelector('.git-state').textContent === 'No package list found, so nothing could be checked.'; })()`,
        10000
      );
      check('the fork reads as any repo, and says nothing about PHP', forkRow, String(await rowState(pg, 't3')));
      // the row's door into the page: the list shuts and the card of the fork opens
      await pg.ev(`document.querySelector('[data-focus-key="git-open-t3"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      const forkCard = await cardText(pg);
      check(
        'the card of the fork says nothing about PHP',
        !forkCard.includes('This repo is') &&
          !forkCard.includes('PHP itself') &&
          !forkCard.includes('Its packages') &&
          forkCard.includes('GitHub repo me/php-src') &&
          forkCard.includes('No package list found'),
        forkCard.slice(0, 220)
      );
      // and the row of the product stands beside it, unchanged
      check(
        'the row of the product stands beside the fork',
        await waitFor(pg, rowIsExpr('t1', ROW_NO_TAG), 10000),
        String(await rowState(pg, 't1'))
      );
    } finally {
      pg.close();
    }
  }

  // --- the phone: the long row and the card fit, nothing scrolls sideways ----
  {
    const pg = await openPage('/?debug#environment', { w: 390, h: 1400 });
    try {
      await answerRepos(pg);
      await fresh(pg);
      await addLine(pg, 'php/php-src', 1);
      check('the lookup of the product answers', await waitFor(pg, settledExpr('t1'), 30000));
      const fit = await pg.ev(
        `(() => {
          const pop = document.getElementById('git-repos-pop');
          return {
            over: document.documentElement.scrollWidth - window.innerWidth,
            popOver: pop.scrollWidth - pop.clientWidth,
            row: (document.querySelector('#git-repos-pop .git-row[data-id="t1"] .git-state') || {}).textContent,
          };
        })()`
      );
      check(
        'the phone fits the long row of the product, and nothing scrolls sideways',
        fit.over <= 0 && fit.popOver <= 0 && fit.row === ROW_NO_TAG,
        JSON.stringify(fit)
      );
      await pg.ev(`document.querySelector('[data-focus-key="git-open-t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await sleep(300);
      const cardFit = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      const card = await cardText(pg);
      check(
        'the phone shows the card of the product, and nothing scrolls sideways',
        cardFit <= 0 && card.includes(CARD_NO_TAG) && card.includes('Its packages: no package list found.'),
        JSON.stringify({ cardFit })
      );
      check('the phone asks no other host', onlyRepoHosts(pg), away(pg).join('|'));
    } finally {
      pg.close();
    }
  }
}
