// Part 57: task 114, the repo check is honest about two things. The names
// that are only suspected: "Harmful package" stands only when the advisory
// itself holds this exact version, so the yarn-alias cases of the mock
// (eslint-v7 and scheduler-0-13, where OSV answers for every version) say to
// check where the names come from, and a repo with only those never stands
// before a repo with attacked CVEs. And GitHub's own list (the SBOM, read
// without a tag) also counts test and example folders: the quiet line stands
// under the sub line of the results, on the cards of "Your environment", in
// the rows of the top list and once in the text export. The three hosts are
// answered inside the test (mock/repos/), so no check touches the network.
// estimate: 60 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const NOTE = "GitHub's lists also count test and example folders.";
const CARD_NOTE = "GitHub's list also counts test and example folders.";
const UNSURE_LINE =
  '2 packages have the names of harmful packages: eslint-v7 and scheduler-0-13. Check where they come from.';

export default async function ({ open, check, servers }) {
  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  // --- "Your list": the results of the three repos ---------------------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'k/alias\nv/virus\nl/lib@2.2.0');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check(
        'the check answers',
        await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 3`)
      );
      const names = await pg.ev(`[...document.querySelectorAll('.repo-row .repo-name')].map((n) => n.textContent)`);
      check(
        'the sure harmful package first, then the repo with the attacked CVEs, and the unsure-only repo last',
        names.join('|') === 'v/virus|l/lib|k/alias',
        names.join('|')
      );
      const head = await pg.ev(`document.getElementById('headline').textContent`);
      check('the headline names the repo with the attacked CVEs, not the unsure one', head === 'Start with lib', head);
      const first = await pg.ev(`(() => { const rows = [...document.querySelectorAll('.repo-row')]; const of = (key) => { const row = rows.find((r) => r.querySelector('.repo-name').textContent.startsWith(key)); const f = row ? row.querySelector('.repo-first') : null; return f ? f.textContent : ''; }; return { virus: of('v/'), alias: of('k/') }; })()`);
      check('the sure one says "Remove it"', first.virus === 'Harmful package: virus 1.2.3. Remove it.', first.virus);
      check('the unsure ones are one line', first.alias === UNSURE_LINE, first.alias);
      check('the unsure line never says "Harmful package" and never says "Remove it"', !first.alias.includes('Harmful package') && !first.alias.includes('Remove it'), first.alias);
      const sub = await pg.ev(`document.getElementById('subline').textContent`);
      check(
        'the sentence counts the repos and the CVEs',
        sub === '3 repos: 3 checked, 0 not. 3 CVEs, attackers use 2 of them.',
        sub
      );
      const line = await pg.ev(`(() => { const n = document.getElementById('repo-source-line'); return { hidden: n.hidden, text: n.textContent }; })()`);
      check('the quiet line of GitHub’s list stands under the sub line', !line.hidden && line.text === NOTE, JSON.stringify(line));
      // the text export carries the same line once, at the end
      const exp = await pg.ev(`(() => { const t = window.__cpvExport.data().text; return { once: t.split(${JSON.stringify(NOTE)}).length - 1, ends: t.endsWith(${JSON.stringify(NOTE)}) }; })()`);
      check('the text export carries the quiet line once', exp.once === 1 && exp.ends, JSON.stringify(exp));
    } finally {
      pg.close();
    }
  }

  // --- "Your environment": the cards and the rows of the top list ------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await pg.ev(`(() => { window.__cpv.store.addRepos([{ owner: 'k', name: 'alias', ref: null }, { owner: 'v', name: 'virus', ref: null }]); return true; })()`);
      check('the two repos stand as tiles', await waitFor(pg, `document.querySelectorAll('.tile').length === 3`));
      // the unsure repo: the card tells to check, never "Harmful package"
      await pg.ev(`document.querySelector('.tile[data-id="t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      check(
        'the check of the unsure repo ends',
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('map-card').textContent.includes('Checked today,')`, 15000)
      );
      const card1 = await pg.ev(`document.getElementById('map-card').textContent`);
      check(
        'the unsure names are one line that never says "Remove it"',
        card1.includes(UNSURE_LINE) && !card1.includes('Harmful package:') && !card1.includes('Remove it'),
        card1.slice(0, 200)
      );
      check('the quiet line stands on the unsure card', card1.includes(CARD_NOTE), card1.slice(0, 200));
      // the sure repo: the card says "Remove it", as today
      await pg.ev(`document.querySelector('.tile[data-id="t2"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t2"]').click()`);
      check(
        'the check of the sure repo ends',
        await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('map-card').textContent.includes('Checked today,')`, 15000)
      );
      const card2 = await pg.ev(`document.getElementById('map-card').textContent`);
      check('the sure one says "Remove it"', card2.includes('Harmful package: virus 1.2.3. Remove it.'), card2.slice(0, 200));
      check('the quiet line stands on the sure card too', card2.includes(CARD_NOTE), card2.slice(0, 200));
      // the rows of the top list carry the same rule in short
      await pg.ev(`document.getElementById('git-repos-btn').click()`);
      check(
        'the list of the top bar opens',
        await waitFor(pg, `document.getElementById('git-repos-pop').matches(':popover-open') && document.querySelectorAll('#git-repos-pop .git-row').length === 2`)
      );
      const states = await pg.ev(`[...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => li.querySelector('.git-state').textContent)`);
      check(
        'the rows say the check for the unsure names and the removal for the sure one',
        states.join('|') === 'Check 2 packages with the names of harmful ones|Harmful package: virus',
        states.join('|')
      );
    } finally {
      pg.close();
    }
  }
}
