// Part 58: task 115, four sentences that are not true. In "Your list" the box
// shows the whole word of a broken CVE number ("1 not recognised:
// CVE-2021-44OO28.", a word of 41 characters cut at 40 and ended with "..."),
// names the lines that are no CVE ID and no repo ("Not recognised:
// phoenixframework. Type CVE IDs or repos as owner/name.", the first three and
// "and N more", while six lines keep the quiet sentence of today), and the
// sentence under the headline stays out when no package of any repo was
// checked (one repo whose tag does not exist). In "Your environment" the tile,
// the row, the card and the list of the top bar tell the one story of the
// check: a repo whose packages were checked says "No CVE found in what could
// be checked", and only a repo where no package had an exact version or whose
// check failed keeps its words. The three hosts are answered inside the test
// (mock/repos/), so no check touches the network.
// estimate: 90 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));

export default async function ({ open, check, servers }) {
  // --- "Your list": the broken word, the plain lines, the repo of no tag -----
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      // the box, as a person fills it: the text stands, then the button is pressed
      const setBox = (text) =>
        pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const press = async () => {
        await sleep(250); // the button label follows the text
        await pg.ev(`document.getElementById('rank-btn').click()`);
      };
      const note = () => pg.ev(`document.getElementById('file-note').textContent`);

      // the CVE number cut in the middle: the whole word, never a cut
      await setBox('CVE-2021-44OO28');
      await press();
      check(
        'the broken id shows the whole word the person typed',
        await waitFor(pg, `document.getElementById('file-note').textContent === '1 not recognised: CVE-2021-44OO28.'`),
        String(await note())
      );
      // a word of 41 characters shows 40 and "..."
      const w41 = 'CVE-2021-44' + 'O'.repeat(30);
      const cut41 = '1 not recognised: ' + w41.slice(0, 40) + '...';
      await setBox(w41);
      await press();
      check(
        'a word of 41 characters is cut at 40 and ends in "..."',
        await waitFor(pg, `document.getElementById('file-note').textContent === ${JSON.stringify(cut41 + '.')}`),
        String(await note())
      );

      // the line that is no repo, in silence: named, with the advice of the box
      await setBox('phoenixframework');
      await press();
      check(
        'the plain line is named, with the advice of the box',
        await waitFor(
          pg,
          `document.getElementById('file-note').textContent === 'Not recognised: phoenixframework. Type CVE IDs or repos as owner/name.'`
        ),
        String(await note())
      );
      // several such lines: the first three and "and N more"
      await setBox('phoenix\nrails\nsinatra\nsidekiq');
      await press();
      check(
        'four plain lines name the first three and "and 1 more"',
        await waitFor(
          pg,
          `document.getElementById('file-note').textContent === 'Not recognised: phoenix, rails, sinatra and 1 more. Type CVE IDs or repos as owner/name.'`
        ),
        String(await note())
      );
      // a long text: more than five lines without any CVE or repo keep today
      await setBox('one\ntwo\nthree\nfour\nfive\nsix');
      await press();
      check(
        'six plain lines keep the quiet sentence of today',
        await waitFor(pg, `document.getElementById('file-note').textContent === 'No CVE IDs found in the text.'`),
        String(await note())
      );

      // one repo whose tag does not exist: the sentence under the headline
      // stays out while no package of any repo was checked
      await setBox('r/ref@v9');
      await press();
      check(
        'the check of the repo of no tag ends',
        await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 1`, 20000)
      );
      const head = await pg.ev(`(() => {
        const row = document.querySelector('.repo-row');
        return {
          headline: document.getElementById('headline').textContent,
          subline: document.getElementById('subline').textContent,
          row: row ? row.textContent : '',
        };
      })()`);
      check('the headline is not calm', head.headline === 'Not everything could be checked', head.headline);
      check('the row names the missing tag', head.row.includes('This repo has no tag or commit "v9".'), head.row.slice(0, 160));
      check(
        'the sentence of the part that could be checked stays out',
        head.subline === '',
        JSON.stringify(head.subline)
      );
    } finally {
      pg.close();
    }
  }

  // --- "Your environment": the tile, the row, the card and the top list ------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`, 15000);
      // the repos join through the field of "+ Git repos", as a person does:
      // f/fifty holds 58 packages, 44 with an exact version and no CVE and 14
      // without a version; g/gap holds only packages without a version; s/sad
      // is the check that fails
      await pg.ev(`document.getElementById('git-repos-btn').click()`);
      check(
        'the list of the top bar opens',
        await waitFor(pg, `document.getElementById('git-repos-pop').matches(':popover-open')`, 10000)
      );
      for (const line of ['f/fifty', 'g/gap', 's/sad']) {
        await pg.ev(`(() => { const f = document.querySelector('#git-repos-pop textarea'); f.focus(); f.value = ${JSON.stringify(line)}; f.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await pg.key('Enter');
        await sleep(300);
      }
      check(
        'the three repos stand as rows',
        await waitFor(pg, `document.querySelectorAll('#git-repos-pop .git-row').length === 3`, 10000)
      );
      // nobody is asked before the press, as every add says
      check('adding the repos asks nobody', away(pg).length === 0, away(pg).join('|'));
      await pg.ev(`document.querySelector('#git-repos-pop [data-focus-key="git-check"]').click()`);
      check(
        'the check of the three repos ends',
        await waitFor(
          pg,
          `window.__cpv.store.state.repoCheck === null && [...document.querySelectorAll('#git-repos-pop .git-row .git-state')].some((n) => n.textContent === 'No CVE found in what could be checked')`,
          30000
        )
      );
      const states = await pg.ev(`[...document.querySelectorAll('#git-repos-pop .git-row')].map((li) => li.querySelector('.git-name b').textContent + ': ' + li.querySelector('.git-state').textContent)`);
      check(
        'the list of the top bar tells the one story of the check',
        states.join(' | ') ===
          'fifty: No CVE found in what could be checked | gap: Nothing could be checked: no package has an exact version | sad: Not checked: GitHub did not answer.',
        states.join(' | ')
      );
      // the popover goes away, so the drawing stands free
      await pg.ev(`(() => { const p = document.getElementById('git-repos-pop'); if (p.matches(':popover-open')) p.hidePopover(); })()`);

      // the tile of the drawing: its name tells the story, never a second set
      // of words
      const tileLabel = (name) =>
        pg.ev(`(() => { const t = [...document.querySelectorAll('.tile')].find((x) => (x.querySelector('.tile-name') || {}).textContent === ${JSON.stringify(name)}); return t ? t.getAttribute('aria-label') : null; })()`);
      check(
        'the tile of the checked repo tells the story of the list',
        await waitFor(
          pg,
          `(() => { const l = [...document.querySelectorAll('.tile')].map((x) => x.getAttribute('aria-label') || ''); return l.some((s) => s.includes('fifty, no CVE found in what could be checked')); })()`
        )
      );
      check(
        'the tile of the repo of no version keeps "could not be checked"',
        (await tileLabel('gap')) !== null && (await tileLabel('gap')).includes('gap, could not be checked'),
        String(await tileLabel('gap'))
      );
      check(
        'the tile of the failed check keeps its reason',
        (await tileLabel('sad')) !== null && (await tileLabel('sad')).includes('sad, GitHub did not answer.'),
        String(await tileLabel('sad'))
      );
      check('the tile of the checked repo carries no false word', !(await tileLabel('fifty')).includes('could not be checked'), String(await tileLabel('fifty')));

      // the row of "What you run": the same story, with the first letter raised
      const rowState = (name) =>
        pg.ev(`(() => { const li = [...document.querySelectorAll('#run-list .sys')].find((x) => (x.querySelector('.sys-name') || {}).textContent === ${JSON.stringify(name)}); return li ? (li.querySelector('.sys-state') || {}).textContent : null; })()`);
      check('the row of the checked repo tells the story of the list', (await rowState('fifty')) === 'No CVE found in what could be checked', String(await rowState('fifty')));
      check('the row of the repo of no version keeps "Could not be checked"', (await rowState('gap')) === 'Could not be checked', String(await rowState('gap')));
      check(
        'the row of the failed check keeps its reason',
        String(await rowState('sad')).startsWith('GitHub did not answer.'),
        String(await rowState('sad'))
      );

      // the card of each repo: the first line and the packages, the one story
      const openCard = (name) =>
        pg.ev(`(() => { const t = [...document.querySelectorAll('.tile')].find((x) => (x.querySelector('.tile-name') || {}).textContent === ${JSON.stringify(name)}); t.click(); })()`);
      const cardText = () => pg.ev(`document.getElementById('map-card').textContent`);
      await openCard('fifty');
      check(
        'the card of the checked repo tells the story of the list',
        await waitFor(
          pg,
          `!document.getElementById('map-card').hidden && document.getElementById('map-card').textContent.includes('No CVE found in what could be checked.') && document.getElementById('map-card').textContent.includes('58 packages, 14 without an exact version: check by hand')`,
          10000
        )
      );
      await openCard('gap');
      check(
        'the card of the repo of no version says nothing could be checked',
        await waitFor(
          pg,
          `document.getElementById('map-card').textContent.includes('Nothing could be checked: no package has an exact version.') && document.getElementById('map-card').textContent.includes('3 packages, 3 without an exact version: check by hand')`,
          10000
        )
      );
      await openCard('sad');
      check(
        'the card of the failed check keeps its reason, never a found sentence',
        await waitFor(
          pg,
          `!document.getElementById('map-card').hidden && document.getElementById('map-card').textContent.includes('GitHub did not answer.') && !document.getElementById('map-card').textContent.includes('No CVE found')`,
          10000
        ),
        String(await cardText()).slice(0, 240)
      );
      const cardFifty = await (async () => {
        await openCard('fifty');
        await sleep(300);
        return cardText();
      })();
      check(
        'the card of the checked repo never says "could not be checked"',
        !cardFifty.includes('could not be checked') && !cardFifty.includes('Could not be checked'),
        cardFifty.slice(0, 200)
      );
    } finally {
      pg.close();
    }
  }
}
