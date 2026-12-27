// Part 43: the results screen of a repo check. The headline names the worst
// repo; the panel "Your repos" holds one row per asked repo in the order of
// the task; every state that was not checked says its word; a row pressed
// filters the table, the counts and the picture; the switch shows the chart of
// today; "Check the rest" asks only after a press and joins its answer; and a
// name with HTML in it stays text. The three hosts are answered inside the
// test (mock/repos/), so no check touches the network.
// estimate: 180 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];
const LINES = [
  'v/virus',
  'l/lib@2.2.0',
  'e/eleven',
  'm/lib',
  't/taint',
  'd/delta',
  'w/wide',
  'n/nose@1a2b3c4d',
  'o/omit',
  'q/quiet',
  'r/ref@v9',
  's/sad',
  'p/press',
].join('\n');

const contrastSweep = (pg) =>
  pg.ev(`(() => {
    const nums = (s) => (s.match(/-?\\d+(\\.\\d+)?/g) || []).map(Number);
    const rel = (rgb) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]); };
    const bgOf = (node) => { let n = node; while (n && n !== document.documentElement) { const m = getComputedStyle(n).backgroundColor.match(/rgba?\\(([^)]+)\\)/); if (m) { const p = nums(m[1]); if (p.length >= 3 && (p.length < 4 || p[3] > 0.9)) return [p[0], p[1], p[2]]; } n = n.parentElement; } return [255, 255, 255]; };
    const out = [];
    for (const b of document.querySelectorAll('button')) {
      const r = b.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      const cs = getComputedStyle(b);
      if (cs.visibility === 'hidden' || cs.display === 'none' || b.hidden) continue;
      if (!b.offsetParent) continue;
      const bg = bgOf(b);
      const fg = nums(cs.color);
      const l1 = rel(fg); const l2 = rel(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      if (ratio < 4.5) out.push((b.className || b.tagName) + '=' + ratio.toFixed(2));
    }
    return out;
  })()`);

export default async function ({ open, check, servers }) {
  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  const repoHostsAsked = (pg) =>
    pg.requests.map((r) => r.url).filter((u) => REPO_HOSTS.some((h) => u.includes(h)));

  // the results screen with the whole set of repos, ranked
  const checked = async (pg) => {
    await answerRepos(pg);
    await waitFor(pg, `!document.getElementById('start-screen').hidden`);
    await setBox(pg, LINES);
    await sleep(300);
    await pg.ev(`document.getElementById('rank-btn').click()`);
    return waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 13`);
  };

  // --- the headline, the sentence and the rows, at 1440 ---------------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      check('the check answers with the whole set', await checked(pg));
      const head = await pg.ev(`document.getElementById('headline').textContent`);
      check('the headline names the worst repo that has a P1+, with its owner beside a fork', head === 'Start with l/lib', head);
      const sub = await pg.ev(`document.getElementById('subline').textContent`);
      check(
        'the sentence counts the repos, the checked and the not, the CVEs and the attacked',
        sub === '13 repos: 7 checked, 6 not. 5 CVEs, attackers use 2 of them.',
        sub
      );
      const names = await pg.ev(`[...document.querySelectorAll('.repo-row .repo-name')].map((n) => n.textContent)`);
      check(
        'the rows stand: harmful first, then most P1+, then P1, then P2, then the name, the not checked last',
        names.join('|') === 'v/virus|l/lib|e/eleven|m/lib|t/taint|d/delta|w/wide|n/nose|o/omit|p/press|q/quiet|r/ref|s/sad',
        names.join('|')
      );
      const refs = await pg.ev(`(() => { const rows = [...document.querySelectorAll('.repo-row')]; const of = (key) => { const row = rows.find((r) => r.querySelector('.repo-name').textContent.startsWith(key)); return row ? row.querySelector('.repo-ref').textContent : ''; }; return { lib: of('l/'), nose: of('n/'), delta: of('d/') }; })()`);
      check('a row says latest, tag or commit', refs.lib === 'tag 2.2.0' && refs.nose === 'commit 1a2b3c4d' && refs.delta === 'latest', JSON.stringify(refs));
      const first = await pg.ev(`(() => { const rows = [...document.querySelectorAll('.repo-row')]; const of = (key) => { const row = rows.find((r) => r.querySelector('.repo-name').textContent.startsWith(key)); const f = row ? row.querySelector('.repo-first') : null; return f ? f.textContent : ''; }; return { eleven: of('e/'), taint: of('t/'), virus: of('v/'), delta: of('d/') }; })()`);
      check(
        'the first update names the part after the colon, the clears and the urgent ones',
        first.eleven === 'First: update xstream 1.4.5 to 1.4.21. It clears 3 CVEs, among them 1 P1+ and 1 P1.',
        first.eleven
      );
      check('a harmful package stands first of all lines', first.virus === 'Harmful package: virus 1.2.3. Remove it.', first.virus);
      check('a name with HTML in it stays text', first.taint.includes('<img src=x onerror=alert(1)>'), first.taint);
      const taintImg = await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('t/')); return row.querySelector('img') !== null; })()`);
      check('the HTML of a name makes no element', taintImg === false);
      // p/press met GitHub's limit in this run, so nobody could look for other
      // package lists in d/delta: part 54 has the clean sentence without a limit
      check('a repo without CVEs is not called clean after the limit', first.delta === 'No CVE found in what could be checked.', first.delta);
      const signs = await pg.ev(`(() => { const rows = [...document.querySelectorAll('.repo-row')]; const of = (key) => { const row = rows.find((r) => r.querySelector('.repo-name').textContent.startsWith(key)); return row ? [...row.querySelectorAll('.repo-sign')].map((s) => s.textContent.trim()) : []; }; return { lib: of('l/'), wide: of('w/') }; })()`);
      check(
        'the counts carry their signs, only above zero, and "Not rated yet"',
        signs.lib.join(' ') === '2P1+ 1P1' && signs.wide.join(' ') === '1Not rated yet',
        JSON.stringify(signs)
      );
      // --- every not-checked reason, and no button where there is none -----
      const reasons = await pg.ev(`(() => { const rows = [...document.querySelectorAll('.repo-row')]; const of = (key) => { const row = rows.find((r) => r.querySelector('.repo-name').textContent.startsWith(key)); return row ? { text: row.textContent, buttons: row.querySelectorAll('button').length, dashed: row.querySelector('.repo-state .g') !== null } : null; }; return { omit: of('o/'), press: of('p/'), quiet: of('q/'), ref: of('r/'), sad: of('s/') }; })()`);
      check('a repo GitHub does not show says why', reasons.omit.text.includes('GitHub does not show this repo: it is private or the name is wrong.') && reasons.omit.buttons === 0 && reasons.omit.dashed, JSON.stringify(reasons.omit));
      check('a limit says the hour and offers the rest', reasons.press.text.includes('GitHub allows 60 questions an hour. Try again after') && reasons.press.buttons === 1, JSON.stringify(reasons.press));
      check('no package list says so, and the row was checked', reasons.quiet.text.includes('No package list found, so nothing could be checked.') && !reasons.quiet.text.includes('Not checked') && reasons.quiet.buttons === 0, JSON.stringify(reasons.quiet));
      check('a missing ref names it', reasons.ref.text.includes('This repo has no tag or commit "v9".') && reasons.ref.buttons === 0, JSON.stringify(reasons.ref));
      check('a failed ask says so and offers the rest', reasons.sad.text.includes('GitHub did not answer.') && reasons.sad.buttons === 1, JSON.stringify(reasons.sad));
      // --- the flaws without a CVE number open in a list of links ----------
      const flaws = await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('v/')); const open = row.querySelector('.repo-flaws'); const list = row.querySelector('.repo-flaw-list'); return { text: open.textContent, hidden: list.hidden, links: list.querySelectorAll('a').length, href: list.querySelector('a') ? list.querySelector('a').getAttribute('href') : '', rel: list.querySelector('a') ? list.querySelector('a').getAttribute('rel') : '' }; })()`);
      check('the flaws without a CVE number are named', flaws.text === '1 flaw without a CVE number' && flaws.hidden, JSON.stringify(flaws));
      await pg.ev(`[...document.querySelectorAll('.repo-row .repo-flaws')][0].click()`);
      const opened = await pg.ev(`(() => { const list = document.querySelector('.repo-flaw-list'); return { hidden: list.hidden, href: list.querySelector('a').getAttribute('href'), rel: list.querySelector('a').getAttribute('rel'), target: list.querySelector('a').target }; })()`);
      check('they open in a list with links to osv.dev', !opened.hidden && opened.href === 'https://osv.dev/vulnerability/MAL-2026-0001' && opened.rel === 'noopener noreferrer' && opened.target === '_blank', JSON.stringify(opened));
      // --- pressing a row filters the table, the counts and the picture ----
      const before = await pg.ev(`({ title: document.getElementById('list-title').textContent, points: window.__cpvExport.points().length })`);
      await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('l/')); row.querySelector('.repo-open').focus(); row.querySelector('.repo-open').click(); })()`);
      await sleep(300);
      const pressed = await pg.ev(`({ title: document.getElementById('list-title').textContent, points: window.__cpvExport.points(), pressed: [...document.querySelectorAll('.repo-open[aria-pressed=true]')].length, focus: document.activeElement.className, p1plus: document.querySelector('#groups button[data-group="P1+"] .n').textContent })`);
      check('a pressed row shows only its CVEs in the table', pressed.title === '3 CVEs in l/lib', pressed.title);
      check('the counts at the right belong to the pressed repo', pressed.p1plus === '2', pressed.p1plus);
      check('the picture shows only the CVEs of the repo', pressed.points.length === 3 && pressed.points.every((c) => ['CVE-2021-44228', 'CVE-2020-1472', 'CVE-2024-3094'].includes(c)), JSON.stringify(pressed.points));
      check('the row rests pressed and the focus stays on it', pressed.pressed === 1 && /repo-open/.test(pressed.focus), JSON.stringify(pressed));
      await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('l/')); row.querySelector('.repo-open').click(); })()`);
      await sleep(300);
      const again = await pg.ev(`({ title: document.getElementById('list-title').textContent, points: window.__cpvExport.points().length, pressed: [...document.querySelectorAll('.repo-open[aria-pressed=true]')].length })`);
      check('pressing it again shows all', again.title === 'All 5 CVEs' && again.points === before.points && again.pressed === 0, JSON.stringify(again));
      // --- the switch, and a change of the limits asks nobody --------------
      const keysBefore = await pg.ev(`Object.keys(localStorage).sort().join('|')`);
      await pg.ev(`[...document.querySelectorAll('#results-screen .seg button')].find((b) => b.textContent === 'Chart').click()`);
      await sleep(200);
      const chart = await pg.ev(`({ rows: document.querySelector('.repos-rows').hidden, plot: !!document.querySelector('#results-plot').offsetParent, limits: !!document.getElementById('cvss-thr').offsetParent })`);
      check('the switch shows the chart of today with its limits', chart.rows && chart.plot && chart.limits, JSON.stringify(chart));
      const asksBefore = repoHostsAsked(pg).length;
      await pg.ev(`(() => { const i = document.getElementById('cvss-thr'); i.value = '7'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(900);
      check('a change of the limits asks nobody', repoHostsAsked(pg).length === asksBefore, repoHostsAsked(pg).length - asksBefore + '');
      await pg.ev(`(() => { const i = document.getElementById('cvss-thr'); i.value = '6'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(500);
      await pg.ev(`[...document.querySelectorAll('#results-screen .seg button')].find((b) => b.textContent === 'Repos').click()`);
      await sleep(200);
      const back = await pg.ev(`({ rows: !document.querySelector('.repos-rows').hidden, plot: !!document.querySelector('#results-plot').offsetParent })`);
      check('and back to the rows', back.rows && !back.plot, JSON.stringify(back));
      const keysAfter = await pg.ev(`Object.keys(localStorage).sort().join('|')`);
      const added = keysAfter.split('|').filter((k) => k !== '' && !keysBefore.split('|').includes(k));
      check('the choice of the switch is not stored', added.length === 0 || (added.length === 1 && added[0] === 'cveque-thresholds'), keysBefore + ' / ' + keysAfter);
      // --- keyboard only ----------------------------------------------------
      await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('e/')); row.querySelector('.repo-open').focus(); })()`);
      await pg.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' });
      await pg.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: undefined });
      await sleep(300);
      const key = await pg.ev(`({ title: document.getElementById('list-title').textContent, focus: document.activeElement.className })`);
      check('Enter on a row filters, and the focus stays', key.title === '3 CVEs in eleven' && /repo-open/.test(key.focus), JSON.stringify(key));
      // --- another text ends the panel --------------------------------------
      await setBox(pg, '');
      await sleep(300);
      check('a hand edit ends the panel', await pg.ev(`document.querySelector('.repos-rows').hidden`));
    } finally {
      pg.close();
    }
  }

  // --- typed ids beside the repos -------------------------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'a/alpha\nCVE-2023-38545\nCVE-2021-1');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the typed list is ranked', await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 1`));
      const sub = await pg.ev(`document.getElementById('subline').textContent`);
      check('the ids of the box stand beside the repos in the sentence', sub === '1 repo: 1 checked, 0 not. 2 CVEs, attackers use 1 of them, 1 more from your list.', sub);
      const invalid = await pg.ev(`document.getElementById('invalid-line').textContent`);
      check('the line of not recognised ids stays', invalid.includes('not recognised'), invalid);
    } finally {
      pg.close();
    }
  }

  // --- the phone: nothing scrolls sideways ----------------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 390, h: 1400 });
    try {
      check('the check answers on the phone', await checked(pg));
      const wide = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('the results screen fits 390 px', wide <= 0, String(wide));
      const wrap = await pg.ev(`(() => { const name = [...document.querySelectorAll('.repo-row .repo-name')].find((n) => n.textContent === 't/taint'); const row = name.closest('.repo-row'); return name.getBoundingClientRect().width <= row.getBoundingClientRect().width; })()`);
      check('a long name wraps', wrap);
    } finally {
      pg.close();
    }
  }

  // --- "Check the rest": Stop, then the answer joins ------------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg, { delayMs: 250 });
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'd/delta\ns/sad\np/press');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the check answers', await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 3`));
      await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('p/')); row.querySelector('.repo-rest').click(); })()`);
      await sleep(300);
      const shown = await pg.ev(`(() => { const p = document.getElementById('repo-progress'); return { seen: p.checkVisibility() && !!p.closest('#results-screen'), focus: document.activeElement.id }; })()`);
      check('progress and Stop stand in the panel, the keyboard is on Stop', shown.seen && shown.focus === 'repo-stop', JSON.stringify(shown));
      await pg.ev(`document.getElementById('repo-stop').click()`);
      check('Stop stops the rest too', await waitFor(pg, `document.getElementById('status').textContent.includes('Stopped.')`));
      check('the stopped row stands as it was', await pg.ev(`[...document.querySelectorAll('.repo-row')].some((r) => r.querySelector('.repo-name').textContent.startsWith('p/') && r.textContent.includes('Not checked'))`));
      const before = repoHostsAsked(pg).length;
      await pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith('p/')); row.querySelector('.repo-rest').click(); })()`);
      check('the row that was asked again is checked now', await waitFor(pg, `[...document.querySelectorAll('.repo-row')].some((r) => r.querySelector('.repo-name').textContent.startsWith('p/') && r.textContent.includes('No known CVEs.'))`, 20000));
      const asked = repoHostsAsked(pg).slice(before).map((u) => new URL(u).pathname);
      const repoPaths = asked.filter((p) => p.startsWith('/repos/'));
      check(
        'the rest asks only for the repos that were not checked',
        repoPaths.length > 0 && repoPaths.every((p) => p.includes('/repos/p/press/') || p.includes('/repos/s/sad/')),
        asked.join(' | ')
      );
      // an edit of the list while the rest is asked: the late answer is dropped
      await pg.ev(`document.querySelector('.repo-rest').click()`);
      await sleep(300);
      await pg.ev(`document.getElementById('edit-list-btn').click()`);
      await sleep(1500);
      const late = await pg.ev(`({ start: !document.getElementById('start-screen').hidden, results: document.getElementById('results-screen').hidden, home: !!document.getElementById('repo-progress').closest('#start-screen'), busy: document.getElementById('rank-btn').disabled })`);
      check('"Edit list" ends the ask of the rest', late.start && late.results && late.home && !late.busy, JSON.stringify(late));
    } finally {
      pg.close();
    }
  }

  // --- contrast in light and dark -------------------------------------------
  for (const theme of ['light', 'dark']) {
    const pg = await open(servers.main + '/?theme=' + theme + '#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'l/lib@2.2.0\no/omit\nv/virus');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the results stand in ' + theme, await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 3`));
      const bad = await contrastSweep(pg);
      check('every button on the repo results keeps its contrast in ' + theme, bad.length === 0, bad.slice(0, 6).join(' | '));
    } finally {
      pg.close();
    }
  }
}
