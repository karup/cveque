// Part 45: the repo systems on the page "Your environment". The tile with the
// branch sign and its states, the card and the lists with the same facts, the
// check line with its Stop, the banner of a failed check, the sentences of the
// headline, the sign-in in front, the keyboard, the contrast in light and
// dark, the text with HTML, the drawing on a phone, and "Add to your repos"
// on the results of "Your list" with the saved drawing that survives a reload.
// The three hosts are answered inside the test (mock/repos/), so no check
// touches the network.
// estimate: 150 seconds (the runner runs the longest parts first)

import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));

export default async function ({ open, check, servers }) {
  const setup = (pg, repos) =>
    pg.ev(`(() => { const s = window.__cpv.store; s.addRepos(${JSON.stringify(repos)}); return s.state.drawing.systems.length; })()`);

  const openCard = (pg, id) => pg.ev(`document.querySelector('.tile[data-id="${id}"]').click()`);

  // --- the tile, the card, the lists and the panel --------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      const n = await setup(pg, [
        { owner: 'a', name: 'alpha', ref: null },
        { owner: 'b', name: 'beta', ref: null },
      ]);
      check('the repos stand as tiles, on the internet', n === 3 && (await waitFor(pg, `document.querySelectorAll('.tile').length === 3`)), String(n));
      const tile = await pg.ev(`(() => {
        const b = document.querySelector('.tile[data-id="t1"]');
        return { name: b.querySelector('.tile-name').textContent, unknown: b.classList.contains('unknown'), svg: !!b.querySelector('svg'), label: b.getAttribute('aria-label') };
      })()`);
      check('the tile wears the branch sign and the "?" of today', tile.name === 'alpha' && tile.unknown && tile.svg, JSON.stringify(tile));
      check('nothing is asked before a press', away(pg).length === 0, away(pg).join('|'));

      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      const card = await pg.ev(`(() => {
        const c = document.getElementById('map-card');
        const a = c.querySelector('.map-card-line a');
        const btn = c.querySelector('[data-focus-key="check-t1"]');
        return {
          text: c.textContent,
          href: a && a.href,
          target: a && a.target,
          rel: a && a.rel,
          check: !!btn,
          checkText: btn && btn.textContent,
        };
      })()`);
      check(
        'the card names the repo as a link and says it was not checked',
        card.text.includes('GitHub repo a/alpha') &&
          card.href === 'https://github.com/a/alpha' &&
          card.target === '_blank' &&
          card.rel === 'noopener noreferrer' &&
          card.text.includes('Not checked yet') &&
          card.check &&
          card.checkText === 'Check',
        JSON.stringify(card).slice(0, 200)
      );

      // the press, then the end state
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      check('the check ends and the card says when', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('map-card').textContent.includes('Checked today,')`, 15000));
      const after = await pg.ev(`(() => {
        const c = document.getElementById('map-card');
        const btn = c.querySelector('[data-focus-key="check-t1"]');
        return { text: c.textContent, again: !!btn && btn.textContent === 'Check again' };
      })()`);
      check(
        'the card names the first update and offers "Check again"',
        after.text.includes('First: update one 1.0.0 to 2.0.0. It clears 2 CVEs.') && after.again,
        after.text.slice(0, 200)
      );
      const tileAfter = await pg.ev(`document.querySelector('.tile[data-id="t1"]').getAttribute('aria-label')`);
      check('the tile counts the CVEs of the repo', tileAfter.includes('2 to fix first'), tileAfter);

      // the lists carry the same facts
      await pg.ev(`document.getElementById('form-lists').click()`);
      await waitFor(pg, `!!document.querySelector('#run-list .sys')`);
      const row = await pg.ev(`(() => {
        const li = [...document.querySelectorAll('#run-list .sys')].find((x) => x.dataset.id === 't1');
        const input = li.querySelector('.sys-ver input');
        return { name: li.querySelector('.sys-name').textContent, ph: input && input.placeholder, state: li.querySelector('.sys-state').textContent };
      })()`);
      check('the list row wears the name, the tag field and the state', row.name === 'alpha' && row.ph === 'latest' && !!row.state, JSON.stringify(row));
      await pg.ev(`(() => { const li = [...document.querySelectorAll('#run-list .sys')].find((x) => x.dataset.id === 't1'); li.querySelector('.sys-open').click(); })()`);
      await waitFor(pg, `!!document.getElementById('det-t1')`);
      const det = await pg.ev(`document.getElementById('det-t1').textContent`);
      check('the open row carries the same facts', det.includes('GitHub repo a/alpha') && det.includes('Check again') && det.includes('Tag or commit'), det.slice(0, 120));

      // "What to fix first" and the panel
      const fix = await pg.ev(`(() => {
        const head = document.querySelector('#fix-list .fix-head-name');
        const reasons = [...document.querySelectorAll('#fix-list .fix-cve-reason')].map((x) => x.textContent);
        return { head: head && head.textContent, reasons };
      })()`);
      check('the group names the repo and the rows name the package', fix.head === 'alpha' && fix.reasons.every((r) => r.startsWith('one 1.0.0, fixed in 2.0.0')), JSON.stringify(fix));
      await pg.ev(`document.querySelector('#fix-list .fix-cve-row').click()`);
      await waitFor(pg, `document.getElementById('cve-panel').open`);
      const panel = await pg.ev(`(() => ({ body: document.querySelector('#cve-panel .cp-body').textContent, name: document.querySelector('#cve-panel .cp-name').textContent }))()`);
      check('the panel names the package, the fixed version and the repo', panel.body.includes('one 1.0.0, fixed in 2.0.0, in a/alpha') && panel.name === 'alpha · latest', JSON.stringify(panel).slice(0, 200));
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(200);

      // a tag GitHub could not have is told and never enters the drawing
      await pg.ev(`document.getElementById('form-drawing').click()`);
      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`(() => { const i = document.querySelector('#map-card [data-focus-key="card-ref-t1"]'); i.value = 'my tag'; i.dispatchEvent(new Event('change')); })()`);
      check('an impossible tag is told and changes nothing', await waitFor(pg, `document.getElementById('cpv-toast') && document.getElementById('cpv-toast').textContent.includes('"my tag" is no tag or commit') && window.__cpv.store.state.drawing.systems.find((s) => s.id === 't1').repo.ref === null`));
      check('the CVEs of the card stay', (await pg.ev(`document.getElementById('map-card').textContent`)).includes('Checked today,'));
      // a possible one empties the old result and asks nobody
      const awayTag = away(pg).length;
      await pg.ev(`(() => { const i = document.querySelector('#map-card [data-focus-key="card-ref-t1"]'); i.value = 'v9'; i.dispatchEvent(new Event('change')); })()`);
      check('a changed tag takes the old CVEs away and offers "Check"', await waitFor(pg, `document.getElementById('map-card').textContent.includes('Not checked yet') && document.querySelector('[data-focus-key="check-t1"]').textContent === 'Check' && !window.__cpv.store.state.findings.some((f) => f.system === 't1')`));
      check('a changed tag asks nobody', away(pg).length === awayTag, away(pg).slice(awayTag).join('|'));
      await pg.ev(`document.getElementById('env-undo').click()`);
      check('undo brings the tag and its result back', await waitFor(pg, `document.getElementById('map-card').textContent.includes('Checked today,')`));
      await pg.ev(`document.querySelector('.map-card-close').click()`);

      // remove, then undo
      await pg.ev(`document.getElementById('form-drawing').click()`);
      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('#map-card [data-focus-key="rm2-t1"]').click()`);
      check('remove takes the repo away', await waitFor(pg, `window.__cpv.store.state.drawing.systems.every((s) => !s.repo || s.repo.owner !== 'a')`));
      await pg.ev(`document.getElementById('env-undo').click()`);
      check('undo brings the repo and its check back', await waitFor(pg, `window.__cpv.store.state.drawing.systems.some((s) => s.repo && s.repo.owner === 'a' && s.repo.status === 'ok')`));

      // a repo that is not found never says a clean word
      await openCard(pg, 't2');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t2"]').click()`);
      check('the check of a missing repo ends', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('map-card').textContent.includes('GitHub does not show this repo')`, 15000));
      const body = await pg.ev(`document.body.textContent`);
      check('a missing repo is never clean', !body.includes('No known CVEs'), '');

      // a fork of the same name wears owner/name beside its twin
      await setup(pg, [{ owner: 'x', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 4`);
      const fork = await pg.ev(`(() => ({
        one: document.querySelector('.tile[data-id="t1"]').querySelector('.tile-name').textContent,
        two: document.querySelector('.tile[data-id="t4"]').querySelector('.tile-name').textContent,
      }))()`);
      check('a fork wears owner/name beside its twin', fork.one === 'a/alpha' && fork.two === 'x/alpha', JSON.stringify(fork));
    } finally {
      pg.close();
    }
  }

  // --- the check line: at most four draws a second, only the line and tiles --
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg, { delayMs: 250 });
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      await sleep(700); // the lookup of the added systems draws the page once
      await pg.ev(`(() => { const n = document.getElementById('env-repo-progress'); window.__pm = 0; new MutationObserver(() => window.__pm++).observe(n, { childList: true, characterData: true, subtree: true }); })()`);
      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      await waitFor(pg, `!document.getElementById('env-repo-progress').hidden`);
      const during = await pg.ev(`(() => {
        const t = document.querySelector('.tile[data-id="t1"]');
        t.setAttribute('data-tag', 'keep');
        return { text: document.getElementById('env-repo-progress').textContent };
      })()`);
      check('the line names the repo and the step', /Checking alpha: asking (GitHub|OSV), [\d,]+ of [\d,]+ (repos|packages)/.test(during.text), during.text);
      await sleep(700);
      const mid = await pg.ev(`({ tag: !!document.querySelector('.tile[data-id="t1"][data-tag="keep"]'), draws: window.__pm })`);
      check('the progress redraws only the line and the checked tiles', mid.tag && mid.draws >= 1 && mid.draws <= 10, JSON.stringify(mid));
      check('the check ends and the line goes', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('env-repo-progress').hidden`, 15000));
    } finally {
      pg.close();
    }
  }

  // --- Stop brings the repo back and says nothing false ---------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg, { delayMs: 1500 });
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      await waitFor(pg, `!document.getElementById('env-repo-progress').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="env-repo-stop"]').click()`);
      check('Stop ends the check without a failure', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && window.__cpv.store.state.repoFailed === null && document.getElementById('env-repo-progress').hidden`, 15000));
      const state = await pg.ev(`(() => ({ label: document.querySelector('.tile[data-id="t1"]').getAttribute('aria-label'), banner: document.getElementById('env-banner').hidden }))()`);
      check('the stopped repo stays not checked and the banner stays away', state.label.includes('not been checked') && state.banner, JSON.stringify(state));
      // let the sleeping answer of the stopped ask finish before the page goes
      await sleep(2000);
    } finally {
      pg.close();
    }
  }

  // --- the banner of a failed check, with "Check again" ---------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 's', name: 'sad', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      await openCard(pg, 't1');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      check('the failed check says why in the banner', await waitFor(pg, `!document.getElementById('env-banner').hidden && document.getElementById('env-banner-text').textContent.includes('The SBOM ask of GitHub failed.')`, 15000));
      const label = await pg.ev(`document.getElementById('env-banner-retry').textContent`);
      check('the banner offers "Check again"', label === 'Check again', label);
      await pg.ev(`document.getElementById('env-banner-retry').click()`);
      check('the banner asks again and fails again', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && !document.getElementById('env-banner').hidden`, 15000));
      // a good check afterwards takes the banner away
      await pg.ev(`window.__cpv.store.addRepos([{ owner: 'a', name: 'alpha', ref: null }])`);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 3`);
      await openCard(pg, 't3');
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t3"]').click()`);
      check('a good check takes the banner away', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('env-banner').hidden`, 15000));
    } finally {
      pg.close();
    }
  }

  // --- the headline never sounds well while a repo is unchecked or checking --
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg, { delayMs: 300 });
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      const one = await pg.ev(`document.getElementById('env-title').textContent`);
      check('one repo unchecked is said', one === '1 repo is not checked yet.', one);
      await pg.ev(`window.__cpv.store.addRepos([{ owner: 'd', name: 'delta', ref: null }])`);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 3`);
      const two = await pg.ev(`document.getElementById('env-title').textContent`);
      check('two repos unchecked are said', two === '2 repos are not checked yet.', two);
      await pg.ev(`window.__cpv.store.checkRepos([window.__cpv.store.state.drawing.systems.find((s) => s.repo).id])`);
      check('while a check runs the headline says so', await waitFor(pg, `document.getElementById('env-title').textContent === 'Checking your systems…'`, 15000));
      // the numbers stand once the check ends; the unchecked repo is said
      // only when nothing else is there to say (above)
      check('the numbers stand after the check', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && /Fix \\d+ first/.test(document.getElementById('env-title').textContent)`, 15000));
      // with the second repo checked too, the numbers still stand; wait for
      // the run to end, so no late answer meets a closed page
      await pg.ev(`window.__cpv.store.checkRepos([window.__cpv.store.state.drawing.systems.filter((s) => s.repo)[1].id])`);
      check('both repos checked, the numbers stand', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && /Fix \\d+ first/.test(document.getElementById('env-title').textContent)`, 15000));
    } finally {
      pg.close();
    }
  }

  // --- a sign-in in front moves its P1 --------------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      // the repo on the internet, so its P1 stands where the data puts it
      await pg.ev(`(() => {
        const s = window.__cpv.store;
        const g = window.__cpv.graph;
        s.change((d) => {
          const net = d.systems.some((x) => x.kind === 'internet') ? d : g.addSystem(d, 'internet', { name: 'Internet' });
          const netId = net.systems.find((x) => x.kind === 'internet').id;
          const repo = net.systems.find((x) => x.repo).id;
          const made = g.connect(net, netId, repo);
          return made.drawing || net;
        });
        return true;
      })()`);
      await pg.ev(`window.__cpv.store.checkRepos([window.__cpv.store.state.drawing.systems.find((s) => s.repo).id])`);
      check('the repo is checked', await waitFor(pg, `window.__cpv.store.state.systemInfo.get('t1').state === 'ok'`, 15000));
      const before = await pg.ev(`(() => { const f = window.__cpv.store.state.findings.find((r) => r.cve === 'CVE-2024-3094' && r.system === 't1'); return { p: f && f.priority, exposed: f && f.exposed }; })()`);
      check('the P1 stands before the sign-in', before.p === 'P1' && before.exposed === true, JSON.stringify(before));
      await pg.ev(`(() => {
        const s = window.__cpv.store;
        const g = window.__cpv.graph;
        s.change((d) => {
          const added = g.addSystem(d, 'signin', { name: 'Sign-in (IAM)' });
          const id = added.systems[added.systems.length - 1].id;
          const repo = added.systems.find((x) => x.repo).id;
          return g.putInFront(added, id, [repo]);
        });
        return true;
      })()`);
      check('the sign-in in front moves its P1', await waitFor(pg, `(() => { const f = window.__cpv.store.state.findings.find((r) => r.cve === 'CVE-2024-3094' && r.system === 't1'); const k = window.__cpv.store.state.findings.find((r) => r.cve === 'CVE-2021-44228' && r.system === 't1'); return f && f.priority === 'P2' && f.exposed === false && k && k.priority === 'P1+'; })()`, 15000));
    } finally {
      pg.close();
    }
  }

  // --- keyboard only ---------------------------------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      // Enter on a button needs the text of the key, as the other parts send it
      const enter = () =>
        pg
          .send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' })
          .then(() => pg.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }));
      await pg.ev(`document.querySelector('.tile[data-id="t1"]').focus()`);
      await enter();
      check('Enter on the tile opens the card', await waitFor(pg, `!document.getElementById('map-card').hidden && document.getElementById('map-card').contains(document.activeElement)`));
      // an answer that lands now draws the card again: the keyboard stays in it
      const again = await pg.ev(`(() => { const old = document.querySelector('#map-card h2'); const s = window.__cpv.store; s.change((d) => ({ ...d, seq: d.seq + 1 })); const now = document.querySelector('#map-card h2'); return { redrawn: old !== now, kept: document.activeElement === now }; })()`);
      check('the card drawn again keeps the focus on its name', again.redrawn && again.kept, JSON.stringify(again));
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').focus()`);
      await enter();
      check('Enter on the button checks', await waitFor(pg, `document.getElementById('map-card').textContent.includes('Checked today,')`, 15000));
      await pg.ev(`document.getElementById('map-card').querySelector('h2').focus()`);
      await pg.key('Escape');
      check('Escape closes the card', await waitFor(pg, `document.getElementById('map-card').hidden`));
    } finally {
      pg.close();
    }
  }

  // --- the contrast in light and dark ---------------------------------------
  const contrastSweep = (pg) =>
    pg.ev(`(() => {
      const nums = (s) => (s.match(/-?\\d+(\\.\\d+)?/g) || []).map(Number);
      const rel = (rgb) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]); };
      const bgOf = (node) => { let n = node; while (n && n !== document.documentElement) { const m = getComputedStyle(n).backgroundColor.match(/rgba?\\(([^)]+)\\)/); if (m) { const p = nums(m[1]); if (p.length >= 3 && (p.length < 4 || p[3] > 0.9)) return [p[0], p[1], p[2]]; } n = n.parentElement; } return [255, 255, 255]; };
      const out = [];
      for (const b of document.querySelectorAll('#env-work button, #map-card button')) {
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
  for (const theme of ['light', 'dark']) {
    const pg = await open(servers.main + '/?theme=' + theme + '&debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      await pg.ev(`window.__cpv.store.checkRepos([window.__cpv.store.state.drawing.systems.find((s) => s.repo).id])`);
      check('the repo is checked in ' + theme, await waitFor(pg, `window.__cpv.store.state.systemInfo.get('t1').state === 'ok'`, 15000));
      await pg.ev(`document.querySelector('.tile[data-id="t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      const bad = await contrastSweep(pg);
      check('every button on the environment keeps its contrast in ' + theme, bad.length === 0, bad.slice(0, 6).join(' | '));
    } finally {
      pg.close();
    }
  }

  // --- text with HTML stays text --------------------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 't', name: 'taint', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      await pg.ev(`window.__cpv.store.checkRepos([window.__cpv.store.state.drawing.systems.find((s) => s.repo).id])`);
      check('the taint repo is checked', await waitFor(pg, `window.__cpv.store.state.systemInfo.get('t1').state === 'ok'`, 15000));
      await pg.ev(`document.querySelector('.tile[data-id="t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      const held = await pg.ev(`(() => ({
        cardImgs: document.querySelectorAll('#map-card img').length,
        listImgs: document.querySelectorAll('#run-list img, #fix-list img').length,
        cardText: document.getElementById('map-card').textContent,
      }))()`);
      check(
        'a package name with HTML stays text',
        held.cardImgs === 0 && held.listImgs === 0 && held.cardText.includes('<img src=x onerror=alert(1)>'),
        JSON.stringify(held).slice(0, 160)
      );
    } finally {
      pg.close();
    }
  }

  // --- the drawing on a phone ------------------------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 390, h: 844 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [{ owner: 'a', name: 'alpha', ref: null }]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 2`);
      const tile = await pg.ev(`(() => { const b = document.querySelector('.tile[data-id="t1"]'); return { svg: !!b.querySelector('svg'), name: b.querySelector('.tile-name').textContent, over: document.documentElement.scrollWidth - window.innerWidth }; })()`);
      check('the phone wears the branch sign and fits', tile.svg && tile.name === 'alpha' && tile.over <= 0, JSON.stringify(tile));
      await pg.ev(`document.querySelector('.tile[data-id="t1"]').click()`);
      await waitFor(pg, `!document.getElementById('map-card').hidden`);
      await pg.ev(`document.querySelector('[data-focus-key="check-t1"]').click()`);
      check('the check runs on the phone', await waitFor(pg, `window.__cpv.store.state.repoCheck === null && document.getElementById('map-card').textContent.includes('Checked today,')`, 15000));
      const fit = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('the phone still fits with the card open', fit <= 0, String(fit));
    } finally {
      pg.close();
    }
  }

  // --- "Add to your repos", and the saved drawing after a reload -------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!!window.__cpv`);
      await setup(pg, [
        { owner: 'd', name: 'delta', ref: null },
        { owner: 's', name: 'shop', ref: null },
      ]);
      await waitFor(pg, `document.querySelectorAll('.tile').length === 3`);
      await pg.ev(`window.location.hash = '#list'`);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = 'a/alpha'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(300);
      const awayBefore = away(pg).length;
      await pg.ev(`document.getElementById('rank-btn').click()`);
      check('the list check finishes', await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2`, 15000));
      const awayAfter = away(pg).length;
      check('the check asked only the three hosts', awayAfter > awayBefore && away(pg).every((u) => REPO_HOSTS.includes(new URL(u).hostname)), away(pg).join('|'));
      await pg.ev(`(() => { const b = [...document.querySelectorAll('.repos-top button')].find((x) => x.textContent === 'Add to your repos'); b.click(); })()`);
      check('the repos are added without asking', await waitFor(pg, `document.getElementById('cpv-toast') && document.getElementById('cpv-toast').textContent.includes('1 repo added')`, 15000));
      check('adding asks nobody', away(pg).length === awayAfter, away(pg).slice(awayAfter).join('|'));
      await pg.ev(`(() => { const b = [...document.querySelectorAll('.repos-top button')].find((x) => x.textContent === 'Add to your repos'); b.click(); })()`);
      check('the repos that are there already are renewed', await waitFor(pg, `document.getElementById('cpv-toast').textContent.includes('1 repo renewed')`, 15000));
      // the saved drawing survives a reload: all three stand
      await pg.send('Page.navigate', { url: servers.main + '/?debug#environment' });
      check('the page comes back after the reload', await waitFor(pg, `!!window.__cpv && window.__cpv.store.state.ready`, 15000));
      const three = await pg.ev(`window.__cpv.store.state.drawing.systems.filter((s) => s.repo).length`);
      check('all three repos stand after the reload', three === 3, String(three));
    } finally {
      pg.close();
    }
  }
}