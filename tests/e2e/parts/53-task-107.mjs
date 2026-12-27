// Part 53: task 107. A saved view is ranked at once, and a system nobody
// could check never reads as good news. The list part opens a view through
// the real file fields: two harmless CVEs are ranked, the view with the five
// attacked CVEs replaces them and is ranked at once, the line names the file,
// undo ranks the old list again, a view with repos clears the old result and
// asks nothing, a view without a list re-ranks the rows with its limits, a
// page that held nothing says the view is open, a ranking that still runs
// never comes in late, and CVEs that do not exist still get rows. The
// environment part opens a compose file and saved drawings through the real
// file field: the systems nobody could check say their sentences in the
// headline, in the line below and in the empty list, a firewall keeps the
// texts of today, and the number of the unnamed group is the number of tiles
// with a "?" of that kind. The data is the mock set, so no check touches the
// network.
// estimate: 240 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep, waitFor, pagerIds } from '../helpers.mjs';

// the story of the task: two harmless CVEs, and five the attackers use
const HARMLESS = ['CVE-1999-0001', 'CVE-2012-6527'];
const ATTACKED = ['CVE-2021-44228', 'CVE-2020-1472', 'CVE-2019-0708', 'CVE-2014-0160', 'CVE-2023-4863'];
const REPO_HOSTS = ['api.github.com', 'api.osv.dev'];

export default async function ({ open, check, servers }) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'cpv-53-'));

  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  // the visible text of the page, in the pieces the checks read
  const read = (pg) =>
    pg.ev(`({
      rows: [...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => (n.firstChild ? n.firstChild.textContent : '')),
      priority: [...document.querySelectorAll('#table-body tr.row .c-pr')].map((n) => n.innerText),
      headline: document.getElementById('headline').innerText,
      subline: document.getElementById('subline').innerText,
      box: document.getElementById('cve-text').value,
      results: document.getElementById('results-screen').hidden,
      start: document.getElementById('start-screen').hidden,
      undo: document.getElementById('view-undo') ? document.getElementById('view-undo').innerText : null,
      banner: document.getElementById('banner').hidden,
      limits: document.getElementById('view-limits') ? !document.getElementById('view-limits').hidden : null,
      limitsText: document.getElementById('view-limits') ? document.getElementById('view-limits').innerText : '',
      exportCount: window.__cpvExport ? window.__cpvExport.data().count : null,
      repoRows: document.querySelectorAll('.repo-row').length,
      repoAsked: ${JSON.stringify(REPO_HOSTS)}.some((h) => window.__cpvRequests.some((u) => u.includes(h))),
      drawing: window.__cpv ? window.__cpv.store.state.drawing.systems.length : null,
    })`);

  // the page of the environment view, in its visible text
  const readEnv = (pg) =>
    pg.ev(`({
      headline: document.getElementById('env-title').innerText,
      line: document.getElementById('env-effect-text').innerText,
      empty: document.querySelector('#fix-list .fix-empty') ? document.querySelector('#fix-list .fix-empty').innerText : null,
      couldGroup: document.querySelectorAll('#fix-list .fix-could').length,
      unknownTiles: document.querySelectorAll('#map-area .tile.unknown').length,
      states: [...(window.__cpv.store.state.systemInfo || new Map()).values()].map((i) => i.state),
      findings: window.__cpv.store.state.findings.length,
    })`);

  // a view file, written for real and fed through the real file field, then
  // the page's own question answered with a press on Replace; false when no
  // question came (a page that held nothing opens a view at once)
  const writeView = (name, obj) => {
    const file = path.join(dir, name);
    writeFileSync(file, JSON.stringify(obj), 'utf8');
    return file;
  };
  const answerAsk = async (pg, file) => {
    await pg.file('#file-input', file);
    const asked = await waitFor(pg, `document.getElementById('view-ask') !== null`, 1500);
    if (asked) {
      await pg.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
    }
    return asked;
  };
  const pressUndo = (pg) =>
    pg.ev(`(() => { const b = document.querySelector('#view-undo button'); if (b) b.click(); })()`);

  // A real mouse press on the nth element of a selector, after scrolling it
  // into view, so a headless run presses what a person presses.
  const pressAt = async (pg, selector, index = 0) => {
    const box = await pg.ev(`(() => {
      const list = document.querySelectorAll(${JSON.stringify(selector)});
      const el = list[${index}];
      if (!el) return null;
      el.scrollIntoView({ block: 'nearest' });
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    if (!box) return false;
    await pg.mouse('mouseMoved', box.x, box.y);
    await pg.mouse('mousePressed', box.x, box.y);
    await pg.mouse('mouseReleased', box.x, box.y);
    return true;
  };

  const envReady = (pg) =>
    waitFor(pg, `!!window.__cpv && window.__cpv.store.state.ready === true`, 15000);
  const feedEnvFile = (pg, name, obj) => {
    const file = path.join(dir, name);
    writeFileSync(file, JSON.stringify(obj, null, 1), 'utf8');
    return pg.file('#env-file-input', file);
  };

  // record every ask of this page, for the "asks nothing" checks
  const trackRequests = (pg) =>
    pg.ev(`(() => { window.__cpvRequests = []; const of = window.fetch; window.fetch = function (input) { try { window.__cpvRequests.push(String(input && input.url ? input.url : input)); } catch (e) {} return of.apply(this, arguments); }; })()`);

  // --- the story of the task, on "Your list" -------------------------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await trackRequests(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      // the story at the top: a list with two harmless CVEs is ranked
      await setBox(pg, HARMLESS.join('\n'));
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      const ranked = await waitFor(
        pg,
        `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2`
      );
      let s = await read(pg);
      check(
        'two harmless CVEs rank as today',
        ranked && s.headline === 'No known attacks on any of the 2 CVEs' && HARMLESS.every((id) => s.rows.includes(id)),
        JSON.stringify(s)
      );
      // the person opens a saved view that holds five attacked CVEs and
      // presses Replace
      const asked = await answerAsk(pg, writeView('my-view.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED }));
      const replaced = await waitFor(
        pg,
        `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 5`,
        15000
      );
      s = await read(pg);
      check(
        'the view is asked for, and its five attacked CVEs are the rows at once',
        asked && replaced && ATTACKED.every((id) => s.rows.includes(id)) && !s.rows.includes(HARMLESS[0]),
        JSON.stringify(s)
      );
      check(
        'the headline names the attacked CVEs of the view',
        s.headline === 'Attackers use 5 of the 5 CVEs',
        s.headline
      );
      check(
        'the line under the headline names the view file',
        s.subline === 'From my-view.json. 5 submitted, 5 ranked, 0 without a score.',
        s.subline
      );
      check(
        'the box holds the ids of the view, and the undo bar says what it did',
        s.box === ATTACKED.join('\n') && !!s.undo && s.undo.includes('The view replaced what you had.'),
        JSON.stringify({ box: s.box, undo: s.undo })
      );
      // undo brings the old ranked list back, ranked again
      await pressUndo(pg);
      const undone = await waitFor(
        pg,
        `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2 && document.getElementById('subline').innerText.indexOf('submitted') !== -1`,
        15000
      );
      s = await read(pg);
      check(
        'undo ranks the old list again, with its place in the line',
        undone && s.headline === 'No known attacks on any of the 2 CVEs' && s.subline === '2 submitted, 2 ranked, 0 without a score.',
        JSON.stringify(s)
      );
      // a view opened twice in a row: the second shows, undo brings the first
      await answerAsk(pg, writeView('vA.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED.slice(0, 3) }));
      const vA = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 3`, 15000);
      await answerAsk(pg, writeView('vB.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED.slice(3) }));
      const vB = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 2`, 15000);
      s = await read(pg);
      check(
        'a view opened twice in a row shows the second view',
        vA && vB && s.rows.includes('CVE-2014-0160') && s.rows.includes('CVE-2023-4863') && !s.rows.includes('CVE-2021-44228') && s.subline.startsWith('From vB.json.'),
        JSON.stringify(s)
      );
      await pressUndo(pg);
      const back = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 3 && document.getElementById('subline').innerText.startsWith('From vA.json.')`, 15000);
      s = await read(pg);
      check(
        'undo after the second view brings the first back',
        back && s.rows.includes('CVE-2021-44228') && s.subline.startsWith('From vA.json. 3 submitted'),
        JSON.stringify(s)
      );
      // a view with repos: the old result goes away, and nobody is asked
      await answerAsk(
        pg,
        writeView('vR.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, repos: ['j/juice', 's/shop'], cves: ['CVE-2024-3094'] })
      );
      const cleared = await waitFor(
        pg,
        `!document.getElementById('start-screen').hidden && document.getElementById('results-screen').hidden && document.getElementById('cve-text').value === 'j/juice\\ns/shop\\nCVE-2024-3094'`,
        15000
      );
      s = await read(pg);
      check(
        'a view with repos clears the old result: the start screen stands with the lines of the view',
        cleared && s.headline === '' && s.box === 'j/juice\ns/shop\nCVE-2024-3094',
        JSON.stringify(s)
      );
      check(
        'nothing of the old result stays: no rows, no repo panel, no export, and nobody asked',
        s.exportCount === 0 && s.repoRows === 0 && !s.repoAsked,
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- a view whose limits differ, and undo after switching views ----------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await trackRequests(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, 'CVE-2024-3094');
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      const p1 = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 1`, 15000);
      let s = await read(pg);
      check('the CVE ranks P1 under the person\'s own limits', p1 && s.priority[0] === 'P1', JSON.stringify(s));
      // a view with no list at all, but limits of its own: the page asks, and
      // the rows are ranked again with the limits of the view
      await answerAsk(pg, writeView('vL.json', { format: 'cveque-view', version: 1, view: 'list', options: { epss_threshold: 0.95 } }));
      const reranked = await waitFor(
        pg,
        `[...document.querySelectorAll('#table-body tr.row .c-pr')].some((n) => n.innerText === 'P2') && !document.getElementById('view-limits').hidden`,
        15000
      );
      s = await read(pg);
      check(
        'a view without a list keeps the box and ranks the rows again with its limits',
        reranked && s.box === 'CVE-2024-3094' && s.priority[0] === 'P2' && s.limits && s.limitsText.includes('EPSS from 95%'),
        JSON.stringify(s)
      );
      // undo after switching to another view: the old result comes back
      await pg.ev(`document.getElementById('nav-env').click()`);
      await waitFor(pg, `document.body.dataset.view === 'environment'`);
      await pressUndo(pg);
      const back = await waitFor(
        pg,
        `location.hash === '#list' && !document.getElementById('results-screen').hidden && [...document.querySelectorAll('#table-body tr.row .c-pr')].some((n) => n.innerText === 'P1') && document.getElementById('view-limits').hidden`,
        15000
      );
      check('undo after switching to another view brings the old result back', back);
    } finally {
      pg.close();
    }
  }

  // --- a page that held nothing, and CVEs that do not exist ----------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await trackRequests(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      // an empty page: the view opens at once, no question
      const asked = await answerAsk(pg, writeView('vC.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED }));
      const ranked = await waitFor(pg, `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 5`, 15000);
      const s0 = await read(pg);
      check('a view opens at once on a page that held nothing', !asked && ranked && s0.headline === 'Attackers use 5 of the 5 CVEs', JSON.stringify(s0));
      check(
        'the line says the view is open, not that it replaced what it had',
        !!s0.undo && s0.undo.includes('The view is open.') && !s0.undo.includes('replaced'),
        s0.undo
      );
      // undo: no result stood there, so the start screen is there again
      await pressUndo(pg);
      const undone = await waitFor(
        pg,
        `!document.getElementById('start-screen').hidden && document.getElementById('results-screen').hidden && document.getElementById('cve-text').value === ''`,
        15000
      );
      const s1 = await read(pg);
      check('undo brings the start screen back when no result stood', undone && s1.box === '' && s1.headline === '', JSON.stringify(s1));
      // a view with CVEs that do not exist: they get rows
      await answerAsk(pg, writeView('vN.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ['CVE-2099-00001', 'CVE-2088-00001'] }));
      const rows = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 2`, 15000);
      const s2 = await read(pg);
      check(
        'a view with CVEs that do not exist still gets rows',
        rows && s2.rows.includes('CVE-2099-00001') && s2.rows.includes('CVE-2088-00001') && s2.headline === 'No known attacks on any of the 2 CVEs' && s2.priority.every((p) => p === 'Not rated yet'),
        JSON.stringify(s2)
      );
    } finally {
      pg.close();
    }
  }

  // --- a view opened while a long list is being ranked ---------------------
  {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await trackRequests(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      const many = pagerIds(1528);
      await setBox(pg, many.join('\n'));
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      // while that ranking runs, the view replaces the list
      await answerAsk(pg, writeView('vS.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED.slice(0, 2) }));
      const done = await waitFor(
        pg,
        `!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2 && document.getElementById('headline').innerText === 'Attackers use 2 of the 2 CVEs' && document.getElementById('banner').hidden`,
        30000
      );
      const s = await read(pg);
      check(
        'a view opened while a long list is ranked leaves the new result, never the old',
        done && s.rows.includes('CVE-2021-44228') && s.rows.includes('CVE-2020-1472') && s.rows.length === 2,
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- Replace is pressed in the moment a ranking starts --------------------
  // The question waits, "Rank CVEs" is pressed, and Replace right after it: a
  // view with repos ends the ranking and its line "Ranking ..."; a view
  // without a list leaves the ranking alone, and the list arrives.
  for (const c of [
    { name: 'vRun1.json', view: { repos: ['j/juice'], cves: null, options: {} } },
    { name: 'vRun2.json', view: { repos: null, cves: null, options: { cvss_threshold: 9, epss_threshold: 0.2 } } },
  ]) {
    const pg = await open(servers.main + '/?debug#list', { w: 1440, h: 1200 });
    try {
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, pagerIds(1528).join('\n'));
      await pg.file('#file-input', writeView(c.name, { format: 'cveque-view', version: 1, view: 'list', ...c.view }));
      await waitFor(pg, `document.getElementById('view-ask') !== null`);
      await pg.ev(`(() => { document.getElementById('rank-btn').click(); [...document.querySelectorAll('#view-ask .btn')].find((b) => b.textContent === 'Replace').click(); })()`);
      if (c.view.repos) {
        const done = await waitFor(pg, `!document.getElementById('start-screen').hidden && document.getElementById('banner').hidden`, 8000);
        await sleep(1500); // a late answer would come in now
        const now = await pg.ev(`({ rows: document.querySelectorAll('#table-body tr.row').length, start: !document.getElementById('start-screen').hidden, banner: !document.getElementById('banner').hidden })`);
        check('a view with repos ends a ranking that runs, and its line goes', done && now.start && !now.banner && now.rows === 0, JSON.stringify(now));
      } else {
        const done = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length > 0 && document.getElementById('banner').hidden && !document.querySelector('#results-screen .list').classList.contains('dimmed') && /1,528/.test(document.getElementById('subline').innerText)`, 15000);
        check('a view without a list leaves a ranking that runs alone', done, String(await pg.ev(`document.getElementById('subline').innerText + ' | ' + document.getElementById('banner').innerText`)));
      }
    } finally {
      pg.close();
    }
  }

  // --- a view with no systems over a page with systems ---------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      await trackRequests(pg);
      check('the environment is ready', await envReady(pg));
      await feedEnvFile(
        pg,
        'env-drawing.json',
        {
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'i', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] },
            { id: 'web', kind: 'box', name: 'web', version: null, products: null, uses: [] },
            { id: 'shop', kind: 'library', name: 'ADOdb', version: '9.9.9', products: ['adodb_project:adodb'], uses: [] },
          ],
        }
      );
      // the drawing stands with its systems, one checked and one unnamed
      const settled = await waitFor(
        pg,
        `(() => {
          const st = window.__cpv.store.state;
          const shop = st.systemInfo.get('shop');
          return st.drawing.systems.length === 3 && !!shop && shop.state === 'ok';
        })()`,
        15000
      );
      check('the drawing stands with its systems, one checked and one unnamed', settled);
      // the person goes to "Your list" and ranks two CVEs there
      await pg.ev(`document.getElementById('nav-list').click()`);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`);
      await setBox(pg, HARMLESS.join('\n'));
      await sleep(300);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 2`, 15000);
      // a view with no systems and five CVEs: the drawing stays, the list is
      // the new one
      await answerAsk(pg, writeView('vD.json', { format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ATTACKED }));
      const done = await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length === 5 && document.getElementById('headline').innerText === 'Attackers use 5 of the 5 CVEs'`, 15000);
      const s = await read(pg);
      check(
        'a view with no systems over a page with systems keeps the drawing and ranks the new list',
        done && s.drawing === 3 && s.rows.every((id) => ATTACKED.includes(id)),
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- the compose file of the task: two systems whose product is unknown ---
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      const file = path.join(dir, 'own.yml');
      writeFileSync(file, 'services:\n  web:\n    build: .\n  api:\n    image: ourcompany/api:3\n', 'utf8');
      await pg.file('#env-file-input', file);
      const named = await waitFor(
        pg,
        `document.getElementById('env-title').innerText === '2 systems are not checked: name their products.'`,
        15000
      );
      const s = await readEnv(pg);
      check(
        'the headline names the systems nobody could check',
        named && s.headline === '2 systems are not checked: name their products.',
        JSON.stringify(s)
      );
      check(
        'the line leaves out the zero that would read as good news',
        !s.line.includes('0 CVEs in your systems.') && s.line.includes('No CVE moved.'),
        s.line
      );
      check(
        'the empty list says the same sentences, not the promise',
        s.empty === '2 systems are not checked: name their products.',
        s.empty
      );
      check(
        'the number is the number of tiles with a "?" of that kind',
        s.unknownTiles === 2 && s.states.filter((x) => x === 'no_product').length === 2,
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- one checked harmless system and one unnamed -------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      await feedEnvFile(
        pg,
        'env-harmless.json',
        {
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'i', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] },
            { id: 'web', kind: 'box', name: 'web', version: null, products: null, uses: [] },
            { id: 'shop', kind: 'library', name: 'ADOdb', version: '9.9.9', products: ['adodb_project:adodb'], uses: [] },
          ],
        }
      );
      const named = await waitFor(pg, `document.getElementById('env-title').innerText === '1 system is not checked: name its product.'`, 15000);
      const s = await readEnv(pg);
      check(
        'one checked system and one unnamed say the unnamed sentence',
        named && s.headline === '1 system is not checked: name its product.' && s.states.includes('ok'),
        JSON.stringify(s)
      );
      check(
        'the line keeps the zero when a system was checked',
        s.line.includes('0 CVEs in your systems.'),
        s.line
      );
      check(
        'the empty list names what was checked and what was not',
        s.empty === 'Nothing affects the versions that were checked. 1 system is not checked: name its product.',
        s.empty
      );
      check(
        'the tile count matches the unnamed group',
        s.unknownTiles === 1,
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- the sentence beside a real finding ----------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      await feedEnvFile(
        pg,
        'env-finding.json',
        {
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'i', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] },
            { id: 'web', kind: 'box', name: 'web', version: null, products: null, uses: [] },
            { id: 'shop', kind: 'library', name: 'ADOdb', version: '5.0.0', products: ['adodb_project:adodb'], uses: [] },
          ],
        }
      );
      // the finding of the checked system, and the unnamed system beside it
      const judged = await waitFor(pg, `window.__cpv.store.state.findings.length > 0`, 15000);
      await sleep(400);
      const s = await readEnv(pg);
      check(
        'the unchecked sentence stands beside the real finding',
        judged && s.findings > 0 && s.line.includes('1 CVE in your systems.') && s.line.includes('1 system is not checked: name its product.'),
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- only a firewall: the texts of today stay ----------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      await waitFor(pg, `!document.getElementById('env-empty').hidden`);
      await pg.ev(`document.getElementById('empty-q').focus()`);
      await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'firewall'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offered = await waitFor(
        pg,
        `(() => { const o = [...document.querySelectorAll('#empty-listbox [role=option]')]; return o.some((x) => /firewall/i.test(x.textContent)); })()`,
        8000
      );
      check('the field offers the firewall', offered);
      const idx = await pg.ev(`[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((x) => /firewall/i.test(x.textContent))`);
      check('the mouse press lands on the offered firewall', idx >= 0 && (await pressAt(pg, '#empty-listbox [role=option]', idx)));
      // the year list comes, and the headline of today stands
      const which = await waitFor(
        pg,
        `/^Which of these \\d+ CVEs are yours\\?$/.test(document.getElementById('env-title').innerText)`,
        15000
      );
      const s = await readEnv(pg);
      check('a firewall alone keeps the headline of today', which && /^Which of these \d+ CVEs are yours\?$/.test(s.headline), s.headline);
      check(
        'a firewall alone keeps the line of today, and the could list speaks for it',
        s.line.includes('Press a box and name its product') && !s.line.includes('is not checked') && s.couldGroup > 0,
        JSON.stringify(s)
      );
    } finally {
      pg.close();
    }
  }

  // --- a firewall and an unnamed system ------------------------------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      await feedEnvFile(
        pg,
        'env-fw-web.json',
        {
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'i', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] },
            { id: 'fw', kind: 'firewall', name: 'Firewall', version: null, products: null, uses: [] },
            { id: 'web', kind: 'box', name: 'web', version: null, products: null, uses: [] },
          ],
        }
      );
      const which = await waitFor(
        pg,
        `/^Which of these \\d+ CVEs are yours\\?$/.test(document.getElementById('env-title').innerText)`,
        15000
      );
      const s = await readEnv(pg);
      check(
        'a firewall beside an unnamed system keeps the headline of today',
        which && /^Which of these \d+ CVEs are yours\?$/.test(s.headline),
        s.headline
      );
      check(
        'the could line says the same as the unnamed sentence, so the unnamed is not added',
        s.line.includes('Press a box and name its product') && !s.line.includes('is not checked'),
        s.line
      );
    } finally {
      pg.close();
    }
  }

  // --- an unchecked repo: the list no longer promises an answer ------------
  {
    const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1200 });
    try {
      check('the environment is ready', await envReady(pg));
      await feedEnvFile(
        pg,
        'env-repo.json',
        {
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'i', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] },
            { id: 'r', kind: 'repo', name: 'o/r', version: null, products: null, uses: [], repo: { owner: 'o', name: 'r', ref: null } },
          ],
        }
      );
      const kept = await waitFor(pg, `document.getElementById('env-title').innerText === '1 repo is not checked yet.'`, 15000);
      const s = await readEnv(pg);
      check('an unchecked repo keeps its own headline', kept && s.headline === '1 repo is not checked yet.', s.headline);
      check(
        'the list no longer promises an answer that will not come',
        s.empty === 'No CVEs to show.',
        s.empty
      );
    } finally {
      pg.close();
    }
  }
}