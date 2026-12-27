// Part 51: task 104, "Your list" says that a checked repo is a product. A
// person pastes php/php-src, presses the button, and the answer of the ask
// goes to the lookup of the data before the ranking: the row of the repo says
// what the repo is and what its CVEs wait for, the urgent CVEs to check by
// hand stand as buttons that open the panel, the headline may not be calm
// while attacked ones wait, a failed lookup says "could not be checked" and
// never loses the answer of the repos, a tag with a version brings the
// certain CVEs into the table as the project itself with the repair the data
// names, the text export carries one line for the ones to check by hand, "Add
// to your repos" keeps the packages and the environment finds the product
// itself, and the whole thing works with several repos at once, on a phone,
// and when the lookup is stopped on a slow server. The four pictures stand at
// the end state: no bar half loaded and no toast over the screen. The three
// hosts are answered inside the test (mock/repos/) and the data is the mock
// set, so no check touches the network.
// estimate: 200 seconds (the runner runs the longest parts first)

import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import path from 'node:path';
import { mkdirSync } from 'node:fs';
import { sleep, waitFor, answerRepos, getFreePort, REPO } from '../helpers.mjs';

// the pictures of the task: light at 1440 and dark at 390
const SHOTS = path.resolve(REPO, '..', 'work', 'repos');

// the row of one repo in the panel, its text and its waiting buttons
const rowNodes = (pg, namePrefix) =>
  pg.ev(
    `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => { const b = x.querySelector('.repo-name'); return b && b.textContent.startsWith(${JSON.stringify(namePrefix)}); }); if (!r) return null; return { text: r.textContent, buttons: [...r.querySelectorAll('.repo-hand-cve')].map((b) => b.textContent), more: r.querySelector('.repo-hand-more') ? r.querySelector('.repo-hand-more').textContent : null }; })()`
  );

// the php product file of the set, for the failed-lookup check
function phpProductUrl(base) {
  const bucket = crypto.createHash('sha1').update('php:php').digest('hex').slice(0, 2);
  const packed = JSON.parse(zlib.gunzipSync(readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const index = JSON.parse(Buffer.from(packed.files['index.json'], 'base64').toString('utf8'));
  const name = Object.keys(index.files).find((n) => n.startsWith('p/' + bucket + '.'));
  if (!name) throw new Error('the mock set holds no product file of php:php');
  return base + '/data/' + name;
}

export default async function ({ open, check, servers }) {
  mkdirSync(SHOTS, { recursive: true });

  // paste a repo line into the box and press the button, as a person does
  const pasteAndCheck = async (pg, text) => {
    await pg.ev(
      `(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
    );
    await sleep(250); // the button label follows the text
    await pg.ev(`document.getElementById('rank-btn').click()`);
  };

  // finding 6: a picture stands at the end state: no progress bar half loaded
  // and no "Copied as text." toast over the screen
  const settled = async (pg) => {
    const ok = await waitFor(
      pg,
      `document.getElementById('repo-progress').hidden && (function () { const t = document.getElementById('cpv-toast'); return !t || t.hidden; })() && document.getElementById('showing').textContent !== ''`,
      12000
    );
    check('the screen stands at its end, no bar and no toast, before the picture', ok);
  };

  // --- no tag: the row asks for one, the buttons open the panel --------------
  {
    const pg = await open(servers.main + '/?theme=light#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src');
      const rowWait = await waitFor(
        pg,
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('PHP itself: 34 CVEs depend on the version.'); })()`,
        20000
      );
      check('the row of the product asks for a tag', rowWait);
      const row = await rowNodes(pg, 'php/php-src');
      check(
        'the row gives the tag as a full repo line',
        !!row && row.text.includes('Give a tag, like php/php-src@php-1.2.3.'),
        row ? row.text.slice(0, 200) : 'no row'
      );
      // the certain CVE joins the table as the project itself
      const table = await pg.ev(
        `(() => { const rows = [...document.querySelectorAll('#table-body tr.row')]; return { n: rows.length, ids: rows.map((r) => r.querySelector('.c-id').firstChild.textContent), cell: rows[0] ? rows[0].querySelector('.c-v').textContent : null }; })()`
      );
      check(
        'the one certain CVE stands in the table as the project itself',
        table.n === 1 && table.ids[0] === 'CVE-2007-3205' && table.cell.includes('php-src itself'),
        JSON.stringify(table)
      );
      // finding 1: the row is a known row: a button that filters, with its
      // counts, and its package state as one quiet line
      const known = await pg.ev(
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); if (!r) return null; return { button: !!r.querySelector('.repo-open'), counts: r.querySelector('.repo-counts') ? r.querySelector('.repo-counts').textContent : null, text: r.textContent }; })()`
      );
      check(
        'the row of a product the data answered for is a button with its counts',
        !!known && known.button === true && !!known.counts && known.counts.includes('P4'),
        JSON.stringify(known && { button: known.button, counts: known.counts })
      );
      check(
        'its packages stand as one quiet line, never "nothing could be checked"',
        !!known && known.text.includes('Its packages: no package list found.') && !known.text.includes('nothing could be checked'),
        known ? known.text.slice(0, 220) : 'no row'
      );
      // the urgent CVEs to check by hand: at most 5 buttons and the rest counted
      check(
        'the row shows the urgent CVEs as buttons, and counts the rest',
        !!row && row.buttons.length === 5 && row.more === 'and 1 more urgent one',
        JSON.stringify(row && { buttons: row.buttons.length, more: row.more })
      );
      // the headline may not be calm while attacked ones wait
      const head = await pg.ev(`({ headline: document.getElementById('headline').textContent, subline: document.getElementById('subline').textContent })`);
      check(
        'the headline says the attacked CVEs may hit the repo',
        head.headline === '3 attacked CVEs may hit php/php-src: check by hand.',
        head.headline
      );
      check(
        'the subline counts the CVEs that wait, and names the attacked among them',
        head.subline === '1 repo: 1 checked, 0 not. 1 CVE, attackers use 0 of them. 34 CVEs to check by hand, 3 of them attacked.',
        head.subline
      );
      // a button opens the CVE panel with the priority of the lookup
      const first = await pg.ev(
        `(() => { const b = document.querySelector('.repo-row .repo-hand-cve'); return b ? { text: b.textContent, aria: b.getAttribute('aria-label'), sign: !!b.querySelector('svg') } : null; })()`
      );
      check('the first button names a CVE and says why it stands there', !!first && /Details for CVE-.* to check by hand/.test(first.aria), JSON.stringify(first));
      // finding 2: the sign of the priority stands before the id, and the
      // accessible name carries the priority
      check(
        'the button carries the sign of its priority and the priority in its name',
        !!first && first.sign === true && first.aria.includes(', P1+, to check by hand'),
        JSON.stringify(first)
      );
      await pg.ev(`document.querySelector('.repo-row .repo-hand-cve').click()`);
      const panel = await waitFor(
        pg,
        `document.querySelector('#cve-panel').open && document.querySelector('#cve-panel-title').textContent === ${JSON.stringify(first ? first.text : '')}`,
        8000
      );
      const panelText = await pg.ev(`document.querySelector('#cve-panel').textContent`);
      check('the button opens the CVE panel', panel);
      check('the panel says the CVE waits to be checked by hand', panelText.includes('to check by hand'), panelText.slice(0, 160));
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // the text export carries one line for the ones to check by hand
      await pg.ev(`(() => { navigator.clipboard.writeText = (t) => { window.__clip = t; return Promise.resolve(); }; })()`);
      await pg.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      await pg.ev(`document.getElementById('export-text').click()`);
      await sleep(300);
      const clip = await pg.ev(`window.__clip`);
      check(
        'the text export carries the line of the ones to check by hand',
        !!clip && clip.includes('PHP itself: 34 CVEs depend on the version. Give a tag, like php/php-src@php-1.2.3.'),
        clip ? clip.split('\n').slice(-2).join(' | ') : 'nothing copied'
      );
      // the CSV carries the rows alone
      await pg.ev(`(() => { window.__blobs = []; const of = URL.createObjectURL.bind(URL); URL.createObjectURL = (b) => { window.__blobs.push(b); return of(b); }; })()`);
      await pg.ev(`document.getElementById('download-csv-btn').click()`);
      await sleep(300);
      const csv = await pg.ev(`(async () => { const b = window.__blobs[window.__blobs.length - 1]; return b ? await b.text() : null; })()`);
      check(
        'the CSV carries the rows alone',
        !!csv && !csv.includes('depend on the version') && csv.includes('CVE-2007-3205'),
        csv ? csv.split('\r\n')[1] || '' : 'no csv'
      );
      await settled(pg);
      await pg.shot(path.join(SHOTS, 't104-light-1440.png'));
    } finally {
      pg.close();
    }
  }

  // --- a tag with a version: the certain CVEs join the table ----------------
  {
    const pg = await open(servers.main + '/?theme=light#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src@php-8.1.10');
      const rowWait = await waitFor(
        pg,
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('PHP itself, version 8.1.10.'); })()`,
        20000
      );
      check('the row names the version', rowWait);
      const row = await rowNodes(pg, 'php/php-src');
      check(
        'the row counts the CVEs that still need a check by hand',
        !!row && row.text.includes('5 CVEs need a check by hand.') && row.buttons.length === 1 && row.more === null,
        JSON.stringify(row && { buttons: row.buttons.length, more: row.more })
      );
      const table = await pg.ev(
        `(() => { const rows = [...document.querySelectorAll('#table-body tr.row')]; return { n: rows.length, own: rows.every((r) => r.querySelector('.c-v').textContent.includes('php-src itself')) }; })()`
      );
      check('the 30 certain CVEs stand in the table as the project itself', table.n === 30 && table.own, JSON.stringify(table));
      const head = await pg.ev(`({ headline: document.getElementById('headline').textContent, subline: document.getElementById('subline').textContent })`);
      check(
        'the headline names the repo with the attacked CVEs of the version',
        head.headline === 'Start with php-src',
        head.headline
      );
      check(
        'the subline counts the CVEs, the ones that wait and the attacked among them',
        head.subline === '1 repo: 1 checked, 0 not. 30 CVEs, attackers use 2 of them. 5 CVEs to check by hand, 1 of them attacked.',
        head.subline
      );
      // finding 1: the row is a known row: counts, the quiet package line,
      // "Check the rest" as today, and the first update the data knows
      const row2 = await pg.ev(
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); if (!r) return null; return { button: !!r.querySelector('.repo-open'), rest: !!r.querySelector('.repo-rest'), counts: r.querySelector('.repo-counts') ? r.querySelector('.repo-counts').textContent : null, text: r.textContent }; })()`
      );
      check(
        'the row keeps the counts, the quiet package line and "Check the rest"',
        !!row2 &&
          row2.button === true &&
          row2.rest === true &&
          !!row2.counts &&
          row2.counts.includes('2P1+') &&
          row2.text.includes('Its packages were not checked: GitHub did not answer.'),
        row2 ? row2.text.slice(0, 240) : 'no row'
      );
      check(
        'the first update names the version the data knows for the product',
        !!row2 && /First: update php-src itself to \d+\.\d+\.\d+\./.test(row2.text),
        row2 ? row2.text.slice(0, 240) : 'no row'
      );
      // finding 4: the fixed version stands in the table where the data knows one
      const fixed = await pg.ev(
        `(() => { const rows = [...document.querySelectorAll('#table-body tr.row')]; return { any: rows.some((r) => /Fixed in \\d/.test(r.querySelector('.c-v').textContent)), none: rows.some((r) => r.querySelector('.c-v').textContent.includes('Look for a newer release')) }; })()`
      );
      check(
        'the table shows the repair the data knows, and the old advice only where it names none',
        fixed.any,
        JSON.stringify(fixed)
      );
      // and in the exports: the Fixed in cell carries the version
      await pg.ev(`(() => { window.__blobs = []; const of = URL.createObjectURL.bind(URL); URL.createObjectURL = (b) => { window.__blobs.push(b); return of(b); }; })()`);
      await pg.ev(`document.getElementById('download-csv-btn').click()`);
      await sleep(300);
      const csv2 = await pg.ev(`(async () => { const b = window.__blobs[window.__blobs.length - 1]; return b ? await b.text() : null; })()`);
      check(
        'the CSV carries the repair the data knows for an own row',
        !!csv2 && csv2.includes('CVE-2023-3824') && /CVE-2023-3824[^\n]*8\.1\.22/.test(csv2),
        csv2 ? csv2.split('\r\n').find((l) => l.includes('CVE-2023-3824')) || '' : 'no csv'
      );
      await settled(pg);
      await pg.shot(path.join(SHOTS, 't104-light-1440-version.png'));
    } finally {
      pg.close();
    }
  }

  // --- a tag that names no version -------------------------------------------
  {
    const pg = await open(servers.main + '/?theme=light#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src@main');
      const rowWait = await waitFor(
        pg,
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('but "main" names no version'); })()`,
        20000
      );
      check('the row says "main" names no version and asks for a release tag', rowWait);
      const row = await rowNodes(pg, 'php/php-src');
      check(
        'the row asks for a release tag as a full repo line',
        !!row && row.text.includes('34 CVEs depend on the version. Give a release tag, like php/php-src@php-1.2.3.'),
        row ? row.text.slice(0, 200) : 'no row'
      );
      const head = await pg.ev(`document.getElementById('headline').textContent`);
      check('the headline says the attacked CVEs may hit the repo', head === '3 attacked CVEs may hit php/php-src: check by hand.', head);
    } finally {
      pg.close();
    }
  }

  // --- a failed lookup: never clean, and the answer of the repos stands ------
  {
    const pg = await open(servers.main + '/?debug&theme=light#list', { w: 1440, h: 1200 });
    try {
      await answerRepos(pg, { failUrls: [phpProductUrl(servers.main)] });
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src');
      const rowWait = await waitFor(
        pg,
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('PHP itself could not be checked.'); })()`,
        20000
      );
      check('the row says the product could not be checked', rowWait);
      const row = await rowNodes(pg, 'php/php-src');
      check(
        'a failed product shows no buttons and never a clean word',
        !!row && row.buttons.length === 0 && !row.text.includes('No known CVEs') && !row.text.includes('depend on the version'),
        row ? row.text.slice(0, 200) : 'no row'
      );
      const head = await pg.ev(`({ headline: document.getElementById('headline').textContent, subline: document.getElementById('subline').textContent })`);
      check('the headline is not calm after a failed lookup', head.headline === 'Not everything could be checked', head.headline);
      check(
        'the subline says nothing was found in the part that could be checked',
        head.subline === 'No CVE was found in the part that could be checked.',
        head.subline
      );
      // the text export carries the failed line too
      const text = await pg.ev(`(() => { const d = window.__cpvExport.data(); return d ? d.text : null; })()`);
      check(
        'the text export carries the line of the failed product',
        !!text && text.includes('PHP itself could not be checked.'),
        text ? text.split('\n').slice(-1)[0] : 'no text'
      );
    } finally {
      pg.close();
    }
  }

  // --- stopped during the lookup: the answer of the repos stands, failed -----
  // its own dev server with E2E_SLOW=4: three hundred milliseconds on every
  // ask of the data, as a slow machine does
  {
    const port = await getFreePort();
    const server = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--mock', '--port=' + port], {
      stdio: 'ignore',
      env: { ...process.env, E2E_SLOW: '4', CVEQUE_EXPORT: '' },
    });
    let base = null;
    for (let i = 0; i < 60; i++) {
      try {
        const res = await fetch('http://127.0.0.1:' + port + '/data/index.json');
        if (res.ok) {
          base = 'http://127.0.0.1:' + port;
          break;
        }
      } catch {
        await sleep(120);
      }
    }
    check('the slow server starts', base !== null, String(port));
    if (base) {
      const pg = await open(base + '/?debug#list', { w: 1440, h: 1200 });
      try {
        await answerRepos(pg);
        await waitFor(pg, `!document.getElementById('start-screen').hidden`, 20000);
        await pasteAndCheck(pg, 'php/php-src');
        // the progress stays while the lookup runs
        const seen = await waitFor(
          pg,
          `document.getElementById('repo-progress-text').textContent.startsWith('Reading our own data')`,
          30000
        );
        check('the progress stays while the lookup runs', seen);
        await pg.ev(`document.getElementById('repo-stop').click()`);
        const rowWait = await waitFor(
          pg,
          `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('PHP itself could not be checked.'); })()`,
          20000
        );
        check('a stopped lookup ranks the answer with product.failed', rowWait);
        const head = await pg.ev(`document.getElementById('headline').textContent`);
        check('the headline is not calm after the stop', head === 'Not everything could be checked', head);
        // another text drops a running lookup: back to the start screen, a new
        // press on another product (its product file is not kept, so the
        // lookup is slow again), and a new text during the lookup ends it
        // without a word
        await pg.ev(`document.getElementById('edit-list-btn').click()`);
        await waitFor(pg, `!document.getElementById('start-screen').hidden`, 8000);
        await pasteAndCheck(pg, 'nginx/nginx');
        const seen2 = await waitFor(
          pg,
          `document.getElementById('repo-progress-text').textContent.startsWith('Reading our own data')`,
          30000
        );
        check('the lookup runs again for the new press', seen2);
        await pg.ev(
          `(() => { const i = document.getElementById('cve-text'); i.value = 'j/juice'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        await sleep(500);
        const dropped = await pg.ev(
          `(() => { const p = document.getElementById('repo-progress'); return { hidden: p.hidden, results: document.getElementById('results-screen').hidden, btn: document.getElementById('rank-btn').disabled, text: document.getElementById('cve-text').value }; })()`
        );
        check(
          'another text drops the lookup without a result',
          dropped.hidden === true && dropped.results === true && dropped.btn === false && dropped.text === 'j/juice',
          JSON.stringify(dropped)
        );
      } finally {
        pg.close();
      }
      server.kill();
    }
  }

  // --- several repos at once, and "Add to your repos" ------------------------
  {
    const pg = await open(servers.main + '/?debug&theme=light#list', { w: 1440, h: 1400 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src\nnginx/nginx\nj/juice');
      const rowsWait = await waitFor(
        pg,
        `document.querySelectorAll('.repo-row').length === 3 && [...document.querySelectorAll('.repo-row')].some((r) => r.textContent.includes('nginx itself: 42 CVEs depend on the version'))`,
        20000
      );
      check('the three repos stand as three rows', rowsWait);
      const phpRow = await rowNodes(pg, 'php/php-src');
      const nginxRow = await rowNodes(pg, 'nginx/nginx');
      check(
        'both products ask for their tag',
        !!phpRow && phpRow.buttons.length === 5 && phpRow.more === 'and 1 more urgent one' &&
          !!nginxRow && nginxRow.text.includes('Give a tag, like nginx/nginx@release-1.2.3.') && nginxRow.buttons.length === 5,
        JSON.stringify({ php: phpRow && phpRow.buttons.length, nginx: nginxRow && nginxRow.buttons.length })
      );
      const juiceRow = await rowNodes(pg, 'j/juice');
      check('the repo that is no product keeps its own row', !!juiceRow && !juiceRow.text.includes('itself:'), juiceRow ? juiceRow.text.slice(0, 160) : 'no row');
      const head = await pg.ev(`({ headline: document.getElementById('headline').textContent, subline: document.getElementById('subline').textContent })`);
      check('the headline names the worst repo', head.headline === 'Start with juice', head.headline);
      check(
        'the subline counts the repos, the CVEs and the ones that wait',
        head.subline === '3 repos: 3 checked, 0 not. 2 CVEs, attackers use 1 of them. 76 CVEs to check by hand, 4 of them attacked.',
        head.subline
      );
      // "Add to your repos": the repos that were checked go in, with the
      // packages of the check and nothing else; the number in the toast counts
      // the repos, and the environment finds the product of a repo system
      // itself (the store's own rule, tested in the store)
      await pg.ev(`(() => { const b = [...document.querySelectorAll('.repos-top button')].find((x) => x.textContent === 'Add to your repos'); b.click(); })()`);
      const toast = await waitFor(
        pg,
        `document.getElementById('cpv-toast') && document.getElementById('cpv-toast').textContent.includes('1 repo added.')`,
        10000
      );
      check('the toast counts the one checked repo', toast);
      const added = await waitFor(
        pg,
        `(() => { const st = window.__cpv.store.state; return st.drawing.systems.some((s) => s.repo && s.repo.owner === 'j' && s.repo.name === 'juice'); })()`,
        10000
      );
      check('the checked repo joined the drawing', added);
      const kept = await pg.ev(
        `(() => { const st = window.__cpv.store.state; const sys = st.drawing.systems.find((s) => s.repo && s.repo.owner === 'j'); return sys ? { cves: (sys.repo.cves || []).length, packages: sys.repo.packages, product: sys.repo.product } : null; })()`
      );
      check(
        'the added repo keeps the packages and the findings of the check, and no product',
        !!kept && kept.cves === 1 && kept.packages === 1 && kept.product === undefined,
        JSON.stringify(kept)
      );
      // that a product carried by a result stays out of the repo, and that the
      // environment finds the product of a repo system itself, is the store's
      // own rule, tested in the store (tests/env-repo-product.test.js)
    } finally {
      pg.close();
    }
  }

  // --- three repos, one of them a product with its packages read --------------
  {
    const pg = await open(servers.main + '/?theme=light#list', { w: 1440, h: 1400 });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'j/juice\nvitejs/vite@v8.3.0\nphp/php-src@php-8.1.10');
      const rowsWait = await waitFor(
        pg,
        `document.querySelectorAll('.repo-row').length === 3 && [...document.querySelectorAll('.repo-row')].some((r) => r.textContent.includes('Vite itself, version 8.3.0.'))`,
        20000
      );
      check('the three repos stand as three rows', rowsWait);
      // the product with its packages read: a known row with the version, the
      // first update the data knows, and its count
      const viteRow = await pg.ev(
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'vitejs/vite'); if (!r) return null; return { button: !!r.querySelector('.repo-open'), text: r.textContent }; })()`
      );
      check(
        'the product with its packages read stands as a known row',
        !!viteRow &&
          viteRow.button === true &&
          viteRow.text.includes('Vite itself, version 8.3.0.') &&
          viteRow.text.includes('First: update vite 8.3.0 to 8.3.7.') &&
          viteRow.text.includes('1 package'),
        viteRow ? viteRow.text.slice(0, 240) : 'no row'
      );
      const phpRow3 = await pg.ev(
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); if (!r) return null; return { text: r.textContent }; })()`
      );
      check(
        'the product whose packages were not read keeps the quiet line beside its version',
        !!phpRow3 && phpRow3.text.includes('PHP itself, version 8.1.10.') && phpRow3.text.includes('Its packages were not checked: GitHub did not answer.'),
        phpRow3 ? phpRow3.text.slice(0, 240) : 'no row'
      );
      const head = await pg.ev(`({ headline: document.getElementById('headline').textContent, subline: document.getElementById('subline').textContent })`);
      check('the headline names the worst known repo', head.headline === 'Start with php-src', head.headline);
      check(
        'the subline counts every repo as checked, and the CVEs of all three',
        head.subline === '3 repos: 3 checked, 0 not. 31 CVEs, attackers use 3 of them. 5 CVEs to check by hand, 1 of them attacked.',
        head.subline
      );
      await settled(pg);
      await pg.shot(path.join(SHOTS, 't104-light-1440-three.png'));
    } finally {
      pg.close();
    }
  }

  // --- the phone at 390, dark: the row and the buttons fit --------------------
  {
    const pg = await open(servers.main + '/#list', { w: 390, h: 1500, dark: true });
    try {
      await answerRepos(pg);
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 15000);
      await pasteAndCheck(pg, 'php/php-src');
      const rowWait = await waitFor(
        pg,
        `(() => { const r = [...document.querySelectorAll('.repo-row')].find((x) => x.querySelector('.repo-name') && x.querySelector('.repo-name').textContent === 'php/php-src'); return !!r && r.textContent.includes('PHP itself: 34 CVEs depend on the version.'); })()`,
        20000
      );
      check('the product row stands on the phone', rowWait);
      const fit = await pg.ev(
        `(() => { const btn = document.querySelector('.repo-row .repo-hand-cve'); const over = document.documentElement.scrollWidth - window.innerWidth; const r = btn ? btn.getBoundingClientRect() : null; return { over, inside: r ? r.right <= window.innerWidth + 1 : false }; })()`
      );
      check(
        'the phone fits the row and the buttons, nothing scrolls sideways',
        fit.over <= 0 && fit.inside,
        JSON.stringify(fit)
      );
      await settled(pg);
      await pg.shot(path.join(SHOTS, 't104-dark-390.png'));
    } finally {
      pg.close();
    }
  }
}
