// Part 44: the table of a repo check: the package column with one, several
// and own flaws; a pressed repo names its packages first; the filter finds
// package and repo names; the detail holds the "In your repos" part; the CSV,
// the JSON and the "Copy as text" hold the four columns of the mode; a saved
// view with repos opens by a real file and asks nothing; a name with HTML in
// it stays text; and the phone fits. The three hosts are answered inside the
// test (mock/repos/), so no check touches the network.
// estimate: 150 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep, waitFor, answerRepos } from '../helpers.mjs';

const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];
const LINES = ['j/juice', 's/shop', 'b/babel', 'd/deep', 'u/curl@v8', 't/taint'].join('\n');
// the three CVEs of the set: one in several packages, one of the project
// itself, one with HTML in its package name
const VITE = 'CVE-2026-140097';
const OWN = 'CVE-2024-99999';
const TAINT = 'CVE-2021-44228';

export default async function ({ open, check, servers }) {
  const setBox = (pg, text) =>
    pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);

  const repoHostsAsked = (pg) =>
    pg.requests.map((r) => r.url).filter((u) => REPO_HOSTS.some((h) => u.includes(h)));

  // the results screen with the set of the task, ranked
  const checked = async (pg) => {
    await answerRepos(pg);
    await waitFor(pg, `!document.getElementById('start-screen').hidden`);
    await setBox(pg, LINES);
    await sleep(300);
    await pg.ev(`document.getElementById('rank-btn').click()`);
    return waitFor(
      pg,
      `!document.getElementById('results-screen').hidden && document.querySelectorAll('.repo-row').length === 6 && document.querySelectorAll('#table-body tr.row').length === 3`
    );
  };

  // the package cell of one row, in its parts
  const cellOf = (pg, cve) =>
    pg.ev(`(() => {
      const row = [...document.querySelectorAll('#table-body tr.row')].find((r) => {
        const id = r.querySelector('.c-id');
        return id && id.firstChild && id.firstChild.textContent === ${JSON.stringify(cve)};
      });
      if (!row) return null;
      const lead = row.querySelector('.pkg-lead');
      return {
        lead: lead && lead.querySelector('b') ? lead.querySelector('b').textContent : null,
        more: lead && lead.querySelector('.sub') ? lead.querySelector('.sub').textContent : null,
        sub: row.querySelector('.pkg-sub') ? row.querySelector('.pkg-sub').textContent : null,
        img: row.querySelector('.c-v img') !== null,
        text: row.querySelector('.c-v').textContent,
      };
    })()`);

  // --- the column, the filter and the detail at 1440 -----------------------
  {
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1200 });
    try {
      check('the check answers with the six repos', await checked(pg));
      // the blob of every download stands here, so the exports can be read
      await pg.ev(`(() => { window.__blobs = []; const of = URL.createObjectURL.bind(URL); URL.createObjectURL = (b) => { window.__blobs.push(b); return of(b); }; })()`);
      const head = await pg.ev(`document.querySelector('#table-head th[data-column="vendor"] button').firstChild.nodeValue`);
      check('the column is the package column', head === 'Package', head);
      const viteCell = await cellOf(pg, VITE);
      check(
        'the first package stands with the count of the rest and the fixed line',
        !!viteCell && viteCell.lead === 'vite 8.3.0' && viteCell.more === 'and 2 more' && viteCell.sub === 'Fixed in 8.3.7, in juice and shop',
        JSON.stringify(viteCell)
      );
      const ownCell = await cellOf(pg, OWN);
      check(
        'a flaw of the project itself says its name and the advice, never "no fixed version"',
        !!ownCell && ownCell.lead === 'curl itself' && ownCell.more === null && ownCell.sub === 'Look for a newer release',
        JSON.stringify(ownCell)
      );
      const taintCell = await cellOf(pg, TAINT);
      check(
        'a name with HTML in it stays text in the column',
        !!taintCell && taintCell.lead === '<img src=x onerror=alert(1)> 1.0.0' && taintCell.img === false && taintCell.sub === 'Fixed in 2.0.0, in taint',
        JSON.stringify(taintCell)
      );
      // --- a pressed repo names its packages first ---------------------------
      const press = (prefix) =>
        pg.ev(`(() => { const row = [...document.querySelectorAll('.repo-row')].find((r) => r.querySelector('.repo-name').textContent.startsWith(${JSON.stringify(prefix)})); row.querySelector('.repo-open').click(); })()`);
      await press('b/');
      await sleep(300);
      const pressed = await pg.ev(`({ title: document.getElementById('list-title').textContent, rows: document.querySelectorAll('#table-body tr.row').length })`);
      const pressedCell = await cellOf(pg, VITE);
      check(
        'a pressed repo names its packages first',
        pressed.title === '1 CVE in babel' &&
          pressed.rows === 1 &&
          !!pressedCell &&
          pressedCell.lead === '@babel/core 7.0.0' &&
          pressedCell.sub === 'Fixed in 7.1.0, in babel' &&
          pressedCell.more === 'and 2 more',
        JSON.stringify({ pressed, pressedCell })
      );
      // the exports hold what the table shows: the pressed repo's rows alone
      await pg.ev(`document.getElementById('download-csv-btn').click()`);
      await sleep(300);
      const pressedCsv = await pg.ev(`(async () => { const b = window.__blobs[window.__blobs.length - 1]; return b ? await b.text() : null; })()`);
      const pressedLines = pressedCsv ? pressedCsv.split('\r\n').filter(Boolean) : [];
      check(
        'the pressed export holds the rows of the table alone',
        pressedLines.length === 2 && !!pressedLines[1] && pressedLines[1].includes(VITE) && pressedLines[1].includes('@babel/core'),
        pressedLines[1] || ''
      );
      await press('b/');
      await sleep(300);
      // --- the filter finds package and repo names ---------------------------
      const typed = async (word) => {
        await pg.ev(`(() => { const i = document.getElementById('filter'); i.value = ${JSON.stringify(word)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await sleep(300);
        return pg.ev(`[...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => (n.firstChild ? n.firstChild.textContent : ''))`);
      };
      check('the filter finds the package name', (await typed('vite')).join('|') === VITE);
      check('the filter finds the repo name', (await typed('juice')).join('|') === VITE);
      check('the filter finds the other repo name', (await typed('shop')).join('|') === VITE);
      check('the filter finds the flaw of the project itself', (await typed('curl')).join('|') === OWN);
      check('the filter finds the package with HTML in it as text', (await typed('onerror')).join('|') === TAINT);
      check('an empty filter brings the table back', (await typed('')).length === 3);
      // --- the detail part ---------------------------------------------------
      const openRow = (cve) =>
        pg.ev(`(() => { const row = [...document.querySelectorAll('#table-body tr.row')].find((r) => r.querySelector('.c-id').firstChild.textContent === ${JSON.stringify(cve)}); row.querySelector('.x').click(); })()`);
      await openRow(VITE);
      check('the detail opens', await waitFor(pg, `document.querySelector('#cve-panel').open && document.querySelector('#cve-panel .cp-repos') !== null`, 8000));
      const part = await pg.ev(`document.querySelector('#cve-panel .cp-repos').textContent`);
      check(
        'the detail holds every package with its fixed version and its repos',
        part.includes('In your repos') &&
          part.includes('vite 8.3.0: Fixed in 8.3.7, in juice and shop') &&
          part.includes('@babel/core 7.0.0: Fixed in 7.1.0, in babel') &&
          part.includes('lodash 4.17.20: Fixed in 4.17.21, in deep'),
        part
      );
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      await openRow(OWN);
      check('the detail opens on the flaw of the project itself', await waitFor(pg, `document.querySelector('#cve-panel').open && document.querySelector('#cve-panel .cp-repos') !== null`, 8000));
      const ownPart = await pg.ev(`document.querySelector('#cve-panel .cp-repos').textContent`);
      check('the part of the project itself says the advice', ownPart.includes('curl itself: Look for a newer release'), ownPart);
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // --- the three exports --------------------------------------------------
      await pg.ev(`document.getElementById('download-csv-btn').click()`);
      await sleep(300);
      const csv = await pg.ev(`(async () => { const b = window.__blobs[window.__blobs.length - 1]; return b ? await b.text() : null; })()`);
      const csvLines = csv ? csv.split('\r\n') : [];
      check(
        'the CSV holds the four columns of the mode',
        csvLines[0] && csvLines[0].endsWith(',Reason,Package,Version,Fixed in,Repos'),
        csvLines[0] || ''
      );
      const csvRow = csvLines.find((l) => l.includes(VITE)) || '';
      check(
        'the CSV row holds the packages, the versions, the fixed versions and the repos',
        csvRow.includes('vite; @babel/core; lodash') &&
          csvRow.includes('8.3.0; 7.0.0; 4.17.20') &&
          csvRow.includes('8.3.7; 7.1.0; 4.17.21') &&
          csvRow.includes('juice; shop; babel; deep'),
        csvRow
      );
      await pg.ev(`document.getElementById('download-json-btn').click()`);
      await sleep(300);
      const json = await pg.ev(`(async () => { const b = window.__blobs[window.__blobs.length - 1]; return b ? await b.text() : null; })()`);
      const parsed = json ? JSON.parse(json) : [];
      const jv = parsed.find((r) => r.cve === VITE) || {};
      const jo = parsed.find((r) => r.cve === OWN) || {};
      check(
        'the JSON row holds the four fields of the mode',
        Array.isArray(jv.package) &&
          jv.package.join('|') === 'vite|@babel/core|lodash' &&
          jv.version.join('|') === '8.3.0|7.0.0|4.17.20' &&
          jv.fixed_in.join('|') === '8.3.7|7.1.0|4.17.21' &&
          jv.repos.join('|') === 'juice|shop|babel|deep',
        JSON.stringify(jv)
      );
      check(
        'the JSON of the project itself holds the name, the ref and no fixed version',
        jo.package && jo.package.join('|') === 'curl' && jo.version.join('|') === 'v8' && Array.isArray(jo.fixed_in) && jo.fixed_in[0] === null,
        JSON.stringify(jo)
      );
      await pg.ev(`(() => { navigator.clipboard.writeText = (t) => { window.__clip = t; return Promise.resolve(); }; })()`);
      await pg.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      await pg.ev(`document.getElementById('export-text').click()`);
      await sleep(300);
      const clip = await pg.ev(`window.__clip`);
      const clipLines = clip ? clip.split('\n') : [];
      const clipHead = clipLines[0] ? clipLines[0].split('\t') : [];
      check(
        'the text holds the four columns of the mode',
        clipHead.slice(-4).join('|') === 'Package|Version|Fixed in|Repos',
        clipHead.join('|')
      );
      const clipRow = clipLines.find((l) => l.includes(VITE)) || '';
      check(
        'the text row holds the same cells as the CSV',
        clipRow.includes('vite; @babel/core; lodash') && clipRow.includes('juice; shop; babel; deep'),
        clipRow
      );
    } finally {
      pg.close();
    }
  }

  // --- a saved view with repos: a real file, and nothing asked --------------
  {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'cpv-44-'));
    const file = path.join(dir, 'view.json');
    writeFileSync(
      file,
      JSON.stringify({ format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ['CVE-2024-3094'], repos: ['j/juice', 's/shop'] }),
      'utf8'
    );
    const pg = await open(servers.main + '/#list', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 8000);
      await pg.file('#file-input', file);
      await sleep(500);
      const asked = repoHostsAsked(pg);
      const box = await pg.ev(`document.getElementById('cve-text').value`);
      check(
        'the saved view opens by a real file and asks nothing',
        asked.length === 0 && box === 'j/juice\ns/shop\nCVE-2024-3094',
        JSON.stringify({ asked, box })
      );
      const after = await pg.ev(`({ results: document.getElementById('results-screen').hidden, btn: document.getElementById('rank-btn').textContent })`);
      check(
        'the box holds the repo lines and offers the check, and nothing was ranked',
        after.results === true && after.btn.includes('Check 2 repos'),
        JSON.stringify(after)
      );
    } finally {
      pg.close();
    }
  }

  // --- the phone: the column stands and nothing scrolls sideways ------------
  {
    const pg = await open(servers.main + '/#list', { w: 390, h: 1400 });
    try {
      check('the check answers on the phone', await checked(pg));
      const wide = await pg.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('the results screen fits 390 px', wide <= 0, String(wide));
      const cell = await cellOf(pg, VITE);
      check(
        'the package column stands on the phone',
        !!cell && cell.lead === 'vite 8.3.0' && cell.sub === 'Fixed in 8.3.7, in juice and shop',
        JSON.stringify(cell)
      );
      const wrap = await pg.ev(`(() => { const c = document.querySelector('#table-body tr.row .c-v'); const r = c.closest('tr'); return c.getBoundingClientRect().width <= r.getBoundingClientRect().width; })()`);
      check('the package cell stays inside the row', wrap);
    } finally {
      pg.close();
    }
  }
}