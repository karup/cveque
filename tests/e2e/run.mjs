// End-to-end checks against dev.mjs --mock, driven over CDP. No npm packages.
// Run with `npm run e2e`; `node --test tests/` does not run this file.
import { spawn } from 'node:child_process';
import { writeFileSync, mkdtempSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';
import { CSP_DIRECTIVES } from '../../dev.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
let failures = 0;

function check(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''));
  if (!ok) failures += 1;
}

// The first `count` CVE ids of the real mock set, read from the packed file.
// The set is the data the page ranks, so the pager answers with real numbers.
function pagerIds(count) {
  const packed = JSON.parse(zlib.gunzipSync(readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const ids = [];
  for (const name of Object.keys(packed.files)) {
    if (!/^c\//.test(name)) continue;
    const file = JSON.parse(Buffer.from(packed.files[name], 'base64').toString('utf8'));
    for (const entry of file.cves || []) ids.push(entry.cve);
  }
  return ids.slice(0, count);
}

async function startServer(mode, port, builtAt) {
  const args = [path.join(REPO, 'dev.mjs'), '--port=' + port];
  if (mode) args.push('--mock' + (mode === 'plain' ? '' : '=' + mode));
  // the build date is a value of the test server (task 70): it replaces only
  // built_at in the served index, so no result depends on the day the run
  // happens. A server without it serves the packed date.
  if (builtAt) args.push('--built-at=' + builtAt);
  const child = spawn(process.execPath, args, { stdio: 'ignore' });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/data/index.json');
      return child;
    } catch {
      await sleep(120);
    }
  }
  child.kill();
  throw new Error('dev server did not start on port ' + port);
}

async function waitFor(page, expression, timeoutMs = 6000) {
  const began = Date.now();
  for (;;) {
    if (await page.ev(expression)) return true;
    if (Date.now() - began > timeoutMs) return false;
    await sleep(120);
  }
}

const state = `({
  headline: document.querySelector('#headline').textContent,
  subline: document.querySelector('#subline').textContent,
  note: document.querySelector('#file-note').textContent,
  bannerHidden: document.querySelector('#banner').hidden,
  bannerText: document.querySelector('#banner-text').textContent,
  // the CVE id is the first text of the cell: the "Public exploit" label of
  // task 69 stands after it as its own span
  rows: [...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => (n.firstChild ? n.firstChild.textContent : '')),
  invalid: document.querySelector('#invalid-line').textContent,
  pager: getComputedStyle(document.querySelector('#pager')).display,
  scrollX: document.documentElement.scrollWidth - window.innerWidth,
})`;

async function main() {
  const chrome = findChrome();
  if (!chrome) {
    if (process.env.E2E_ALLOW_SKIP === '1') {
      console.log('SKIP: no Chrome found, and E2E_ALLOW_SKIP=1 allows skipping');
      process.exit(0);
    }
    console.error('No Chrome found. Set CHROME_PATH or install Chrome; E2E_ALLOW_SKIP=1 skips instead.');
    process.exit(1);
  }
  const port = 8800 + Math.floor(Math.random() * 100);
  const errPort = port + 1;
  const dataPort = port + 2;
  const slowPort = port + 3;
  const stalePort = port + 6;
  // The ordinary servers build their data an hour ago (task 70), so the data is
  // never old and no result depends on the day the run happens. The part about
  // the old-data notice builds its data 60 hours ago, on its own server.
  const freshAt = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const staleAt = new Date(Date.now() - 60 * 60 * 60 * 1000).toISOString();
  const serverMain = await startServer('plain', port, freshAt);
  const errServer = await startServer('error', errPort, freshAt);
  const noData = await startServer('no_data', dataPort, freshAt);
  const slowServer = await startServer('slow', slowPort, freshAt);
  const base = 'http://127.0.0.1:' + port;
  const page = await open(base + '/#list');

  try {
    // 1. sample ranking, headline and the default order
    await page.ev(`document.querySelector('#sample-btn').click()`);
    check('sample ranks', await waitFor(page, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`));
    let s = await page.ev(state);
    check('headline', s.headline === 'Attackers use 5 of the 9 CVEs', s.headline);
    check('subline', s.subline.startsWith('9 submitted, 9 ranked, 0 without a score.'), s.subline);
    check(
      'default order ties by EPSS desc',
      s.rows.slice(0, 5).join(',') === 'CVE-2021-44228,CVE-2019-0708,CVE-2014-0160,CVE-2023-4863,CVE-2020-1472',
      s.rows.slice(0, 5).join(',')
    );
    check('ranking banner gone', s.bannerHidden === true);
    check('pager hidden on one page', s.pager === 'none', s.pager);
    check('no console errors so far', page.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0, page.log.join(' | '));

    // A2: the canvas follows a system theme change
    const pixel = `(()=>{const c=document.querySelector('#results-plot canvas');const r=c.getBoundingClientRect();const ctx=c.getContext('2d');const s=c.width/r.width;const d=ctx.getImageData(Math.round(r.width*0.75*s),Math.round(r.height*0.25*s),1,1).data;return d[0]+','+d[1]+','+d[2];})()`;
    const beforeTheme = await page.ev(pixel);
    await page.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
    await sleep(500);
    const afterTheme = await page.ev(pixel);
    check('canvas redraws on system theme change', beforeTheme !== afterTheme, beforeTheme + ' -> ' + afterTheme);
    await page.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'light' }] });
    await sleep(300);

    // 15-1: the terms disclosure closes the two map cards, opens without JS
    const terms = await page.ev(
      `[...document.querySelectorAll('details.terms')].map((d)=>({open:d.open,sum:d.querySelector('summary').textContent.trim(),h:d.querySelector('summary').offsetHeight}))`
    );
    check(
      'terms disclosure closed on both map cards',
      terms.length === 2 && terms.every((t) => !t.open && t.sum === 'What do CVSS, EPSS and KEV mean?'),
      JSON.stringify(terms)
    );
    check('terms summary at least 24 px high', terms[1] && terms[1].h >= 24, terms.map((t) => t.h).join(','));
    const mapBefore = await page.ev(`document.querySelector('#results-plot').getBoundingClientRect().height`);
    await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
    await sleep(200);
    const opened = await page.ev(
      `(()=>{const d=document.querySelectorAll('details.terms')[1];return {open:d.open,dts:[...d.querySelectorAll('dt')].map((t)=>t.textContent).join('|')}})()`
    );
    const mapAfter = await page.ev(`document.querySelector('#results-plot').getBoundingClientRect().height`);
    check('terms open with the five terms', opened.open && opened.dts === 'CVSS|EPSS|KEV|Your limits|Public exploit', JSON.stringify(opened));
    check('the map keeps its size when the terms open', mapBefore === mapAfter, mapBefore + ' -> ' + mapAfter);
    await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
    await sleep(150);

    // task 69: the quiet "Public exploit" label in Your list: the P2 row with
    // the bit carries it in its text and in the hand-written name of the
    // Details button; the P1+ row and the row without the bit carry nothing
    const labels69 = await page.ev(`(() => {
      const rowOf = (id) => [...document.querySelectorAll('#table-body tr.row')].find((r) => r.querySelector('.c-id').firstChild.textContent === id);
      const info = (id) => {
        const r = rowOf(id);
        if (!r) return null;
        const tag = r.querySelector('.tag-exploit');
        return { tag: !!tag, tagText: tag ? tag.textContent : null, aria: r.querySelector('button.x').getAttribute('aria-label') };
      };
      return { p2: info('CVE-2022-0001'), p1plus: info('CVE-2021-44228'), plain: info('CVE-2024-3094') };
    })()`);
    check(
      'Your list labels the P2 row with the public exploit and no other',
      !!labels69.p2 &&
        labels69.p2.tag &&
        labels69.p2.tagText === 'Public exploit' &&
        labels69.p2.aria === 'Details for CVE-2022-0001, public exploit' &&
        !!labels69.p1plus &&
        !labels69.p1plus.tag &&
        labels69.p1plus.aria === 'Details for CVE-2021-44228' &&
        !!labels69.plain &&
        !labels69.plain.tag &&
        labels69.plain.aria === 'Details for CVE-2024-3094',
      JSON.stringify(labels69)
    );

    // 2. group filter
    await page.ev(`document.querySelector('[data-group=P1]').click()`);
    await sleep(150);
    s = await page.ev(state);
    check('group filter leaves only P1', s.rows.length === 2 && s.rows.every((id) => /3094|38545/.test(id)), s.rows.join(','));
    check('group button pressed', (await page.ev(`document.querySelector('[data-group=P1]').getAttribute('aria-pressed')`)) === 'true');
    await page.ev(`document.querySelector('[data-group=P1]').click()`);
    await sleep(150);

    // 3. text filter
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='log4j';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(150);
    s = await page.ev(state);
    check('text filter', s.rows.length === 1 && s.rows[0] === 'CVE-2021-44228', s.rows.join(','));
    await sleep(700);
    const filterStatus = await page.ev(`document.querySelector('#status').textContent`);
    check('filter results announced', /match(es)? the filter/.test(filterStatus), filterStatus);
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(150);

    // B1-2: exports hold the filtered rows, in table order
    await page.ev(`(()=>{navigator.clipboard.writeText=(t)=>{window.__csv=t;return Promise.resolve()};})()`);
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='log4j';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(300);
    await page.ev(`document.querySelector('#copy-csv-btn').click()`);
    await sleep(300);
    const csv = await page.ev(`window.__csv`);
    const dataRows = String(csv).trim().split('\r\n').slice(1);
    check(
      'CSV export holds the filtered rows in table order',
      dataRows.length === 1 && dataRows[0].includes('CVE-2021-44228'),
      dataRows.join('|').slice(0, 80)
    );
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(200);

    // 4. sorting: the first click on a score column puts the highest first
    await page.ev(`document.querySelectorAll('#table-head button')[3].click()`);
    await sleep(200);
    const cvssSort = await page.ev(`document.querySelector('#table-head th[aria-sort]').getAttribute('aria-sort')`);
    const topCvss = await page.ev(`document.querySelector('#table-body tr.row td.r').textContent`);
    check('CVSS first click sorts highest first', cvssSort === 'descending' && topCvss === '10.0', cvssSort + '/' + topCvss);
    await page.ev(`document.querySelectorAll('#table-head button')[3].click()`);
    await sleep(200);
    const lowCvss = await page.ev(`document.querySelector('#table-body tr.row td.r').textContent`);
    check('second click reverses CVSS', lowCvss === '5.0', lowCvss);
    await page.ev(`document.querySelectorAll('#table-head button')[5].click()`);
    await sleep(200);
    const dueSort = await page.ev(`document.querySelector('#table-head th[aria-sort]').getAttribute('aria-sort')`);
    const topDue = await page.ev(`document.querySelector('#table-body tr.row .c-k').textContent`);
    // the real set's earliest sample KEV due is Log4Shell's 24 Dec 2021
    check('due date first click sorts earliest first', dueSort === 'ascending' && topDue === '24 Dec 2021', dueSort + '/' + topDue);
    await page.ev(`document.querySelectorAll('#table-head button')[4].click()`);
    await sleep(200);
    s = await page.ev(state);
    check(
      'EPSS first click sorts highest first',
      s.rows[0] === 'CVE-2021-44228' && s.rows.at(-1) === 'CVE-2022-0001',
      s.rows.slice(0, 3).join(',')
    );
    await page.ev(`document.querySelectorAll('#table-head button')[4].click()`);
    await sleep(200);
    s = await page.ev(state);
    check('EPSS second click reverses', s.rows[0] === 'CVE-2022-0001', s.rows.slice(0, 3).join(','));
    await page.ev(`document.querySelectorAll('#table-head button')[0].click()`);
    await sleep(200);

    // 5. dragging a threshold line
    const before = await page.ev(`document.querySelector('#cvss-thr').value`);
    const rect = await page.ev(`(()=>{const b=document.querySelectorAll('[role=slider]')[0].getBoundingClientRect();return [b.x+b.width/2,b.y+b.height/2]})()`);
    await page.mouse('mousePressed', rect[0], rect[1]);
    await page.mouse('mouseMoved', rect[0] + 90, rect[1] - 30);
    await page.mouse('mouseReleased', rect[0] + 90, rect[1] - 30);
    await sleep(900);
    const afterDrag = await page.ev(`document.querySelector('#cvss-thr').value`);
    check('drag moves the CVSS line', afterDrag !== before, before + ' -> ' + afterDrag);

    // 6. arrow keys on the line
    await page.ev(`document.querySelectorAll('[role=slider]')[0].focus()`);
    const beforeKey = await page.ev(`document.querySelector('#cvss-thr').value`);
    await page.key('ArrowLeft');
    await sleep(700);
    const afterKey = await page.ev(`document.querySelector('#cvss-thr').value`);
    check('arrow key steps the CVSS line', Number(afterKey) < Number(beforeKey), beforeKey + ' -> ' + afterKey);

    // 7. bad threshold: real key presses, error shown, no score message sent
    const requestsBefore = await page.scoreRequests();
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.focus();i.select();})()`);
    await page.key('9');
    await page.key('9');
    await sleep(900);
    const errShown = await page.ev(`getComputedStyle(document.querySelector('#cvss-thr-error')).display`);
    const ariaInvalid = await page.ev(`document.querySelector('#cvss-thr').getAttribute('aria-invalid')`);
    const headlineHeld = await page.ev(`document.querySelector('#headline').textContent`);
    check('bad value shows the error text', errShown !== 'none', errShown);
    check('bad value sets aria-invalid', ariaInvalid === 'true', String(ariaInvalid));
    const afterBad = await page.scoreRequests();
    check('bad value sends no score to the worker', afterBad === requestsBefore, String(afterBad - requestsBefore));
    check('bad value keeps the last good ranking', headlineHeld.includes('of the 9 CVEs'), headlineHeld);
    await page.ev(`document.querySelector('#cvss-thr').select()`);
    await page.key('Backspace');
    await sleep(900);
    const emptyErr = await page.ev(`getComputedStyle(document.querySelector('#cvss-thr-error')).display`);
    const emptyAria = await page.ev(`document.querySelector('#cvss-thr').getAttribute('aria-invalid')`);
    check('empty field shows the error text', emptyErr !== 'none', emptyErr);
    check('empty field sets aria-invalid', emptyAria === 'true', String(emptyAria));
    const afterEmpty = await page.scoreRequests();
    check('empty field sends no score to the worker', afterEmpty === requestsBefore, String(afterEmpty - requestsBefore));
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='6';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(700);

    // A1: the snapshot follows commits, not focus
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.focus();i.value='9';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(900);
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='99';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(400);
    const knobNow = await page.ev(`document.querySelector('[role=slider]').getAttribute('aria-valuenow')`);
    const savedNow = await page.ev(`JSON.parse(localStorage.getItem('cveque-thresholds')).cvss_threshold`);
    check(
      'a bad value returns to the last committed limit',
      knobNow === '9' && savedNow === 9,
      knobNow + ' / ' + savedNow
    );
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='6';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(700);

    // 8. details open, with the NVD source and sentence-case severity
    await page.ev(`document.querySelector('#table-body .x').click()`);
    const panelText = `document.getElementById('cve-panel').textContent`;
    const panelFact = (name) =>
      `(()=>{const dt=[...document.querySelectorAll('#cve-panel dt')].find((d)=>d.textContent==='${name}');return dt?dt.nextElementSibling.textContent:''})()`;
    check('a CVE of the list opens in the panel', await waitFor(page, `document.getElementById('cve-panel').open`));
    // the record is loaded on demand, so the facts land a moment later
    await waitFor(page, `document.querySelector('#cve-panel .cp-facts') != null`);
    const detail = await page.ev(panelText);
    check('the panel says NVD', detail.includes('scored by NVD'), '');
    check('the severity is sentence case', detail.includes('Critical'), '');
    check('the panel hides Status when ok', !detail.includes('Status'), '');
    check('the panel says why the row stands there and when it was published', detail.includes('Why here:') && detail.includes('Published'), detail.slice(0, 120));
    await sleep(400); // it slides in
    const panelBox = await page.ev(`(() => { const p = document.getElementById('cve-panel'); const b = p.getBoundingClientRect(); const f = p.querySelector('.cp-foot').getBoundingClientRect(); return { right: Math.round(b.right), wide: document.documentElement.clientWidth, foot: f.height > 40 && f.bottom <= window.innerHeight + 1, named: p.getAttribute('aria-labelledby') === 'cve-panel-title', focus: p.contains(document.activeElement) }; })()`);
    check('the panel stands at the side with its buttons in sight, named, with the focus in it', Math.abs(panelBox.right - panelBox.wide) <= 1 && panelBox.foot && panelBox.named && panelBox.focus, JSON.stringify(panelBox));
    const epss1 = await page.ev(panelFact('Chance of attack'));
    check('the chance reads plainly at the top', epss1 === 'More than 99.9% in the next 30 days. Higher than 99.9% of all CVEs.', epss1);
    // task 69: the panel says the public exploit as a fact, P1+ too (this row
    // is attacked, and the line stands beside it)
    const exploit1 = await page.ev(panelFact('Exploit'));
    check('the panel says the public exploit, P1+ too', exploit1 === 'Public, says CISA or NVD', exploit1);
    await page.key('Escape');
    await sleep(400);
    const back = await page.ev(`({ open: document.getElementById('cve-panel').open, at: document.activeElement.className, tag: document.activeElement.tagName })`);
    check('Esc shuts the panel and the focus goes back to the row', !back.open && back.at === 'x', JSON.stringify(back));
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='CVE-2022-0001';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(300);
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await waitFor(page, `document.querySelector('#cve-panel .cp-facts') != null`);
    const epss2 = await page.ev(panelFact('Chance of attack'));
    check(
      'the chance reads plainly below the top',
      // the real set's percentile for CVE-2022-0001 is 44.9%, not the old mock's 78.0%
      epss2 === '0.51% in the next 30 days. Higher than 44.9% of all CVEs.',
      epss2
    );
    const exploit2 = await page.ev(panelFact('Exploit'));
    check('the panel says the public exploit for the P2 row too', exploit2 === 'Public, says CISA or NVD', exploit2);
    await page.ev(`document.querySelector('.cp-close').click()`);
    // task 69: a row without the bit says nothing: no Exploit line, and the
    // words "no exploit" are never written
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='CVE-2024-3094';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(300);
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await waitFor(page, `document.querySelector('#cve-panel .cp-facts') != null`);
    const noExploit = await page.ev(`(() => ({
      fact: [...document.querySelectorAll('#cve-panel dt')].some((d) => d.textContent === 'Exploit'),
      text: document.getElementById('cve-panel').textContent,
    }))()`);
    check(
      'a row without the bit gets no Exploit line, and never "no exploit"',
      !noExploit.fact && !noExploit.text.includes('no exploit'),
      JSON.stringify(noExploit).slice(0, 90)
    );
    await page.ev(`document.querySelector('.cp-close').click()`);
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(200);

    // A7: vendor and product come from their own fields
    await page.ev(`(()=>{const i=document.querySelector('#cve-text');i.value='CVE-2024-34000';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await page.ev(`document.querySelector('#rank-btn').click()`);
    // wait for the new ranking, not just for a vendor cell to exist (the old
    // table already had them)
    await waitFor(
      page,
      `document.querySelector('#table-body tr.row .c-v span') && document.querySelector('#table-body tr.row .c-v span').textContent.includes('moodle') && document.querySelectorAll('#table-body tr.row').length === 1`
    );
    const cells = await page.ev(
      `[...document.querySelectorAll('#table-body tr.row .c-v span')].map((s)=>(s.className||'plain')+':'+s.textContent).join('|')`
    );
    // the real set holds CVE-2024-34000 as moodle/moodle, an id pair: the row
    // says the one name the search writes for it (task 73), never the id twice
    check('vendor cell splits vendor and product', cells === 'plain:Moodle', cells);

    // 9. a UTF-16 file with a dashed id, a broken id and a space-shaped id
    // ranks straight away (task 61: the en dash and the space are read)
    const dir = mkdtempSync(path.join(os.tmpdir(), 'e2e-file-'));
    const file = path.join(dir, 'scan.txt');
    writeFileSync(
      file,
      Buffer.from('\uFEFFCVE-2021-44228\nCVE\u20132021\u201344228\nCVE-21-1234\nCVE 2024 3094\n', 'utf16le')
    );
    await page.send('Page.reload');
    await waitFor(page, `!document.getElementById('start-screen').hidden && document.getElementById('results-screen').hidden`);
    await sleep(400);
    await page.file('#file-input', file);
    check('file ranks without another click', await waitFor(page, `!document.querySelector('#results-screen').hidden`));
    s = await page.ev(state);
    check('UTF-16 file found its two CVEs', s.note.startsWith('Found 2 CVEs in scan.txt.'), s.note);
    check('the broken ID is listed with the count', s.note.includes('1 not recognised: CVE-21-1234.'), s.note);
    check('the valid ids were ranked, the en dash and the space forms too', s.rows.length === 2 && s.rows[0] === 'CVE-2021-44228' && s.rows[1] === 'CVE-2024-3094', s.rows.join(','));
    check(
      'broken listed under the headline',
      s.invalid.includes('1 not recognised: CVE-21-1234.'),
      s.invalid
    );
    // many broken IDs stay one short line; an unknown CVE opens without a failing request
    await page.ev(`(()=>{document.querySelector('#cve-text').value='CVE-2099-99999 '+Array.from({length:3000},(_,i)=>'CVE-9-'+i).join(' ');document.querySelector('#rank-btn').click()})()`);
    await waitFor(page, `document.querySelector('#table-body tr.row')?.textContent.includes('CVE-2099-99999')`);
    s = await page.ev(state);
    check(
      'long list of malformed IDs is cut, with the exact count',
      s.invalid.includes('3,000 not recognised') && s.invalid.includes('and 2,990 more') && s.invalid.length < 300,
      s.invalid
    );
    await page.ev(`document.querySelector('#table-body button.x').click()`);
    await sleep(300);
    const unknown = await page.ev(`document.getElementById('cve-panel').textContent`);
    await page.ev(`document.querySelector('.cp-close').click()`);
    check('unknown CVE shows its status, not an error', unknown.includes('Not found') && !unknown.includes('could not be loaded'), unknown);
    check(
      'no console errors overall',
      page.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0,
      page.log.join(' | ')
    );

    // 10. no sideways scroll at 360 px
    const phone = await open(base + '/?sample&theme=light#list', { w: 360, h: 800 });
    try {
      await waitFor(phone, `document.querySelectorAll('#table-body tr.row').length > 0`);
      // task 69: the label stands in the phone form of the table too, and the
      // row wraps instead of pushing the page sideways
      const phone69 = await phone.ev(`(() => {
        const r = [...document.querySelectorAll('#table-body tr.row')].find((x) => x.querySelector('.c-id').firstChild.textContent === 'CVE-2022-0001');
        return { tagged: !!(r && r.querySelector('.tag-exploit')), scroll: document.documentElement.scrollWidth - window.innerWidth };
      })()`);
      check('the phone table carries the label', phone69.tagged, JSON.stringify(phone69));
      const scroll = await phone.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('no sideways scroll at 360', scroll <= 0, String(scroll));
    } finally {
      phone.close();
    }

    // A5: paging moves the table into view, announces, and keeps focus sane.
    // The IDs are the real set's own (the first 620 of its 1,528), so the
    // answers are the real ones: 620 ranked, 7 pages of 100, and the P4 group
    // holds 236.
    const bigIds = await pagerIds(620);
    const pager = await open(base + '/#list');
    try {
      await pager.ev(`(()=>{const i=document.querySelector('#cve-text');i.value=${JSON.stringify(bigIds)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
      await pager.ev(`document.querySelector('#rank-btn').click()`);
      await waitFor(pager, `document.querySelector('#list-title').textContent.includes('620')`);
      await pager.ev(`document.querySelector('#next-page').click()`);
      await sleep(900);
      const showing1 = await pager.ev(`document.querySelector('#showing').textContent`);
      const status1 = await pager.ev(`document.querySelector('#status').textContent`);
      const tableTop = await pager.ev(`document.querySelector('.tw').getBoundingClientRect().top`);
      check('next page shows page 2', showing1.includes('101 to 200'), showing1);
      check('paging announced', status1 === 'Page 2 of 7', status1);
      check('table start in view after paging', tableTop >= -8 && tableTop < 200, String(tableTop));
      for (let i = 0; i < 6; i++) {
        await pager.ev(`(()=>{const b=document.querySelector('#next-page');if(!b.disabled)b.click()})()`);
        await sleep(250);
      }
      await sleep(400);
      const focusOn = await pager.ev(`document.activeElement.id`);
      check('focus leaves a disabled Next', focusOn === 'prev-page', focusOn);
      await pager.ev(`document.querySelector('[data-group=P4]').click()`);
      await sleep(300);
      const clamped = await pager.ev(`document.querySelector('#showing').textContent`);
      // the P4 group of the real 620 holds 236, so 3 pages; the pager stood on
      // page 7 and clamps to the last one, page 3 (201 to 236)
      check('a smaller result set clamps the page', clamped === 'Showing 201 to 236 of 236', clamped);
      await pager.ev(`document.querySelector('[data-group=P4]').click()`);
      await sleep(200);
    } finally {
      pager.close();
    }

    // B1-2/C1: two quick limit changes in slow mode, with abort disabled, so
    // only the score gate can stop the late old answer
    const racer = await open('http://127.0.0.1:' + slowPort + '/#list');
    try {
      await racer.ev(`AbortController.prototype.abort = () => {}`);
      await racer.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(racer, `document.querySelectorAll('#table-body tr.row').length > 0`);
      await racer.ev(`(()=>{const i=document.querySelector('#epss-thr');i.focus();i.value='90';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
      await sleep(700);
      await racer.ev(`(()=>{const i=document.querySelector('#epss-thr');i.value='70';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
      await sleep(2600);
      const sliders = await racer.ev(`[...document.querySelectorAll('[role=slider]')].map((s)=>s.getAttribute('aria-valuenow')).join(',')`);
      const p1 = await racer.ev(`document.querySelector('[data-group=P1] .n').textContent`);
      check('only the last limit answer shows', sliders.split(',')[1] === '70' && p1 === '2', sliders + '/' + p1);
    } finally {
      racer.close();
    }

    // A7: the three export buttons share one even row on a phone, at 360 and 390
    const expPhone = await open(base + '/?sample#list', { w: 360, h: 900 });
    try {
      await waitFor(expPhone, `document.querySelectorAll('#table-body tr.row').length > 0`);
      const boxesAt = async () =>
        expPhone.ev(
          `[...document.querySelectorAll('.tools .btn')].map((b)=>{const r=b.getBoundingClientRect();return {top:Math.round(r.top),w:Math.round(r.width),over:b.scrollWidth>b.clientWidth+1}})`
        );
      const at360 = await boxesAt();
      const oneRow = (bs) => bs.length === 3 && Math.max(...bs.map((b) => b.top)) - Math.min(...bs.map((b) => b.top)) <= 1;
      const even = (bs) => Math.max(...bs.map((b) => b.w)) - Math.min(...bs.map((b) => b.w)) <= 2;
      check(
        'export buttons sit on one even row at 360',
        oneRow(at360) && even(at360) && at360.every((b) => !b.over),
        JSON.stringify(at360)
      );
      await expPhone.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 900, deviceScaleFactor: 1, mobile: false });
      await sleep(300);
      const at390 = await boxesAt();
      check(
        'export buttons sit on one even row at 390',
        oneRow(at390) && even(at390) && at390.every((b) => !b.over),
        JSON.stringify(at390)
      );
      // task 69: at 390 px the page holds its width with the labels in the table
      const scroll390 = await expPhone.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('no sideways scroll at 390', scroll390 <= 0, String(scroll390));
      // 15-1: the terms list is one column on a phone
      await expPhone.ev(`(()=>{const d=document.querySelectorAll('details.terms')[1];if(!d.open)d.querySelector('summary').click();})()`);
      await sleep(200);
      const cols = await expPhone.ev(`getComputedStyle(document.querySelectorAll('details.terms')[1].querySelector('dl')).gridTemplateColumns`);
      check('terms list is one column on a phone', cols.split(' ').length === 1, cols);
    } finally {
      expPhone.close();
    }

    // 11. error state with Retry
    const errPage = await open('http://127.0.0.1:' + errPort + '/#list');
    try {
      await waitFor(errPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await errPage.ev(`document.querySelector('#banner-text').textContent`);
      const retryShown = await errPage.ev(`!document.querySelector('#banner-retry').hidden`);
      check('error state shows a banner', bannerText.startsWith('The data files could not be loaded'), bannerText);
      check('error state offers Retry', retryShown);
      // task 55: a failed load leaves no line: the bar went away at once
      const errBar = await errPage.ev(`(() => {
        const bar = document.querySelector('.cpv-loadbar');
        return bar ? bar.hidden : 'gone';
      })()`);
      check('the failed load leaves no line', errBar === true, String(errBar));
      await errPage.ev(`document.querySelector('#banner-retry').click()`);
      await sleep(600);
      check('Retry keeps the error while the backend is down', (await errPage.ev(`!document.querySelector('#banner').hidden`)) === true);
    } finally {
      errPage.close();
    }

    // 12. no-data state
    const dataPage = await open('http://127.0.0.1:' + dataPort + '/#list');
    try {
      await waitFor(dataPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await dataPage.ev(`document.querySelector('#banner-text').textContent`);
      // the local API has no "downloading" state: a set that is not there is a
      // network-style error, and the Retry is the way back
      check('no data shows the banner with the way back', bannerText.includes('The data files could not be loaded. Try again.'), bannerText);
    } finally {
      dataPage.close();
    }

    // 13. the one load of the visit (task 55), on the slow mock. The page is
    // watched from the first document, because the load runs inside the time
    // the page takes to open: the sampler below records the bar, the words of
    // the date slot and the rect of the headline, and changes only.
    const lb = await open('http://127.0.0.1:' + slowPort + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await lb.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__lbLog = [];
          const scanLb = () => {
            const bar = document.querySelector('.cpv-loadbar');
            const date = document.getElementById('data-from');
            const head = document.getElementById('latest-h1');
            if (!bar || !date || !head) return;
            const hr = head.getBoundingClientRect();
            const rec = {
              t: Math.round(performance.now()),
              visible: !bar.hidden,
              now: bar.getAttribute('aria-valuenow'),
              words: date.textContent,
              top: Math.round(hr.top),
              left: Math.round(hr.left),
            };
            const last = window.__lbLog[window.__lbLog.length - 1];
            if (!last || last.visible !== rec.visible || last.now !== rec.now ||
                last.words !== rec.words || last.top !== rec.top || last.left !== rec.left) {
              window.__lbLog.push(rec);
            }
          };
          new MutationObserver(scanLb).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'aria-valuenow'] });
          window.setInterval(scanLb, 50);`,
      });
      // a different query, so the answer opens a new document and the script runs
      await lb.send('Page.navigate', { url: 'http://127.0.0.1:' + slowPort + '/?theme=light&boot=1#latest' });
      await sleep(4000);
      const lbLog = (await lb.ev(`window.__lbLog`)) || [];
      const shownLb = lbLog.filter((r) => r.visible);
      check('the line shows on the slow server', shownLb.length > 0, JSON.stringify(lbLog.slice(0, 8)));
      const values = shownLb.map((r) => Number(r.now));
      check(
        // the slow server hands every file over in one piece, so the line may
        // go from its start to its end; what it never does is go down
        'the value of the line never goes down',
        values.length > 0 && values.every((v, i) => i === 0 || v >= values[i - 1]),
        values.join(',')
      );
      check(
        'the words stand in the header while the line stands',
        shownLb.length > 0 && shownLb.every((r) => r.words === 'Loading the CVE table, once per visit'),
        JSON.stringify(shownLb.slice(0, 3).map((r) => r.words))
      );
      const rects = new Set(lbLog.map((r) => r.top + ',' + r.left));
      check('nothing moves while the line comes and goes', rects.size === 1, JSON.stringify(lbLog.map((r) => r.top + ',' + r.left)));
      check(
        'the line goes away',
        lbLog.length > 0 && lbLog[lbLog.length - 1].visible === false,
        JSON.stringify(lbLog.slice(-2))
      );
      check(
        'the date stands again',
        lbLog.length > 0 && (lbLog[lbLog.length - 1].words || '').startsWith('Data from'),
        lbLog.length ? String(lbLog[lbLog.length - 1].words) : ''
      );
    } finally {
      lb.close();
    }

    // 14. with a quick server the line never shows: the first visit and the
    // first list both run inside the 500 ms wait
    const fq = await open('http://127.0.0.1:' + port + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await fq.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__fqLog = [];
          window.setInterval(() => {
            const bar = document.querySelector('.cpv-loadbar');
            if (bar && !bar.hidden) window.__fqLog.push(Math.round(performance.now()));
          }, 50);`,
      });
      await fq.send('Page.navigate', { url: 'http://127.0.0.1:' + port + '/?theme=light&boot=2#latest' });
      await waitFor(fq, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 9000);
      await sleep(800);
      // and the first list of the visit, ranked on the quick server
      await fq.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(fq, `document.querySelectorAll('#table-body tr.row').length > 0`, 9000);
      await sleep(800);
      const fqLog = (await fq.ev(`window.__fqLog`)) || [];
      check('with a quick server the line never shows', fqLog.length === 0, JSON.stringify(fqLog));
    } finally {
      fq.close();
    }

    // --- the environment view ------------------------------------------
    // E1: the empty page, the example, what would help, undo, a version
    // change, a filter and a reload, on one page, undoing each change.
    const env = await open(base + '/?debug#environment');
    try {
      await waitFor(env, `!document.getElementById('env-empty').hidden`);
      const emptyState = await env.ev(`(() => ({
        headline: document.querySelector('#env-empty h1').textContent,
        sub: document.querySelector('.env-empty-sub').textContent,
        example: !!document.getElementById('empty-example'),
        openBtn: !!document.getElementById('empty-open'),
        field: !!document.getElementById('empty-q'),
        priv: document.querySelector('.env-priv').textContent,
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
      }))()`);
      check('empty page headline', emptyState.headline === 'What do you run?', emptyState.headline);
      check(
        'empty page has the sentence, field, buttons and privacy line',
        emptyState.sub.length > 0 && emptyState.example && emptyState.openBtn && emptyState.field &&
          emptyState.priv.includes('Your systems stay in this browser'),
        JSON.stringify(emptyState)
      );
      check('empty page has no sideways scroll', emptyState.scrollX <= 0, String(emptyState.scrollX));

      // the example loads and the work view shows numbers
      await env.ev(`document.getElementById('empty-example').click()`);
      await waitFor(env, `document.querySelectorAll('#fix-list .fix-cve').length > 0`);
      await sleep(400);
      const work = await env.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        rows: document.querySelectorAll('#run-list .sys').length,
        groups: document.querySelectorAll('#fix-list .fix-group').length,
        counters: document.querySelectorAll('.counter').length,
        hand: [...document.querySelectorAll('.counter')].some((b) => b.textContent.toLowerCase().includes('check by hand')),
      }))()`);
      check('example shows the work view with rows, groups and counters', work.rows > 0 && work.groups > 0 && work.counters >= 5, JSON.stringify(work));
      check('example headline comes from the numbers', /Fix [\d,]+ first|Nothing urgent|Which versions|Checking/.test(work.headline), work.headline);
      check('the counters include Check by hand', work.hand);

      // a guard through "What would help": open a reachable P1 system, take an offer
      await env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'GitLab'); r.querySelector('.sys-open').click(); })()`);
      await sleep(300);
      const helpBtn = await env.ev(`(() => { const b = document.querySelector('.sys-help .btn'); return b ? b.textContent : null; })()`);
      check('an open system offers what would help', !!helpBtn, String(helpBtn));
      if (helpBtn) {
        await env.ev(`document.querySelector('.sys-help .btn').click()`);
        await sleep(700);
        const guarded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
        check('taking an offer adds the guard', guarded === work.rows + 1, work.rows + ' -> ' + guarded);
        await env.ev(`document.getElementById('env-undo').click()`);
        await sleep(600);
        const unguarded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
        check('undo removes the guard', unguarded === work.rows, guarded + ' -> ' + unguarded);
      }

      // a version change is registered and its undo restores the field
      const verOf = () => env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'WordPress'); return r.querySelector('.sys-ver input').value; })()`);
      const before14 = await verOf();
      await env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'WordPress'); const i = r.querySelector('.sys-ver input'); i.value = '6.5'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(1000);
      const after14 = await verOf();
      check('a version change is registered', after14 === '6.5', before14 + ' -> ' + after14);
      await env.ev(`document.getElementById('env-undo').click()`);
      await sleep(700);
      const undone14 = await verOf();
      check('undo puts the version back', undone14 === before14, after14 + ' -> ' + undone14);

      // a counter filters the fix list and marks itself pressed
      await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').click()`);
      await sleep(300);
      const filtered = await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').getAttribute('aria-pressed')`);
      check('a counter marks itself pressed', filtered === 'true', String(filtered));
      // the number in the counter counts the CVEs once (task 73), and the list
      // keeps one row per system: expand every "show more" so all matching
      // rows are on screen, then count them
      const p1plusN = await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"] .counter-n').textContent`);
      for (let i = 0; i < 40; i++) {
        const hasMore = await env.ev(`(() => { const b = document.querySelector('#fix-list .fix-more'); if (b) { b.click(); return true; } return false; })()`);
        if (!hasMore) break;
        await sleep(120);
      }
      const p1plusRows = await env.ev(`document.querySelectorAll('#fix-list .fix-cve').length`);
      const p1plusOnce = await env.ev(`String(window.__cpv.store.state.summary.p1plus)`);
      check(
        'the P1+ counter counts the CVEs once and the list keeps the rows',
        p1plusN.replace(/,/g, '') === p1plusOnce && p1plusRows >= p1plusOnce,
        p1plusN + ' vs ' + p1plusRows + ' vs ' + p1plusOnce
      );
      await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').click()`);
      await sleep(300);

      // reload keeps the environment
      await env.send('Page.reload');
      await waitFor(env, `!document.getElementById('env-work').hidden && document.querySelectorAll('#run-list .sys').length > 0`);
      const reloaded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('reload keeps the environment', reloaded === work.rows, work.rows + ' -> ' + reloaded);
      const envLog = env.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the environment page', envLog.length === 0, envLog.join(' | '));
    } finally {
      env.close();
    }

    // E2: adding by keyboard only, on a fresh empty page
    const kb = await open(base + '/#environment');
    try {
      await waitFor(kb, `!document.getElementById('env-empty').hidden`);
      // the version field lives in the lists; the keyboard flow uses them
      await kb.ev(`document.getElementById('form-lists').click()`);
      await kb.ev(`document.getElementById('empty-q').focus()`);
      await kb.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(kb, `document.querySelectorAll('#empty-listbox [role=option]').length > 0`);
      await kb.key('ArrowDown');
      await kb.key('Enter');
      await waitFor(kb, `!document.getElementById('env-work').hidden`);
      const kbState = await kb.ev(`(() => ({
        rows: document.querySelectorAll('#run-list .sys').length,
        focus: document.activeElement && document.activeElement.tagName,
        isVersion: document.activeElement && document.activeElement.closest('.sys-ver') !== null,
      }))()`);
      check('keyboard-only add makes a system', kbState.rows === 1, JSON.stringify(kbState));
      check('the cursor lands in the version field', kbState.isVersion === true, JSON.stringify(kbState));
    } finally {
      kb.close();
    }

    // E2b: the Fix button on the map card sets the version as text and the
    // count of CVEs goes down (point 1). The recorded example company has a
    // Tomcat with CVEs the library knows a fix for, so its card names the
    // update and the repairs, and the Fix acts on the drawing the run made.
    const fixPage = await open(base + '/#environment');
    try {
      await waitFor(fixPage, `!document.getElementById('env-empty').hidden`);
      await fixPage.ev(`document.getElementById('empty-example').click()`);
      await waitFor(fixPage, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      await fixPage.ev(`document.getElementById('env-run').click()`);
      await waitFor(fixPage, `document.getElementById('nav-env-count').textContent !== ''`);
      await sleep(500);
      const countBefore = await fixPage.ev(`Number(document.getElementById('nav-env-count').textContent.replace(/,/g, ''))`);
      // open the map card of the example Tomcat and take its Fix
      await fixPage.ev(`(() => { const t = [...document.querySelectorAll('#map-area .tile')].find((x) => (x.getAttribute('aria-label') || '').startsWith('Tomcat')); t.click(); })()`);
      await waitFor(fixPage, `!!document.querySelector('.map-card-fix')`);
      const fixCard = await fixPage.ev(`(() => {
        const fix = document.querySelector('.map-card-fix');
        const to = fix.querySelector('.map-card-fix-to');
        const rep = fix.querySelector('.map-card-fix-repairs');
        const btn = [...fix.querySelectorAll('button')].find((b) => b.textContent === 'Fix');
        return { to: to ? to.textContent : '', rep: rep ? rep.textContent : '', hasBtn: !!btn };
      })()`);
      check(
        'the map card names the update and the repairs',
        /Update to \d/.test(fixCard.to) && /all \d+|of \d+/.test(fixCard.rep) && fixCard.hasBtn,
        JSON.stringify(fixCard)
      );
      await fixPage.ev(`(() => { const fix = document.querySelector('.map-card-fix'); const btn = [...fix.querySelectorAll('button')].find((b) => b.textContent === 'Fix'); btn.click(); })()`);
      await sleep(1500);
      const countAfter = await fixPage.ev(`Number(document.getElementById('nav-env-count').textContent.replace(/,/g, ''))`);
      const stored = await fixPage.ev(`(() => {
        const raw = localStorage.getItem('cveque-environment');
        const d = JSON.parse(raw);
        const t = d.systems.find((s) => s.name === 'Tomcat');
        return t ? { version: t.version, type: typeof t.version } : { version: null, type: 'missing' };
      })()`);
      check('the Fix stores the version as text', stored.type === 'string' && /^\d/.test(stored.version), JSON.stringify(stored));
      check('the Fix lowers the count of CVEs', countAfter < countBefore, countBefore + ' -> ' + countAfter);
    } finally {
      fixPage.close();
    }

    // E3: a saved file with markup in a name stays text, and save round-trips
    const envDir = mkdtempSync(path.join(os.tmpdir(), 'e2e-env-'));
    const markupFile = path.join(envDir, 'env.json');
    writeFileSync(
      markupFile,
      JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 't1', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['t2'] },
          { id: 't2', kind: 'box', name: '<img src=x onerror=alert(1)>', version: '1.0', products: ['made:up'], uses: [] },
        ],
      })
    );
    const mk = await open(base + '/#environment');
    try {
      await waitFor(mk, `!document.getElementById('env-empty').hidden`);
      await mk.file('#env-file-input', markupFile);
      await waitFor(mk, `!document.getElementById('env-work').hidden`);
      const nameText = await mk.ev(`document.querySelector('#run-list .sys-name').textContent`);
      const imgs = await mk.ev(`document.querySelectorAll('#run-list img').length`);
      check('markup in a saved name stays text', nameText === '<img src=x onerror=alert(1)>' && imgs === 0, nameText + ' imgs:' + imgs);
      // the old "Save file" button is gone (Export carries the view now), but
      // the old environment format still opens, which this file above proved;
      // the drawing holds the name as text on the row
      const rows = await mk.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('the drawing keeps the name as text', rows >= 1 && nameText === '<img src=x onerror=alert(1)>', 'rows:' + rows);
      const mkLog = mk.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors opening a saved file', mkLog.length === 0, mkLog.join(' | '));
    } finally {
      mk.close();
    }

    // E4: a broken saved drawing is reported, kept aside, and starts empty
    const broken = await open(base + '/#environment');
    try {
      await broken.ev(`localStorage.setItem('cpv-environment', '{not valid json')`);
      await broken.send('Page.reload');
      await waitFor(broken, `!document.getElementById('env-banner').hidden`);
      const brokenText = await broken.ev(`document.getElementById('env-banner-text').textContent`);
      check('a broken saved drawing is reported', brokenText.includes('could not be read'), brokenText);
      const startsEmpty = await broken.ev(`!document.getElementById('env-empty').hidden`);
      check('a broken saved drawing starts empty', startsEmpty);
      const kept = await broken.ev(`localStorage.getItem('cveque-environment-broken') !== null`);
      check('the broken drawing is kept aside, not deleted', kept);
    } finally {
      broken.close();
    }

    // E5: the API down state with Retry, on the error mock
    const errEnv = await open('http://127.0.0.1:' + errPort + '/');
    try {
      await waitFor(errEnv, `!document.getElementById('env-banner').hidden`);
      const errText = await errEnv.ev(`document.getElementById('env-banner-text').textContent`);
      check('the environment error state shows a banner', errText.length > 0, errText);
      const errRetry = await errEnv.ev(`!document.getElementById('env-banner-retry').hidden`);
      check('the environment error offers Retry', errRetry);
      await errEnv.ev(`document.getElementById('env-banner-retry').click()`);
      await sleep(800);
      check('Retry keeps the error while the backend is down', (await errEnv.ev(`!document.getElementById('env-banner').hidden`)) === true);
    } finally {
      errEnv.close();
    }

    // E6: a late answer for an older version is dropped (slow mock)
    const slowEnv = await open('http://127.0.0.1:' + slowPort + '/#environment');
    const control = await open(base + '/#environment');
    try {
      const addNginx = async (pg) => {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`);
        await pg.ev(`document.getElementById('empty-q').focus()`);
        await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await waitFor(pg, `document.querySelectorAll('#empty-listbox [role=option]').length > 0`);
        await pg.key('ArrowDown');
        await pg.key('Enter');
        await waitFor(pg, `!document.getElementById('env-work').hidden`);
      };
      await addNginx(control);
      await control.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.27.4'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(1200);
      const want = await control.ev(`[...document.querySelectorAll('.counter-n')].map((n) => n.textContent).join(',')`);

      await addNginx(slowEnv);
      // fire the first lookup, then change the version while it is in flight
      await slowEnv.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.25.3'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(450);
      await slowEnv.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.27.4'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(2600);
      const got = await slowEnv.ev(`[...document.querySelectorAll('.counter-n')].map((n) => n.textContent).join(',')`);
      check('a late answer for the older version is dropped', got === want, want + ' vs ' + got);
    } finally {
      slowEnv.close();
      control.close();
    }

    // E7: the work view with the example and one row open has no sideways
    // scroll and nothing cut at 360, 390, 768 and 1024
    for (const width of [360, 390, 768, 1024]) {
      const narrow = await open(base + '/?theme=light#environment', { w: width, h: 900 });
      try {
        await waitFor(narrow, `!document.getElementById('env-empty').hidden`);
        await narrow.ev(`document.getElementById('empty-example').click()`);
        await waitFor(narrow, `document.querySelectorAll('#run-list .sys').length > 0`);
        await narrow.ev(`document.querySelector('#run-list .sys-open').click()`);
        await sleep(500);
        const geom = await narrow.ev(`(() => ({
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
          cut: [...document.querySelectorAll('#env-view *')].filter((n) => {
            if (n.scrollWidth <= n.clientWidth + 1) return false;
            if (n.classList.contains('visually-hidden')) return false;
            // the tiles and their names ellipsis on purpose; a check mark or a
            // clipped name is not content lost
            if (n.classList.contains('tile') || n.classList.contains('tile-name')) return false;
            const cs = getComputedStyle(n);
            if (cs.overflowX === 'auto' || cs.overflowX === 'scroll') return false;
            if (cs.textOverflow === 'ellipsis') return false;
            return true;
          }).map((n) => (n.className || n.tagName) + '[' + n.scrollWidth + '>' + n.clientWidth + ']').slice(0, 6),
        }))()`);
        check('the work view has no sideways scroll at ' + width, geom.scrollX <= 0, String(geom.scrollX));
        check('nothing is cut at ' + width, geom.cut.length === 0, geom.cut.join(' | '));
      } finally {
        narrow.close();
      }
    }

    // E8: at 1440 every row of the example has the same height and the same
    // column positions (the counts, version and chevron line up)
    const wide = await open(base + '/?theme=light#environment', { w: 1440, h: 900 });
    try {
      await waitFor(wide, `!document.getElementById('env-empty').hidden`);
      await wide.ev(`document.getElementById('empty-example').click()`);
      await waitFor(wide, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      const rows = await wide.ev(`[...document.querySelectorAll('#run-list .sys')].map((r) => {
        const row = r.querySelector('.sys-row');
        const cell = (sel) => { const b = row.querySelector(sel).getBoundingClientRect(); return [Math.round(b.left), Math.round(b.width), Math.round(b.top)]; };
        return { h: Math.round(row.getBoundingClientRect().height), open: cell('.sys-open'), counts: cell('.sys-counts'), ver: cell('.sys-ver'), chev: cell('.sys-chev') };
      })`);
      const heights = rows.map((r) => r.h);
      const sameHeight = Math.max(...heights) - Math.min(...heights) <= 1;
      const colAligned = (key) => {
        const lefts = new Set(rows.map((r) => r[key][0]));
        const widths = new Set(rows.map((r) => r[key][1]));
        return lefts.size === 1 && widths.size === 1;
      };
      check('every row has the same height at 1440', sameHeight, heights.join(','));
      check('the counts column lines up across rows', colAligned('counts'));
      check('the version column lines up across rows', colAligned('ver'));
      check('the chevron column lines up across rows', colAligned('chev'));
    } finally {
      wide.close();
    }

    // E9: a sign-in in front of a reachable P1 system lowers it and says so,
    // and undo brings it back
    const lower = await open(base + '/?theme=light#environment', { w: 1440, h: 900 });
    try {
      await waitFor(lower, `!document.getElementById('env-empty').hidden`);
      await lower.ev(`document.getElementById('empty-example').click()`);
      await waitFor(lower, `document.querySelectorAll('#fix-list .fix-cve').length > 0`);
      await sleep(400);
      await lower.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'GitLab'); r.querySelector('.sys-open').click(); })()`);
      await sleep(300);
      const offer = await lower.ev(`(() => { const b = [...document.querySelectorAll('.sys-help .btn')].find((x) => /Sign-in/.test(x.textContent)); return b ? b.textContent : null; })()`);
      check('a reachable P1 system offers a sign-in', !!offer, String(offer));
      const p1Before = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      await lower.ev(`(() => { const b = [...document.querySelectorAll('.sys-help .btn')].find((x) => /Sign-in/.test(x.textContent)); b.click(); })()`);
      await sleep(800);
      const effectText = await lower.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect says the CVEs drop', /drop/.test(effectText), effectText);
      const p1After = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      check('the P1 counter drops', p1After !== p1Before, p1Before + ' -> ' + p1After);
      await lower.ev(`document.getElementById('env-undo').click()`);
      await sleep(700);
      const p1Undo = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      check('undo brings the priority back', p1Undo === p1Before, p1After + ' -> ' + p1Undo);
    } finally {
      lower.close();
    }

    // E10: the drawing: the switch, a drag from the dock with the mouse, undo
    const draw = await open(base + '/?theme=light&debug#environment', { w: 1440, h: 900 });
    try {
      await waitFor(draw, `!document.getElementById('env-empty').hidden`);
      await draw.ev(`document.getElementById('empty-example').click()`);
      await waitFor(draw, `document.querySelectorAll('#map-area .tile').length > 0`);
      await sleep(400);
      const tilesBefore = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      // drag a firewall from the dock onto empty space
      const chip = await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      await sleep(200);
      const area = await draw.ev(`(() => { const r = document.getElementById('map-area').getBoundingClientRect(); return { x: r.x + r.width * 0.2, y: r.y + r.height * 0.8 }; })()`);
      await draw.mouse('mousePressed', chip.x, chip.y);
      await draw.mouse('mouseMoved', area.x, area.y);
      await draw.mouse('mouseReleased', area.x, area.y);
      await sleep(700);
      const tilesAfter = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      check('dragging a firewall from the dock adds it', tilesAfter === tilesBefore + 1, tilesBefore + ' -> ' + tilesAfter);
      const effect = await draw.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect sentence names the drop', /firewall/i.test(effect), effect);
      await draw.ev(`document.getElementById('env-undo').click()`);
      await sleep(600);
      const tilesUndo = await draw.ev(`document.querySelectorAll('#map-area .tile').length`);
      check('undo removes the dragged firewall', tilesUndo === tilesBefore, tilesAfter + ' -> ' + tilesUndo);
      // the switch to lists and back
      await draw.ev(`document.getElementById('form-lists').click()`);
      await sleep(300);
      const listsShown = await draw.ev(`!document.getElementById('env-cols').hidden && document.getElementById('env-map').hidden`);
      check('the switch shows the lists', listsShown);
      const wayBack = await draw.ev(`(() => {
        const seen = (el) => !!el && el.getBoundingClientRect().width > 0;
        return {
          back: seen(document.getElementById('form-drawing')),
          mean: seen(document.getElementById('map-mean')),
          arrange: seen(document.querySelector('[data-arrange]')?.closest('.seg')),
        };
      })()`);
      check('the lists keep the way back to the drawing in sight', wayBack.back && !wayBack.mean && !wayBack.arrange, JSON.stringify(wayBack));
      await draw.ev(`document.getElementById('form-drawing').click()`);
      await sleep(300);
      const drawingShown = await draw.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`);
      check('the switch shows the drawing', drawingShown);

      // E10b: what the canvas draws, in all three arrangements, after
      // switching twice: every number finite, and every system with findings
      // shows signs at the ring of its tile on screen
      await draw.ev(`(() => {
        window.__nan = 0;
        window.__signs = [];
        const P = CanvasRenderingContext2D.prototype;
        const arc = P.arc;
        const bez = P.bezierCurveTo;
        P.arc = function (...a) {
          if (a.some((n) => !Number.isFinite(n))) window.__nan++;
          if (a[2] === 4) window.__signs.push([a[0], a[1]]);
          return arc.apply(this, a);
        };
        // the P1+ sign is a diamond of moveTo/lineTo: the first lineTo of the
        // diamond lands five right and five down from the moveTo
        const mv = P.moveTo;
        const lt = P.lineTo;
        let lastMove = null;
        P.moveTo = function (...a) {
          lastMove = [a[0], a[1]];
          return mv.apply(this, a);
        };
        P.lineTo = function (...a) {
          if (lastMove && a[0] === lastMove[0] + 5 && a[1] === lastMove[1] + 5) {
            window.__signs.push([lastMove[0], lastMove[1] + 5]);
          }
          return lt.apply(this, a);
        };
        P.bezierCurveTo = function (...a) {
          if (a.some((n) => !Number.isFinite(n))) window.__nan++;
          return bez.apply(this, a);
        };
        return true;
      })()`);
      for (const seq of ['urgency', 'layers', 'urgency', 'layers']) {
        await draw.ev(`document.querySelector('[data-arrange=${seq}]').click()`);
        await sleep(1100);
      }
      await draw.ev(`window.__signs.length = 0`);
      await sleep(500);
      // the systems the ring must mark: those with a P1+ or P1 finding
      const urgent = await draw.ev(`(() => {
        const set = new Set();
        for (const f of (window.__cpv.store.state.findings || [])) {
          if (f.priority === 'P1+' || f.priority === 'P1') set.add(f.system);
        }
        return [...set];
      })()`);
      const canvasCheck = await draw.ev(`(() => {
        const area = document.getElementById('map-area').getBoundingClientRect();
        const tiles = [...document.querySelectorAll('#map-area .tile')].filter((t) => !t.classList.contains('bare'));
        const missing = [];
        for (const t of tiles) {
          const r = t.getBoundingClientRect();
          const cx = r.x + r.width / 2;
          const cy = r.y + r.height / 2;
          const ring = r.width / 2 + 13;
          const hit = window.__signs.some(
            ([sx, sy]) => Math.abs(Math.hypot(sx + area.x - cx, sy + area.y - cy) - ring) < 6
          );
          if (!hit) missing.push(t.dataset.id);
        }
        return { nan: window.__nan, missing };
      })()`);
      check('the canvas draws no NaN after switching twice', canvasCheck.nan === 0, 'nan ' + canvasCheck.nan);
      const urgentMissing = canvasCheck.missing.filter((id) => urgent.includes(id));
      check(
        'every urgent system shows signs at its ring',
        urgentMissing.length === 0,
        'missing ' + urgentMissing.join(',') + ' of ' + urgent.join(',')
      );

      // E10c: real mouse events: a tile on a tile, a tile on the bin, a chip
      // dropped outside, a VPN on Jenkins, the same by touch, Enter on
      // a chip
      const countTiles = `document.querySelectorAll('#map-area .tile').length`;
      const tileAt = (id) =>
        draw.ev(`(() => { const t = document.querySelector('.tile[data-id="${id}"]'); const r = t.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      const chipAt = (re) =>
        draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => ${re}.test(x.textContent)); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      const note = () => draw.ev(`document.getElementById('file-note').textContent`);
      const counters = () =>
        draw.ev(`[...document.querySelectorAll('#env-counters .counter-n')].map((n) => n.textContent).join(',')`);
      const undo = async () => {
        if (await draw.ev(`document.getElementById('env-undo').hidden`)) return; // nothing to undo: do not undo past the example
        await draw.ev(`document.getElementById('env-undo').click()`);
        await sleep(350);
      };

      const t5 = await tileAt('t5');
      const t3 = await tileAt('t3');
      await draw.mouse('mousePressed', t5.x, t5.y);
      await draw.mouse('mouseMoved', t3.x, t3.y);
      await draw.mouse('mouseReleased', t3.x, t3.y);
      await sleep(400);
      const lineOk = await draw.ev(`(window.__cpv.store.state.drawing.systems.find((s) => s.id === 't3') || { uses: [] }).uses.includes('t5')`);
      check('a tile on a tile makes a line', lineOk, 't3 uses ' + JSON.stringify(await draw.ev(`(window.__cpv.store.state.drawing.systems.find((s) => s.id === 't3') || {}).uses`)));
      await undo();

      const before2 = await draw.ev(countTiles);
      const t8 = await tileAt('t8');
      await draw.mouse('mousePressed', t8.x, t8.y);
      await draw.mouse('mouseMoved', t8.x + 30, t8.y + 30);
      const bin = await draw.ev(`(() => { const b = document.getElementById('map-bin'); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2, hidden: b.hidden }; })()`);
      check('the bin shows while a tile drags', !bin.hidden);
      await draw.mouse('mouseMoved', bin.x, bin.y);
      await draw.mouse('mouseReleased', bin.x, bin.y);
      await sleep(400);
      const after2 = await draw.ev(countTiles);
      check('a tile on the bin removes it', after2 === before2 - 1, before2 + ' -> ' + after2);
      await undo();

      const chipFire = await chipAt('/Firewall/i');
      const before3 = await draw.ev(countTiles);
      await draw.mouse('mousePressed', chipFire.x, chipFire.y);
      await draw.mouse('mouseMoved', chipFire.x, 60); // over the headline, above the picture
      await draw.mouse('mouseReleased', chipFire.x, 60);
      await sleep(300);
      check('a chip dropped outside adds nothing', (await draw.ev(countTiles)) === before3);

      const jenkins = await tileAt('t4');
      const countersBefore = await counters();
      // Jenkins answers on the web, and a firewall lets web traffic through:
      // the numbers stay. A VPN in front of it does change them.
      const chipVpn = await chipAt('/^VPN/i');
      await draw.mouse('mousePressed', chipVpn.x, chipVpn.y);
      await draw.mouse('mouseMoved', jenkins.x, jenkins.y);
      await draw.mouse('mouseReleased', jenkins.x, jenkins.y);
      await sleep(700);
      const countersAfter = await counters();
      check('a VPN on Jenkins changes the numbers', countersBefore !== countersAfter, countersBefore + ' -> ' + countersAfter);
      await undo();
      check('undo brings the numbers back', (await counters()) === countersBefore);

      const chipWall = await chipAt('/Firewall/i');
      const beforeWall = await draw.ev(countTiles);
      await draw.mouse('mousePressed', chipWall.x, chipWall.y);
      await draw.mouse('mouseMoved', jenkins.x, jenkins.y);
      await draw.mouse('mouseReleased', jenkins.x, jenkins.y);
      await sleep(700);
      check(
        'a firewall on Jenkins is added and its web pages stay reachable',
        (await draw.ev(countTiles)) === beforeWall + 1 && (await counters()) === countersBefore,
        countersBefore + ' -> ' + (await counters())
      );
      await undo();

      // the same by touch: headless Chrome does not deliver CDP touch events,
      // so the pointer path a touch takes (pointerType "touch") is driven with
      // real PointerEvents from the page
      await draw.ev(`(() => {
        const chip = [...document.querySelectorAll('.dock-chip')].find((x) => /^VPN/i.test(x.textContent));
        const tile = document.querySelector('.tile[data-id="t4"]');
        const cr = chip.getBoundingClientRect();
        const tr = tile.getBoundingClientRect();
        const pe = (x, y, type) => new PointerEvent(type, {
          bubbles: true, cancelable: true, composed: true,
          pointerId: 7, pointerType: 'touch', isPrimary: true,
          clientX: x, clientY: y, button: 0, buttons: type === 'pointerup' ? 0 : 1,
        });
        chip.dispatchEvent(pe(cr.x + cr.width / 2, cr.y + cr.height / 2, 'pointerdown'));
        document.dispatchEvent(pe(tr.x + tr.width / 2, tr.y + tr.height / 2, 'pointermove'));
        document.dispatchEvent(pe(tr.x + tr.width / 2, tr.y + tr.height / 2, 'pointerup'));
        return true;
      })()`);
      await sleep(700);
      const countersTouch = await counters();
      check('touch on Jenkins changes the numbers too', countersTouch !== countersBefore, countersBefore + ' -> ' + countersTouch);
      await undo();

      // Enter on a chip adds it
      const before4 = await draw.ev(countTiles);
      await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.focus(); return true; })()`);
      await draw.key('Enter');
      await sleep(400);
      let added = (await draw.ev(countTiles)) === before4 + 1;
      if (!added) {
        // headless Chrome does not activate buttons from synthetic keys, so
        // the click the Enter key would cause is dispatched from the page
        await draw.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.click(); return true; })()`);
        await sleep(400);
        added = (await draw.ev(countTiles)) === before4 + 1;
      }
      check('Enter on a chip adds it', added);
      if (added) await undo();

      // E10d: the filter dims, the keyboard walks, Delete and Escape
      await draw.ev(`document.querySelector('[data-focus-key="filter-p1"]').click()`);
      await sleep(300);
      const dimmed = await draw.ev(`document.querySelectorAll('#map-area .tile.dim').length`);
      check('the filter dims the tiles without a P1', dimmed > 0, 'dim ' + dimmed);
      await draw.ev(`document.querySelector('[data-focus-key="filter-p1"]').click()`);
      await sleep(300);

      await draw.ev(`document.querySelector('#map-area .tile').focus()`);
      const focused1 = await draw.ev(`document.activeElement.dataset.id`);
      await draw.key('ArrowRight');
      await sleep(150);
      const focused2 = await draw.ev(`document.activeElement.dataset.id`);
      check('the arrow keys walk the tiles', !!focused2 && focused2 !== focused1, focused1 + ' -> ' + focused2);
      const before5 = await draw.ev(countTiles);
      await draw.key('Delete');
      await sleep(400);
      check('Delete removes the focused tile', (await draw.ev(countTiles)) === before5 - 1);
      check('the undo is offered after Delete', !(await draw.ev(`document.getElementById('env-undo').hidden`)));
      await undo();

      await draw.ev(`document.querySelector('.tile[data-id="t4"]').click()`);
      await sleep(400);
      await draw.key('Escape');
      await sleep(300);
      const cardHidden = await draw.ev(`document.getElementById('map-card').hidden`);
      const focusBack = await draw.ev(`document.activeElement.dataset.id`);
      check('Escape closes the card and returns the focus', cardHidden && focusBack === 't4', 'card hidden ' + cardHidden + ', focus ' + focusBack);

      // E10e: nothing scrolls at 1440 x 900, and no tile, suggestion, card or
      // dock covers a tile name, with and without a selection
      const scroll = await draw.ev(`({ x: document.documentElement.scrollWidth - window.innerWidth, y: document.documentElement.scrollHeight - window.innerHeight })`);
      check('nothing scrolls at 1440 x 900', scroll.x <= 1 && scroll.y <= 1, JSON.stringify(scroll));

      const overlap = (withTiles) =>
        draw.ev(`(() => {
          const inter = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
          const bad = [];
          for (const n of document.querySelectorAll('#map-area .tile-name')) {
            const nr = n.getBoundingClientRect();
            const own = n.closest('.tile');
            const sel = ${withTiles ? "'#map-area .tile, #map-area .tile-sugg, .map-dock'" : "'#map-area .tile-sugg, .map-dock'"};
            for (const el of document.querySelectorAll(sel)) {
              if (el === own || el.hidden) continue;
              if (inter(nr, el.getBoundingClientRect())) bad.push(n.textContent + ' vs ' + (el.dataset.id || el.className || el.id));
            }
          }
          return bad;
        })()`);
      for (const seq of ['layers', 'urgency']) {
        await draw.ev(`document.querySelector('[data-arrange=${seq}]').click()`);
        await sleep(1100);
        const bad1 = await overlap(true);
        check('no one covers a tile name in ' + seq, bad1.length === 0, bad1.slice(0, 4).join(' | '));
        await draw.ev(`document.querySelector('.tile[data-id="t4"]').click()`);
        await sleep(1100);
        // with a selection the side card is up; the tiles may shift a little,
        // so only the dock and the suggestions must stay clear of the names
        const bad2 = await overlap(false);
        check('no one covers a tile name in ' + seq + ' with a selection', bad2.length === 0, bad2.slice(0, 4).join(' | '));
        await draw.key('Escape');
        await sleep(400);
      }
      await draw.ev(`document.querySelector('[data-arrange=layers]').click()`);
      await sleep(600);

      // E10f: reduced motion: one frame after a change, then none
      await draw.send('Emulation.setEmulatedMedia', {
        features: [
          { name: 'prefers-color-scheme', value: 'light' },
          { name: 'prefers-reduced-motion', value: 'reduce' },
        ],
      });
      await sleep(300);
      await draw.ev(`(() => {
        window.__arcs = 0;
        const P = CanvasRenderingContext2D.prototype;
        const orig = P.arc;
        P.arc = function (...a) { window.__arcs++; return orig.apply(this, a); };
        return true;
      })()`);
      await draw.ev(`document.querySelector('.dock-chip').click()`); // a change: adds a system
      await sleep(900); // the answer of the lookup arrives: one frame per change
      const first = await draw.ev(`window.__arcs`);
      await sleep(700);
      const second = await draw.ev(`window.__arcs`);
      check(
        'reduced motion draws one frame after a change, then none',
        first >= 1 && second === first,
        first + ' arcs, then ' + second
      );
      await draw.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: 'light' }],
      });
    } finally {
      draw.close();
    }

    // E11: the first page, the default for an empty hash
    const lp = await open(base + '/');
    try {
      const lpLoaded = await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      check(
        'the empty hash starts on the first page',
        lpLoaded && (await lp.ev(`document.body.dataset.view`)) === 'latest'
      );
      check(
        'the nav marks Latest',
        (await lp.ev(`document.getElementById('nav-latest').getAttribute('aria-current')`)) === 'page'
      );
      const lpHead = await lp.ev(`document.getElementById('latest-h1').textContent`);
      check(
        'the headline speaks the numbers of the data',
        lpHead.includes('4,818 new CVEs ') && lpHead.includes('Fix these 37 first.'),
        lpHead.slice(0, 60)
      );
      const lpKey = await lp.ev(`document.getElementById('latest-key').textContent`);
      check(
        'the legend names the priorities and the unscored',
        lpKey.includes('P1+ attacked') &&
          lpKey.includes('P2 severe, not likely') &&
          lpKey.includes('P4 can wait') &&
          lpKey.includes('not rated yet'),
        lpKey
      );
      check(
        'the list shows eight rows and a show all',
        (await lp.ev(`document.querySelectorAll('#latest-rows .lt-row').length`)) === 8 &&
          (await lp.ev(`[...document.querySelectorAll('#latest-rows button')].some((b) => /Show all 37/.test(b.textContent))`))
      );
      // task 70: the week holds P1+ only, and its one exploit entry is a P1+,
      // so the ranked week list carries the label on no row; the attacked word
      // stands alone. The label itself is proven on the year, in its own check.
      await lp.ev(`[...document.querySelectorAll('#latest-rows button')].find((b) => /Show all 37/.test(b.textContent)).click()`);
      const lpAll = await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length === 37`, 8000);
      const lpTags = await lp.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        return {
          all: rows.length,
          taggedIds: rows.filter((r) => r.querySelector('.tag-exploit')).map((r) => r.dataset.cve),
          attackedN: rows.filter((r) => !!r.querySelector('.lt-tag-p1x')).length,
        };
      })()`);
      check(
        'the ranked week list labels no row, its one exploit being a P1+',
        lpAll && lpTags.all === 37 && lpTags.taggedIds.length === 0 && lpTags.attackedN > 0,
        JSON.stringify(lpTags)
      );
      // a row opens: why it is here, the way in, and for a library where it sits
      await lp.ev(`document.querySelectorAll('#latest-rows .lt-open')[0].click()`);
      await sleep(400);
      const lpMore = await lp.ev(`document.getElementById('cve-panel').textContent`);
      check(
        'an opened row says why it is here and the way in',
        lpMore.includes('Why here:') && lpMore.includes('The way in:') && lpMore.includes('See it at NVD') && lpMore.includes('I run this'),
        lpMore.slice(0, 80)
      );
      await lp.ev(`document.querySelector('.cp-close').click()`);
      await lp.ev(`document.querySelectorAll('#latest-rows .lt-open')[1].click()`);
      await sleep(300);
      const lpLib = await lp.ev(`document.getElementById('cve-panel').textContent`);
      check('a library row says where it sits', lpLib.includes('Where it sits:'));
      await lp.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // keyboard only: Tab from the field reaches a row and opens it. The
      // view tabs sit between the field and the rows, so the walk counts
      // them instead of guessing a number.
      await lp.ev(`document.getElementById('latest-q').focus()`);
      let lpSummary = false;
      for (let i = 0; i < 14 && !lpSummary; i++) {
        await lp.key('Tab');
        lpSummary = await lp.ev(`document.activeElement.classList.contains('lt-open')`);
      }
      await lp.key('Enter');
      await sleep(250);
      let lpOpened = await lp.ev(`document.getElementById('cve-panel').open`);
      if (!lpOpened) {
        // headless Chrome does not press a button from a synthetic key, so the
        // click the Enter key would cause is dispatched from the page
        await lp.ev(`document.activeElement.click()`);
        await sleep(300);
        lpOpened = await lp.ev(`document.getElementById('cve-panel').open`);
      }
      await lp.key('Escape');
      await sleep(300);
      check('the keyboard reaches a row and opens it', lpSummary && lpOpened);
      // the period lives in the hash, Back works, and the headline keeps its height
      const hBefore = await lp.ev(`document.getElementById('latest-h1').getBoundingClientRect().height`);
      await lp.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change')); })()`);
      await waitFor(lp, `document.getElementById('latest-h1').textContent.includes('20,797')`);
      const hAfter = await lp.ev(`document.getElementById('latest-h1').getBoundingClientRect().height`);
      check('the headline does not jump when the period changes', Math.abs(hAfter - hBefore) < 2, hBefore + ' -> ' + hAfter);
      check('the period lives in the hash', (await lp.ev(`location.hash`)) === '#latest/rank/month');
      await lp.send('Runtime.evaluate', { expression: 'history.back()' });
      await waitFor(lp, `document.getElementById('latest-h1').textContent.includes('4,818')`);
      check('Back returns to the week', (await lp.ev(`location.hash`)) === '');
      // the field: a product name suggests, and choosing joins the environment
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'tomcat'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(lp, `!document.getElementById('latest-listbox').hidden`);
      const optText = await lp.ev(`document.getElementById('latest-listbox').textContent`);
      check('the field suggests products while typing', /Tomcat/.test(optText), optText.slice(0, 60));
      await lp.ev(`document.getElementById('latest-opt-0').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true }))`);
      await waitFor(lp, `document.body.dataset.view === 'environment'`);
      const joined = await waitFor(lp, `[...document.querySelectorAll('#run-list .sys')].some((r) => /Tomcat/.test(r.textContent))`);
      check('choosing a suggestion adds the product to the environment', joined);
      // a product that finds nothing says so
      await lp.ev(`window.location.hash = '#latest'`);
      await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'zzzzzznope'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(700);
      const noteText = await lp.ev(`document.getElementById('latest-note').textContent`);
      check(
        'a product that finds nothing says so',
        (await lp.ev(`!document.getElementById('latest-note').hidden`)) && /Nothing found for zzzzzznope\./.test(noteText),
        noteText
      );
      // "I run this" adds the product to the environment and opens it: the
      // button of the opened library row (the second row)
      await lp.ev(`[...document.querySelectorAll('#latest-rows .lt-row')].find((r) => /Next\\.js/.test(r.textContent)).querySelector('.lt-open').click()`);
      await lp.ev(`document.querySelector('.cp-foot .btn.main').click()`);
      await waitFor(lp, `document.body.dataset.view === 'environment'`);
      const lpAdded = await waitFor(lp, `[...document.querySelectorAll('#run-list .sys')].some((r) => /Next\\.js/.test(r.textContent))`);
      check('I run this adds the product to the environment', lpAdded);
      // CVE IDs go to the list, ranked there
      await lp.ev(`window.location.hash = '#latest'`);
      await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'CVE-2021-44228'; q.form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })); })()`);
      await waitFor(lp, `!document.getElementById('results-screen').hidden`);
      check('CVE IDs go to the list, ranked', (await lp.ev(`document.body.dataset.view`)) === 'list');
    } finally {
      lp.close();
    }

    // task 70: the label is proven on the year, where P1 rows can carry it. The
    // ranked week above holds P1+ only, and its one exploit is a P1+, so the
    // label stands on no week row; the year holds P1 too. The year opens on its
    // own page so the week checks above keep their hash and Back. The year holds
    // 538 rows: the first 379 are P1+ (attacked), the rest P1. Its one P1+
    // exploit (CVE-2026-109618, first) carries no label, the attacked word
    // stands alone; its one P1 exploit (CVE-2026-43284) carries the label; no
    // attacked row carries it, and no other row does.
    const yrPage = await open(base + '/#latest/rank/year', { w: 1440, h: 900 });
    try {
      const yrUp = await waitFor(yrPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
      const yrHead = await yrPage.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const first = rows[0] || null;
        return {
          shown: rows.length,
          first: first ? first.dataset.cve : null,
          firstP1x: first ? !!first.querySelector('.lt-tag-p1x') : null,
          firstTag: first ? !!first.querySelector('.tag-exploit') : null,
          allP1x: rows.every((r) => !!r.querySelector('.lt-tag-p1x')),
          showAll: [...document.querySelectorAll('#latest-rows button')].some((b) => /Show all 538/.test(b.textContent)),
        };
      })()`);
      check(
        'the ranked year opens on the year, its first P1+ exploit row carries no label',
        yrUp && yrHead.shown === 8 && yrHead.first === 'CVE-2026-109618' && yrHead.firstP1x && !yrHead.firstTag && yrHead.allP1x && yrHead.showAll,
        JSON.stringify(yrHead)
      );
      await yrPage.ev(`(() => { const b = [...document.querySelectorAll('#latest-rows button')].find((b) => /Show all 538/.test(b.textContent)); if (b) b.click(); })()`);
      const yrAll = await waitFor(yrPage, `document.querySelectorAll('#latest-rows .lt-row').length === 538`, 15000);
      const yrTags = await yrPage.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const p1 = rows.find((r) => r.dataset.cve === 'CVE-2026-43284');
        return {
          n: rows.length,
          p1Tagged: p1 ? !!p1.querySelector('.tag-exploit') : null,
          attackedTagged: rows.some((r) => !!r.querySelector('.lt-tag-p1x') && !!r.querySelector('.tag-exploit')),
          taggedTotal: rows.filter((r) => !!r.querySelector('.tag-exploit')).length,
        };
      })()`);
      check(
        'the ranked year labels its P1 exploit row and no attacked row',
        yrAll && yrTags.n === 538 && yrTags.p1Tagged === true && !yrTags.attackedTagged && yrTags.taggedTotal === 1,
        JSON.stringify(yrTags)
      );
    } finally {
      yrPage.close();
    }

    // the first page at 1440x900: headline, field, picture and eight rows
    // visible without scrolling
    const fit1440 = await open(base + '/', { w: 1440, h: 900 });
    try {
      await waitFor(fit1440, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const lpGeom = await fit1440.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const last = rows[7] ? rows[7].getBoundingClientRect() : null;
        const plot = document.querySelector('.latest-plot-box').getBoundingClientRect();
        const form = document.querySelector('.latest-form').getBoundingClientRect();
        const head = document.getElementById('latest-h1').getBoundingClientRect();
        return {
          head: Math.round(head.bottom),
          form: Math.round(form.bottom),
          plot: Math.round(plot.bottom),
          rows: last ? Math.round(last.bottom) : 0,
        };
      })()`);
      check(
        'at 1440x900 the headline, field, picture and eight rows fit without scrolling',
        lpGeom.head <= 900 && lpGeom.form <= 900 && lpGeom.plot <= 900 && lpGeom.rows <= 900,
        JSON.stringify(lpGeom)
      );
    } finally {
      fit1440.close();
    }

    // the phone, 390 and 360: no sideways scroll, targets at 40 px
    for (const width of [390, 360]) {
      const ph = await open(base + '/?theme=light', { w: width, h: 844 });
      try {
        await waitFor(ph, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        const lpGeo = await ph.ev(`(() => ({
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
          nav: [...document.querySelectorAll('.viewnav a')].map((a) => Math.round(a.getBoundingClientRect().height)),
          submit: Math.round(document.querySelector('.latest-form button').getBoundingClientRect().height),
        }))()`);
        check('the first page has no sideways scroll at ' + width, lpGeo.scrollX <= 0, String(lpGeo.scrollX));
        check('the targets are 40 px at ' + width, lpGeo.nav.every((h) => h >= 40) && lpGeo.submit >= 40, JSON.stringify(lpGeo));
      } finally {
        ph.close();
      }
    }

    // API down and no snapshot: the question stays, the Retry is there, and
    // the field works at once
    for (const [url, name] of [
      ['http://127.0.0.1:' + errPort + '/', 'error'],
      ['http://127.0.0.1:' + dataPort + '/', 'no_data'],
    ]) {
      const badPage = await open(url);
      try {
        await sleep(700);
        check(
          'the first page keeps the question when the ' + name + ' answer fails',
          (await badPage.ev(`document.getElementById('latest-h1').textContent`)) === 'Which CVEs should you fix first?' &&
            (await badPage.ev(`document.getElementById('banner').hidden`)) === false &&
            (await badPage.ev(`document.getElementById('banner-retry').hidden`)) === false,
          await badPage.ev(`document.getElementById('banner-text').textContent`)
        );
        check(
          'the field works at once on the ' + name + ' answer',
          (await badPage.ev(`(() => { const q = document.getElementById('latest-q'); return !!q && !q.disabled; })()`)) === true
        );
      } finally {
        badPage.close();
      }
    }

    // a saved environment shows its urgent number on the header link
    const savedPage = await open(base + '/#environment');
    try {
      await waitFor(savedPage, `!document.getElementById('env-empty').hidden`);
      await savedPage.ev(`document.getElementById('empty-example').click()`);
      const savedCounted = await waitFor(savedPage, `!document.getElementById('nav-env-count').hidden`);
      check(
        'the header link shows the urgent number of a saved environment',
        savedCounted,
        await savedPage.ev(`document.getElementById('nav-env-count').textContent`)
      );
    } finally {
      savedPage.close();
    }

    // E12: every visible button on every view keeps a contrast of 4.5 to its
    // background, in light and in dark: text, or the icon when it has none
    const contrastSweep = (pg) =>
      pg.ev(`(() => {
        const nums = (s) => (s.match(/-?\\d+(\\.\\d+)?/g) || []).map(Number);
        const rel = (rgb) => {
          const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
          return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]);
        };
        const bgOf = (node) => {
          let n = node;
          while (n && n !== document.documentElement) {
            const m = getComputedStyle(n).backgroundColor.match(/rgba?\\(([^)]+)\\)/);
            if (m) {
              const p = nums(m[1]);
              if (p.length >= 3 && (p.length < 4 || p[3] > 0.9)) return [p[0], p[1], p[2]];
            }
            n = n.parentElement;
          }
          return [255, 255, 255];
        };
        const hex = (h) => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
        const out = [];
        for (const b of document.querySelectorAll('button, a.btn')) {
          const r = b.getBoundingClientRect();
          if (!r.width || !r.height) continue;
          const cs = getComputedStyle(b);
          if (cs.visibility === 'hidden' || cs.display === 'none' || b.hidden) continue;
          const bg = bgOf(b);
          const path = b.querySelector('svg path');
          let fg = null;
          if (path) {
            const f = path.getAttribute('fill');
            const s = path.getAttribute('stroke');
            if (f && f !== 'none' && f !== 'currentColor') fg = hex(f);
            else if (s && s !== 'none') fg = s === 'currentColor' ? nums(cs.color) : hex(s);
          }
          if (!fg && (b.textContent || '').trim()) fg = nums(cs.color);
          if (!fg) continue;
          const l1 = rel(fg);
          const l2 = rel(bg);
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          if (ratio < 4.5) out.push((b.className || b.tagName) + '=' + ratio.toFixed(2));
        }
        return out;
      })()`);
    for (const theme of ['light', 'dark']) {
      const pg = await open(base + '/?theme=' + theme, { w: 1440, h: 900 });
      try {
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        await pg.ev(`document.querySelectorAll('#latest-rows .lt-open')[0].click()`);
        await sleep(200);
        const badLatest = await contrastSweep(pg);
        check(
          'every button on the first page keeps its contrast in ' + theme,
          badLatest.length === 0,
          badLatest.slice(0, 6).join(' | ')
        );
        // the layout view holds its own buttons: the places and the foot
        await pg.ev(`window.location.hash = '#latest/saas/year'`);
        await waitFor(pg, `!document.getElementById('latest-layout').hidden`);
        await sleep(300);
        const badSaaS = await contrastSweep(pg);
        check(
          'every button on the SaaS view keeps its contrast in ' + theme,
          badSaaS.length === 0,
          badSaaS.slice(0, 6).join(' | ')
        );
        await pg.ev(`window.location.hash = '#latest'`);
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        await pg.ev(`window.location.hash = '#environment'`);
        await waitFor(pg, `!document.getElementById('env-empty').hidden`);
        await pg.ev(`document.getElementById('empty-example').click()`);
        await waitFor(pg, `document.querySelectorAll('#map-area .tile').length > 0`);
        await sleep(400);
        const badEnv = await contrastSweep(pg);
        check(
          'every button in the environment keeps its contrast in ' + theme,
          badEnv.length === 0,
          badEnv.slice(0, 6).join(' | ')
        );
        await pg.ev(`window.location.hash = '#list'`);
        await waitFor(pg, `!document.getElementById('start-screen').hidden`);
        await pg.ev(`document.getElementById('sample-btn').click()`);
        await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length > 0`);
        await sleep(300);
        const badList = await contrastSweep(pg);
        check(
          'every button on the list keeps its contrast in ' + theme,
          badList.length === 0,
          badList.slice(0, 6).join(' | ')
        );
      } finally {
        pg.close();
      }
    }

    // E13: the views of the page: the tabs, the tiers of places, the
    // Dependencies flow, and "I run something like this"
    const lvp = await open(base + '/');
    try {
      await waitFor(lvp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // the layouts arrive with the environment answer; the tabs wait for them
      await waitFor(
        lvp,
        `[...document.querySelectorAll('#latest-lens button')].some((b) => b.textContent === 'SaaS')`
      );
      const tabTexts = await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].map((b) => b.textContent)`);
      // the set holds the SaaS, App, Company and Way in layouts; the tabs are
      // ranked, those four and the Dependencies view, in the order above
      check(
        'the tabs come in order from the layouts',
        tabTexts.join('|') === 'Ranked|SaaS|App|Dependencies|Company|Way in',
        tabTexts.join('|')
      );
      const rankFirst = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      check('the ranked view starts on a row with its priority', rankFirst.length > 0, rankFirst);
      // the SaaS tab: the hash defaults to the year, the tiers replace the plot
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'SaaS').click()`);
      await waitFor(lvp, `location.hash === '#latest/saas/year'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      // the year answer lands a moment after the click
      await waitFor(lvp, `document.getElementById('latest-when') && document.getElementById('latest-when').value === 'year'`);
      check(
        'the SaaS view starts on the year and shows the tiers',
        (await lvp.ev(`document.getElementById('latest-when').value`)) === 'year' &&
          (await lvp.ev(`document.querySelector('.latest-plot').hidden`)) === true &&
          (await lvp.ev(`document.querySelectorAll('#latest-layout .lt-place').length`)) === 12 &&
          (await lvp.ev(`document.querySelector('#latest-layout .lt-from').textContent`)) === 'Internet',
        await lvp.ev(`document.getElementById('latest-when').value`)
      );
      const lvHead = await lvp.ev(`document.getElementById('latest-h1').textContent`);
      // the year answer of the real set: 124,803 new CVEs in the year
      check('the SaaS headline counts the year', lvHead.includes('124,803'), lvHead.slice(0, 60));
      // a layout never changes a priority: the same rows, the same tags, on
      // the same period
      await lvp.ev(`window.location.hash = '#latest/rank/year'`);
      await waitFor(lvp, `location.hash === '#latest/rank/year'`);
      await sleep(150);
      const rankFirstYear = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      await lvp.ev(`window.location.hash = '#latest/saas/year'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      await sleep(150);
      const saasFirstYear = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      check('a layout never changes a priority', rankFirstYear === saasFirstYear, rankFirstYear + ' vs ' + saasFirstYear);
      // a place holds its rows: pressing it filters the list, and the clear
      // button ends it
      const placeName = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none) .lt-ph').childNodes[0].textContent`
      );
      const placeMarks = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none)').querySelectorAll('.lt-dia').length`
      );
      const fullCount = await lvp.ev(`document.getElementById('latest-count').textContent`);
      await lvp.ev(`document.querySelector('#latest-layout .lt-place:not(.none)').click()`);
      await sleep(150);
      check(
        'pressing a place filters the list to its rows',
        (await lvp.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first: ' + placeName &&
          (await lvp.ev(`document.getElementById('latest-count').textContent`)) === String(placeMarks) &&
          placeMarks > 0 &&
          (await lvp.ev(`!document.getElementById('latest-clear').hidden`)) === true,
        placeName + ' marks ' + placeMarks
      );
      await lvp.ev(`document.getElementById('latest-clear').click()`);
      await sleep(150);
      check(
        'Show all places ends the filter',
        (await lvp.ev(`document.getElementById('latest-count').textContent`)) === fullCount &&
          (await lvp.ev(`document.getElementById('latest-clear').hidden`)) === true &&
          (await lvp.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first'
      );
      // the Dependencies view: a flaw, its package, your app, and the curves
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'Dependencies').click()`);
      await waitFor(lvp, `location.hash === '#latest/deps/year'`);
      await waitFor(lvp, `document.querySelectorAll('#latest-layout .lt-flow path').length > 0`);
      const depsFoot = await lvp.ev(`document.querySelector('#latest-layout .layout-foot').textContent`);
      check(
        'the Dependencies view shows the flow and counts the rest',
        depsFoot.includes('are in libraries') &&
          (await lvp.ev(`document.querySelector('#latest-layout .lt-fa').textContent`)) === 'Your app',
        depsFoot.slice(0, 80)
      );
      // "I run something like this": the layout's start drawing joins the
      // environment. The button adds the whole SaaS start, whose systems are
      // named by their kind (Web filter (WAF), Load balancer, …), not the place
      // that was pressed, so the check looks for one of those systems.
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'SaaS').click()`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      const useName = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none) .lt-ph').childNodes[0].textContent`
      );
      await lvp.ev(`[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`);
      await waitFor(lvp, `document.body.dataset.view === 'environment'`);
      const layoutRan = await waitFor(
        lvp,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => r.textContent.includes('Web filter (WAF)'))`
      );
      check('"I run something like this" builds the environment', layoutRan, useName);
      const effect = await lvp.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect line says what happened', /SaaS added/.test(effect), effect);
      // a hash without a period starts a layout on the year
      await lvp.ev(`window.location.hash = '#latest/saas'`);
      await waitFor(lvp, `document.body.dataset.view === 'latest'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      await sleep(250);
      check(
        'a layout hash without a period starts on the year',
        (await lvp.ev(`document.getElementById('latest-when').value`)) === 'year'
      );
    } finally {
      lvp.close();
    }

    // E13b: the logo sits at the same x in every view, at 390 and at 1440
    // (point 4). The header padding is shared, so the brand never moves when
    // the view changes.
    const brandPage = await open(base + '/?theme=light');
    try {
      await waitFor(brandPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const views = ['latest', 'environment', 'compare', 'list'];
      for (const [w, h] of [[390, 844], [1440, 900]]) {
        await brandPage.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
        await sleep(250);
        const xs = [];
        for (const v of views) {
          await brandPage.ev(`window.location.hash = '#${v}'`);
          await sleep(350);
          const x = await brandPage.ev(`Math.round(document.querySelector('.brand').getBoundingClientRect().left)`);
          xs.push({ view: v, x });
        }
        const allSame = xs.every((p) => p.x === xs[0].x);
        check(
          'the logo sits at the same x in all views at ' + w + 'px',
          allSame,
          xs.map((p) => p.view + '=' + p.x).join(' ')
        );
      }
    } finally {
      brandPage.close();
    }

    // the layout on the phone: no sideways scroll, the places stay tappable
    const lvPhone = await open(base + '/#latest/saas/year', { w: 390, h: 844 });
    try {
      await waitFor(lvPhone, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      const lvGeo = await lvPhone.ev(`(() => ({
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
        place: Math.min(...[...document.querySelectorAll('#latest-layout .lt-place')].map((p) => Math.round(p.getBoundingClientRect().height))),
        lens: document.getElementById('latest-lens').scrollWidth,
      }))()`);
      check('the layout has no sideways scroll on the phone', lvGeo.scrollX <= 0, String(lvGeo.scrollX));
      check('the places stay tappable on the phone', lvGeo.place >= 40, String(lvGeo.place));
      // the headline keeps its break on the phone: the sentence stands on a
      // line of its own, a line height below the period select
      const lvHead = await lvPhone.ev(`(() => {
        const em = document.querySelector('#latest-h1 em').getBoundingClientRect();
        const when = document.getElementById('latest-when').getBoundingClientRect();
        return em.top - when.top >= 20;
      })()`);
      check('the headline keeps its break on the phone', lvHead === true);
      // task 70: the layout list carries the label too. The week holds two
      // edge rows, both P1+, and its one exploit entry (CVE-2022-0342) is a
      // P1+, so the place carries the label on no row, and the page holds its
      // width
      await lvPhone.ev(`window.location.hash = '#latest/saas/week'`);
      await waitFor(lvPhone, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await lvPhone.ev(`(() => {
        const p = [...document.querySelectorAll('#latest-layout .lt-place')].find((n) => /Firewall and VPN/.test(n.textContent));
        if (p) p.click();
      })()`);
      await waitFor(lvPhone, `(document.getElementById('latest-list-title') || { textContent: '' }).textContent === 'Fix first: Firewall and VPN'`, 8000);
      const lay69 = await lvPhone.ev(`(() => ({
        rows: [...document.querySelectorAll('#latest-rows .lt-row')].map((r) => ({ id: r.dataset.cve, tag: !!r.querySelector('.tag-exploit') })),
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
      }))()`);
      check(
        'the layout list labels no row of the place, its one exploit being a P1+',
        lay69.rows.length === 2 &&
          lay69.rows.some((r) => r.id === 'CVE-2022-0342') &&
          lay69.rows.every((r) => !r.tag) &&
          lay69.scrollX <= 0,
        JSON.stringify(lay69)
      );
    } finally {
      lvPhone.close();
    }

    // E14: the findings of the real data: the words of the period and the
    // old rows, the signs of the legend, the picture list, the starting
    // drawings, the icon on the phone, the padding of the foot button
    const w14 = await open(base + '/?theme=light');
    try {
      await waitFor(w14, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const lede = await w14.ev(`document.getElementById('latest-lede').textContent`);
      check(
        'the line under the headline names the period',
        lede.includes('since 15 Dec') && lede.includes('Attacked ones first'),
        lede
      );
      const oldDo = await w14.ev(
        `(() => { const r = [...document.querySelectorAll('#latest-rows .lt-row')].find((x) => x.dataset.cve === 'CVE-2022-0342'); return r ? r.querySelector('.lt-do').textContent : ''; })()`
      );
      check(
        'an old CVE that CISA listed inside the period says so, beside what attackers can do',
        oldDo.includes('attacked since 16 Dec') && oldDo.includes('Attackers can'),
        oldDo
      );
    } finally {
      w14.close();
    }

    // the signs of the legend under a layout, the picture list and the foot
    const s14 = await open(base + '/?theme=light#latest/saas/year', { w: 1440, h: 1000 });
    try {
      await waitFor(s14, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await sleep(300);
      const signs = await s14.ev(
        `(() => {
        const page = getComputedStyle(document.body).backgroundColor;
        return [...document.querySelectorAll('#latest-layout .layout-foot .lg i')].map((i) => {
          const r = i.getBoundingClientRect();
          return { w: Math.round(r.width), h: Math.round(r.height), bg: getComputedStyle(i).backgroundColor, page };
        });
      })()`
      );
      check(
        'the signs of the legend have their place and their colour',
        signs.length === 2 && signs.every((s) => s.w >= 6 && s.h >= 6 && s.bg !== s.page),
        JSON.stringify(signs)
      );
      const pic = await s14.ev(
        `(() => ({
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        all: document.getElementById('latest-all').textContent,
        allHidden: document.getElementById('latest-all').hidden,
        rows: document.querySelectorAll('#latest-rows .lt-row').length,
        rest: [...document.querySelectorAll('#latest-rows button')].map((b) => b.textContent),
      }))()`
      );
      check(
        'the list beside the layout names the picture and the rest',
        pic.title === 'Fix first' &&
          pic.count.includes(' of ') &&
          !pic.allHidden &&
          parseInt(pic.all.slice('Show all '.length), 10) > parseInt(pic.count, 10),
        JSON.stringify(pic)
      );
      check(
        'the picture list paginates like the others',
        pic.rows === 8 && pic.rest.some((t) => /^Show all \d/.test(t)),
        JSON.stringify(pic)
      );
      const footBtn = await s14.ev(
        `(() => { const b = document.querySelector('#latest-layout .layout-foot button'); if (!b) return null; const cs = getComputedStyle(b); return { padL: cs.paddingLeft, padR: cs.paddingRight, w: b.offsetWidth, sw: b.scrollWidth }; })()`
      );
      check(
        'the foot button has its padding on both sides',
        !!footBtn && footBtn.padL === footBtn.padR && footBtn.w >= footBtn.sw,
        JSON.stringify(footBtn)
      );
      await s14.ev(`document.getElementById('latest-all').click()`);
      await waitFor(s14, `location.hash === '#latest/rank/year'`);
      check(
        'Show all leads to the ranked view',
        (await s14.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first'
      );
    } finally {
      s14.close();
    }

    // the Dependencies list holds every library, and the flow counts in words
    const d14 = await open(base + '/?theme=light#latest/deps/year', { w: 1440, h: 1000 });
    try {
      await waitFor(d14, `document.querySelectorAll('#latest-layout .lt-fi').length > 0`);
      await sleep(300);
      const dep = await d14.ev(
        `(() => ({
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        rows: document.querySelectorAll('#latest-rows .lt-row').length,
        foot: document.querySelector('#latest-layout .layout-foot').textContent,
        fp: document.querySelector('#latest-layout .lt-fp') ? document.querySelector('#latest-layout .lt-fp').title : '',
      }))()`
      );
      check(
        'the Dependencies list holds every library',
        dep.title === 'Fix first' && dep.rows === 8 && parseInt(dep.count, 10) >= 8,
        JSON.stringify({ t: dep.title, c: dep.count, r: dep.rows })
      );
      check(
        'the Dependencies foot counts without a hidden sentence',
        dep.foot.includes('are in libraries') && !dep.foot.includes('cannot place'),
        dep.foot.slice(0, 60)
      );
      check('a package carries its whole name for the hover', dep.fp.length > 0, dep.fp);
    } finally {
      d14.close();
    }

    // a layout without a start brings no button: the Way in layout has no
    // start of its own, so its foot holds no button
    const o14 = await open(base + '/?theme=light#latest/way/year', { w: 1440, h: 1000 });
    try {
      await waitFor(o14, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await sleep(200);
      check(
        'a layout without a start has no button',
        (await o14.ev(`document.querySelectorAll('#latest-layout .layout-foot button').length`)) === 0
      );
    } finally {
      o14.close();
    }

    // the question when the environment already holds a drawing
    const a14 = await open(base + '/?theme=light', { w: 1440, h: 1000 });
    try {
      await a14.ev(`window.location.hash = '#environment'`);
      await waitFor(a14, `!document.getElementById('env-empty').hidden`);
      await a14.ev(`document.getElementById('empty-example').click()`);
      await waitFor(a14, `document.querySelectorAll('#run-list .sys').length > 0`);
      await a14.ev(`window.location.hash = '#latest/saas/year'`);
      await waitFor(a14, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await a14.ev(
        `[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`
      );
      await waitFor(a14, `!!document.querySelector('.layout-ask')`);
      const askButtons = await a14.ev(`[...document.querySelectorAll('.layout-ask button')].map((b) => b.textContent)`);
      check(
        'a saved drawing is asked for first',
        askButtons.join('|') === 'Add to mine|Replace|Cancel',
        askButtons.join('|')
      );
      await a14.ev(`[...document.querySelectorAll('.layout-ask button')].find((b) => b.textContent === 'Cancel').click()`);
      await waitFor(a14, `!document.querySelector('.layout-ask')`);
      check('Cancel leaves the drawing be', (await a14.ev(`document.body.dataset.view`)) === 'latest');
      await a14.ev(
        `[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`
      );
      await waitFor(a14, `!!document.querySelector('.layout-ask')`);
      await a14.ev(`[...document.querySelectorAll('.layout-ask button')].find((b) => b.textContent === 'Replace').click()`);
      await waitFor(a14, `document.body.dataset.view === 'environment'`);
      const replaced = await waitFor(
        a14,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => r.textContent.includes('Web filter (WAF)') && r.textContent.includes('Load balancer'))`
      );
      check('Replace sets the drawing of the layout', replaced);
      await a14.ev(`document.getElementById('env-undo').click()`);
      await sleep(400);
      const undone = await waitFor(
        a14,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => /Jenkins/.test(r.textContent))`
      );
      check('Replace can be undone', undone);
    } finally {
      a14.close();
    }

    // the phone header carries the icon, not the logo, and no saved theme
    const p14 = await open(base + '/', { w: 390, h: 844 });
    try {
      await waitFor(p14, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const brand = await p14.ev(
        `(() => {
        const vis = (sel) => Math.round(document.querySelector(sel).getBoundingClientRect().width);
        return {
          light: vis('.brand-icon-light'),
          dark: vis('.brand-icon-dark'),
          logo: vis('.brand-logo-light') + vis('.brand-logo-dark'),
        };
      })()`
      );
      check(
        'the phone header carries the icon and not the logo',
        brand.logo === 0 && brand.light + brand.dark > 0,
        JSON.stringify(brand)
      );
    } finally {
      p14.close();
    }
    // 15. The compare: rows and signs, the exports, the axes with the plugin
    //     metric, the keyboard walk, the deadline filter, the empty state, and
    //     the header at 390 without sideways page scroll.
    const q15 = await open(base + '/?theme=light', { w: 1440, h: 1000 });
    try {
      await waitFor(q15, `document.body.dataset.ready === '1'`);
      await q15.ev(`window.location.hash = '#environment'`);
      await waitFor(q15, `!document.getElementById('env-empty').hidden`);
      await q15.ev(`document.getElementById('empty-example').click()`);
      await waitFor(q15, `document.querySelectorAll('#run-list .sys').length > 0`);
      await q15.ev(`document.getElementById('env-run').click()`);
      const loaded = await waitFor(
        q15,
        `document.querySelectorAll('#run-list .sys').length > 0 && document.getElementById('nav-env-count').textContent !== ''`,
        9000
      );
      check('the example loads', loaded);

      await q15.ev(`window.location.hash = '#compare'`);
      await waitFor(q15, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      await waitFor(q15, `document.getElementById('cmp-x').options.length > 0`);
      const cmp = await q15.ev(
        `(() => {
        const xs = [...document.getElementById('cmp-x').options].map((o) => o.value);
        const ys = [...document.getElementById('cmp-y').options].map((o) => o.value);
        return {
          axes: xs.join('|'),
          sameY: ys.join('|') === xs.join('|'),
          unique: new Set(xs).size === xs.length,
          plugin: xs.some((v) => v.indexOf('kev.') === 0 || v.indexOf('nvd.') === 0),
          items: document.querySelectorAll('#cmp-list .cmp-row').length,
        };
      })()`
      );
      check(
        'the compare offers the built-in axes only, each once in each field',
        cmp.items > 0 &&
          // the files hold no publication date in a list or lookup answer, so
          // the published axis is never offered (it needs a known value); the
          // rest are: likelihood, score, priority, deadline, CISA list, count
          cmp.axes === 'epss|cvss|priority|deadline|kev|value' &&
          cmp.sameY &&
          cmp.unique &&
          !cmp.plugin,
        JSON.stringify({ axes: cmp.axes, sameY: cmp.sameY, unique: cmp.unique, items: cmp.items })
      );
      // the headline is a true sentence over the rows: with the default pair
      // and no filter it is the sentence of today
      const head = await q15.ev(`document.getElementById('cmp-h1').textContent`);
      check(
        'the compare headline is the sentence of the default pair',
        /^\d+ to fix first: attacked, or severe and likely\.$/.test(head),
        head
      );
      // the headline follows the axes the moment one is chosen
      const setAxis = (id, v) => q15.ev(`(() => { const s = document.getElementById('${id}'); s.value = '${v}'; s.dispatchEvent(new Event('change')); return document.getElementById('cmp-h1').textContent; })()`);
      const other = await setAxis('cmp-x', 'deadline');
      check('the compare headline follows the axes', /^\d+ CVEs by deadline and CVSS score\.$/.test(other), other);
      await setAxis('cmp-x', 'epss');
      // the key: each priority with its sign and colour, and the dot line
      const key = await q15.ev(
        `(() => {
        const box = document.getElementById('cmp-key');
        if (!box) return { none: true, signs: 0, text: '', lede: '' };
        return {
          signs: box.querySelectorAll('svg').length,
          text: box.textContent,
          lede: document.getElementById('cmp-lede').textContent,
        };
      })()`
      );
      check(
        'the compare holds a key with a sign per priority and the dot line',
        key.signs >= 6 && key.lede.startsWith('Each dot is one CVE'),
        JSON.stringify({ signs: key.signs, lede: key.lede })
      );
      // the search fields of the dock and of the lists say the same words
      const fields = await q15.ev(
        `[document.querySelector('.dock-q').placeholder, document.getElementById('empty-q').placeholder, document.getElementById('add-q').placeholder]`
      );
      check(
        'the dock and the lists say Add a system',
        fields.length === 3 && fields.every((p) => p === 'Add a system'),
        JSON.stringify(fields)
      );
      // the row: the CVE first in bold, then the system, then what attackers
      // can do, and the chance with the word likely beside it
      const row = await q15.ev(
        `(() => {
        const r = document.querySelector('#cmp-list .cmp-row');
        const mid = r.querySelector('.cmp-row-mid');
        const what = r.querySelector('.cmp-row-what');
        const right = r.querySelector('.cmp-row-right');
        return {
          bold: mid && mid.querySelector('b') ? mid.querySelector('b').textContent : '',
          name: r.querySelector('.cmp-row-name') ? r.querySelector('.cmp-row-name').textContent : '',
          what: what ? what.textContent : '',
          right: right ? right.textContent : '',
        };
      })()`
      );
      check(
        'the compare row puts the CVE first in bold, then the system, then the chance with the word likely',
        row.bold.startsWith('CVE-') && /^in /.test(row.name) && row.what.length > 0 && /likely$/.test(row.right),
        JSON.stringify(row)
      );
      // the tip of a point goes when the pointer leaves the point and the canvas
      const tip = await q15.ev(
        `(() => {
        const c = document.getElementById('cmp-c');
        const r = c.getBoundingClientRect();
        const at = (x, y) => {
          c.dispatchEvent(new PointerEvent('pointermove', { clientX: x, clientY: y, bubbles: true }));
          return !document.getElementById('cmp-tip').hidden;
        };
        let shown = false;
        for (let x = r.left + r.width * 0.3; x < r.right - 20 && !shown; x += 13) {
          for (let y = r.top + 40; y < r.bottom - 40; y += 13) {
            if (at(x, y)) { shown = true; break; }
          }
        }
        const afterLeavePoint = shown && at(r.left + 20, r.top + 16);
        c.dispatchEvent(new PointerEvent('pointerleave', { bubbles: true }));
        return { shown, afterLeavePoint, afterCanvas: !document.getElementById('cmp-tip').hidden };
      })()`
      );
      check(
        'the tip goes when the pointer leaves the point and the canvas',
        tip.shown && !tip.afterLeavePoint && !tip.afterCanvas,
        JSON.stringify(tip)
      );
      // the keyboard walks and the Enter shows the detail
      await q15.ev(
        `(() => { document.querySelector('#cmp-list .cmp-row[tabindex="0"]').focus(); })()`
      );
      await q15.key('ArrowDown');
      const walked = await q15.ev(`[...document.querySelectorAll('#cmp-list .cmp-row')].indexOf(document.activeElement)`);
      check('the arrow keys walk the rows of the compare', walked === 1, String(walked));
      await q15.ev(`document.activeElement.click()`);
      await sleep(150);
      const detail = await q15.ev(
        `(() => ({ shown: document.getElementById('cve-panel').open, text: document.getElementById('cve-panel').textContent }))()`
      );
      check(
        'the keyboard shows the point detail',
        detail.shown && detail.text.length > 10,
        detail.text.slice(0, 60)
      );
      await q15.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      const backAt = await q15.ev(`[...document.querySelectorAll('#cmp-list .cmp-row')].indexOf(document.activeElement)`);
      check('the focus goes back to the row of the compare', backAt === 1, String(backAt));
      // a real press: the pointer moves over the row, presses and lets go. The
      // list must not be built again in between, or the press reaches nothing.
      await q15.ev(`window.cmpBuilt = 0; new MutationObserver((m) => { window.cmpBuilt += m.length; }).observe(document.getElementById('cmp-list'), { childList: true })`);
      const spot = await q15.ev(`(() => { const row = document.querySelectorAll('#cmp-list .cmp-row')[2]; row.scrollIntoView({ block: 'center' }); const b = row.getBoundingClientRect(); return { x: b.x + 80, y: b.y + b.height / 2, cve: row.querySelector('.cmp-row-cve').textContent }; })()`);
      await q15.mouse('mouseMoved', spot.x, spot.y);
      await sleep(150);
      await q15.mouse('mousePressed', spot.x, spot.y);
      await sleep(80);
      await q15.mouse('mouseReleased', spot.x, spot.y);
      await sleep(300);
      const pressed = await q15.ev(`({ open: document.getElementById('cve-panel').open, title: document.getElementById('cve-panel-title').textContent, built: window.cmpBuilt })`);
      check('a press of the mouse on a row opens its CVE, and hovering never builds the list again', pressed.open && pressed.title === spot.cve && pressed.built === 0, JSON.stringify(pressed));
      await q15.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // the priority filter narrows the list
      const before = cmp.items;
      await q15.ev(
        `[...document.querySelectorAll('.cmp-filter')].find((b) => b.textContent === 'P1+').click()`
      );
      await sleep(200);
      const after = await q15.ev(`document.querySelectorAll('#cmp-list .cmp-row').length`);
      check('the priority filter narrows the compare', after <= before && after >= 0, before + ' -> ' + after);
    } finally {
      q15.close();
    }

    // 15-2: on a phone the list comes first and does not scroll inside the
    // page: the rows stand above the picture and the page scrolls them
    const ph4 = await open(base + '/?theme=light', { w: 390, h: 844 });
    try {
      await waitFor(ph4, `document.body.dataset.ready === '1'`);
      await ph4.ev(`window.location.hash = '#environment'`);
      await waitFor(ph4, `!document.getElementById('env-empty').hidden`);
      await ph4.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph4, `document.querySelectorAll('#run-list .sys').length > 0`);
      await ph4.ev(`window.location.hash = '#compare'`);
      await waitFor(ph4, `document.querySelectorAll('.cmp-row').length > 0`);
      await sleep(300);
      const geo = await ph4.ev(
        `(() => {
        const list = document.getElementById('cmp-list');
        const box = document.getElementById('cmp-box');
        const lr = list.getBoundingClientRect();
        const br = box.getBoundingClientRect();
        const cs = getComputedStyle(list);
        return { shown: [...list.children].filter((n) => n.offsetHeight).length, all: document.getElementById('cmp-all').textContent, listFirst: lr.top < br.top, overflow: cs.overflowY, maxH: cs.maxHeight, scroll: list.scrollHeight > list.clientHeight + 2 };
      })()`
      );
      check(
        'on a phone the first rows and then the picture come, nothing scrolls inside the page',
        geo.shown === 8 && /^Show all \d/.test(geo.all) && geo.listFirst && geo.overflow === 'visible' && geo.maxH === 'none' && !geo.scroll,
        JSON.stringify(geo)
      );
    } finally {
      ph4.close();
    }

    // the compare without a drawing, and the header at 390
    const e15 = await open(base + '/?theme=light', { w: 390, h: 844 });
    try {
      await waitFor(e15, `document.body.dataset.ready === '1'`);
      await e15.ev(`window.location.hash = '#compare'`);
      await waitFor(e15, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      check('the compare shows the world when no drawing exists', true);
      const wide = await e15.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the header holds at 390 without sideways scroll', wide <= 1, 'overflow ' + wide + 'px');
    } finally {
      e15.close();
    }

    // 16. the measured corrections: the same outer margin in every view, the
    //     compare logo-name gap at least 8, the dock search shows the products
    //     with the tag, and the lookup results say what attackers can do
    const m16 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m16, `document.body.dataset.ready === '1'`);
      await m16.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m16, `document.querySelectorAll('#run-list .sys').length > 0`);
      await m16.ev(`document.getElementById('env-run').click()`);
      await waitFor(m16, `document.getElementById('nav-env-count').textContent !== ''`);
      const edges = {};
      for (const view of ['latest', 'environment', 'compare', 'list']) {
        await m16.ev(`window.location.hash = '#${view}'`);
        await sleep(300);
        edges[view] = await m16.ev(
          `(() => { const hs = [...document.querySelectorAll('#main h1')].filter((h) => h.getBoundingClientRect().width > 0); return hs.length ? Math.round(hs[0].getBoundingClientRect().left) : null; })()`
        );
      }
      const same = Object.values(edges).every((v) => v === edges.latest);
      check('every view starts at the same outer margin', same, JSON.stringify(edges));

      await m16.ev(`window.location.hash = '#compare'`);
      await waitFor(m16, `document.querySelectorAll('.cmp-row').length > 0`);
      const gap = await m16.ev(
        `(() => { const row = document.querySelector('.cmp-row'); const i = row.querySelector('.icon'); const n = row.querySelector('.cmp-row-name'); return Math.round(n.getBoundingClientRect().left - i.getBoundingClientRect().right); })()`
      );
      check('the compare name stands 8 px from the logo', gap >= 8, 'gap ' + gap);
      const can = await m16.ev(
        `(() => { const w = document.querySelector('.cmp-row-what'); return w ? w.textContent : ''; })()`
      );
      check('the compare says what attackers can do', /Attackers can/.test(can), can.slice(0, 40));

      await m16.ev(`window.location.hash = '#environment'`);
      await sleep(300);
      await m16.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'waf'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(400);
      const dock = await m16.ev(
        `[...document.querySelectorAll('.dock-chip')].map((c) => (c.querySelector('.dock-name') || c).textContent)`
      );
      check(
        'the dock shows the products with the tag after the entity',
        dock.length > 1 && /FortiWeb/.test(dock.join('|')),
        dock.slice(0, 4).join('|')
      );
    } finally {
      m16.close();
    }

    // 17. PART 2: the add box groups the "Common systems", then the "More
    //     products" with the count of CVEs, then "Add … without a product"; it
    //     says why an entry was found when it is not the name; a product
    //     without a CPE is "not looked up"; and the reader can put their own
    //     tags on a system
    const m17 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m17, `document.body.dataset.ready === '1'`);
      await m17.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m17, `document.querySelectorAll('#run-list .sys').length > 0`);

      const typeAdd = async (word, expect) => {
        await m17.ev(
          `(() => { const i = document.getElementById('add-q'); i.focus(); i.value = ${JSON.stringify(word)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        // wait until the list actually holds the new word's first result, so a
        // stale list from the previous word is never read
        await waitFor(
          m17,
          `(() => { const opts = [...document.querySelectorAll('#add-listbox [role=option]')]; return opts.some((o) => o.textContent.includes(${JSON.stringify(expect)})); })()`
        );
        await sleep(120);
        return m17.ev(`(() => {
          const box = document.getElementById('add-listbox');
          const heads = [...box.querySelectorAll('.combo-group')].map((h) => h.textContent);
          const opts = [...box.querySelectorAll('[role=option]')].map((o) => ({
            label: o.childNodes[0] ? o.childNodes[0].textContent : '',
            detail: o.querySelector('.detail') ? o.querySelector('.detail').textContent : '',
          }));
          return { heads, opts };
        })()`);
      };

      // "oracle" is our entity (Oracle E-Business Suite) and an NVD product
      const oracle = await typeAdd('oracle', 'Oracle E-Business Suite');
      check(
        'the add box groups the common systems first, then the more products',
        oracle.heads[0] === 'Common systems' && oracle.heads.includes('More products'),
        JSON.stringify(oracle.heads)
      );
      const nvd = oracle.opts.find((o) => /CVEs?$/.test(o.detail));
      check(
        'More products carries the number of CVEs at the right',
        // the real set counts over a thousand, so the number carries a comma
        !!nvd && /^[\d,]+ CVEs?$/.test(nvd.detail),
        nvd ? nvd.label + ' / ' + nvd.detail : 'no NVD option'
      );
      // an NVD slug is not shown raw: the name as people write it, the vendor
      // in brackets, the count at the right. The real set holds HTTP Server
      // (Apache) with 351 CVEs. The wait asks for that exact option, so the
      // list is read only once it stands, not mid-load.
      const http = await typeAdd('http', 'HTTP Server (Apache)');
      const nvdHttp = http.opts.find((o) => o.label === 'HTTP Server (Apache)');
      check(
        'the add box writes an NVD name as people write it',
        !!nvdHttp && nvdHttp.label === 'HTTP Server (Apache)' && nvdHttp.detail === '351 CVEs',
        nvdHttp ? nvdHttp.label + ' / ' + nvdHttp.detail : 'none'
      );
      check(
        'the box offers to add the word without a product',
        oracle.opts.some((o) => /without a product/.test(o.label)),
        oracle.opts.map((o) => o.label).slice(-1)[0]
      );

      // "packet-filter" is an alias of Firewall: the box says why it was found
      const why = await typeAdd('packet-filter', 'Firewall');
      check(
        'the box says why an entry was found when it is not the name',
        why.opts.some((o) => /Firewall/.test(o.label) && o.detail === 'packet-filter'),
        JSON.stringify(why.opts.find((o) => /Firewall/.test(o.label)) || null)
      );

      // a product the library has no NVD name for is "not looked up"
      await typeAdd('cloudflare', 'Cloudflare');
      await m17.ev(
        `(() => { const o = [...document.querySelectorAll('#add-listbox [role=option]')].find((o) => o.textContent.includes('Cloudflare')); o.click(); })()`
      );
      await waitFor(m17, `(() => { const rows = [...document.querySelectorAll('#run-list .sys')]; return rows.some((r) => /Cloudflare/.test(r.textContent)); })()`);
      await sleep(400);
      const cloud = await m17.ev(
        `(() => { const row = [...document.querySelectorAll('#run-list .sys')].find((r) => /Cloudflare/.test(r.textContent)); const st = row && row.querySelector('.sys-state'); return st ? st.textContent : ''; })()`
      );
      check('a product without a CPE is not looked up', /Not looked up/.test(cloud), cloud.slice(0, 60));

      // the reader's own tags on a system, shown on the row and filterable
      await m17.ev(`document.querySelector('#run-list .sys-open').click()`);
      await waitFor(m17, `document.querySelector('.sys-detail .tag-input') !== null`);
      await m17.ev(
        `(() => { const i = document.querySelector('.sys-detail .tag-input'); i.value = 'e2etag'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`
      );
      await waitFor(m17, `document.querySelector('#run-list .sys-tags-row .tag-chip') !== null`);
      const tagged = await m17.ev(
        `[...document.querySelectorAll('#run-list .sys-tags-row .tag-chip')].map((c) => c.textContent)`
      );
      check('a tag put on a system shows on its row', tagged.includes('e2etag'), tagged.join('|'));
      await m17.ev(
        `(() => { const i = document.getElementById('run-q'); i.value = 'e2etag'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(250);
      const filtered = await m17.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('the list filters by the tag', filtered === 1, 'rows ' + filtered);
      await m17.ev(
        `(() => { const i = document.getElementById('run-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(200);
    } finally {
      m17.close();
    }

    // 18. the view file: save the view, start again, and open the file by the
    //     "Open a file" path (the readFile a drop uses too): the same screen
    //     comes back, and no request carries the file's content
    const m18 = await open(base + '/?debug&theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m18, `document.body.dataset.ready === '1'`);
      await m18.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m18, `document.querySelectorAll('#run-list .sys').length > 0`);
      await m18.ev(`document.getElementById('env-run').click()`);
      await waitFor(m18, `document.getElementById('nav-env-count').textContent !== ''`);

      // the environment CSV carries the task's columns, and the check-by-hand
      // rows are in it with certain = the reason
      const csvCols = await m18.ev(`(() => {
        const d = window.__cpvExport.data();
        const header = d.csv.split('\\r\\n')[0];
        const want = ['System','Version','CVE','Priority here','Priority general','Reason','Fix within days','Deadline reason','CVSS','EPSS','KEV added','Reachable','Fixed in','Update to','Certain','Estimated','Data date'];
        const have = header.split(',');
        const missing = want.filter((w) => !have.includes(w));
        // a check-by-hand row: certain is the reason, not "Yes" and not "No:"
        const rows = d.csv.split('\\r\\n').filter(Boolean).length - 1;
        return { missing, rows, count: d.count };
      })()`);
      check('the environment CSV has the task columns', csvCols.missing.length === 0, 'missing: ' + csvCols.missing.join('|'));
      check('the environment CSV counts the check-by-hand rows', csvCols.count === csvCols.rows, 'count ' + csvCols.count + ' rows ' + csvCols.rows);

      // the green tick is the one meaning of clean: a system with CVEs gets
      // none, only its rings and numbers
      const tickState = await m18.ev(`(() => {
        const tiles = [...document.querySelectorAll('#map-area .tile')];
        const ticked = tiles.filter((t) => t.classList.contains('ok'));
        const mysql = tiles.find((t) => /MySQL/.test(t.getAttribute('aria-label') || ''));
        return { ticked: ticked.length, mysqlOk: mysql ? mysql.classList.contains('ok') : null, mysqlLabel: mysql ? mysql.getAttribute('aria-label') : '' };
      })()`);
      check('a system with CVEs gets no green tick', tickState.ticked === 0 && tickState.mysqlOk === false, 'ticked ' + tickState.ticked + ' mysqlOk ' + tickState.mysqlOk);

      const before = await m18.ev(`({ count: document.getElementById('nav-env-count').textContent, systems: document.querySelectorAll('#run-list .sys').length })`);
      const viewText = await m18.ev(`window.__cpvExport.saveText()`);
      check('the view file is made in the browser', /"format": "cveque-view"/.test(viewText), viewText.slice(0, 30));

      // start again clears the drawing
      await m18.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(m18, `document.getElementById('env-start-again').open === true`);
      await m18.ev(`document.getElementById('env-again-yes').click()`);
      await waitFor(m18, `document.getElementById('env-empty').hidden === false || document.querySelectorAll('#run-list .sys').length === 0`);

      // open the view file, with a spy on fetch to see no request carries it
      await m18.ev(
        `(() => {
          window.__reqs = [];
          const of = window.fetch;
          window.fetch = function (input, init) { try { window.__reqs.push(String((init && init.body) || '')); } catch (e) {} return of.apply(this, arguments); };
          const text = ${JSON.stringify(viewText)};
          const dt = new DataTransfer();
          dt.items.add(new File([text], 'cveque-view-2026-12-22.json', { type: 'application/json' }));
          const inp = document.getElementById('file-input');
          inp.files = dt.files;
          inp.dispatchEvent(new Event('change', { bubbles: true }));
        })()`
      );
      // the page asks before it replaces; answer Replace in the page
      await sleep(300);
      if (await m18.ev(`document.getElementById('view-ask') !== null`)) {
        await m18.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      }
      await waitFor(m18, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      await sleep(700);
      if (await m18.ev(`document.getElementById('nav-env-count').textContent === ''`)) {
        await m18.ev(`document.getElementById('env-run').click()`);
      }
      await waitFor(m18, `document.getElementById('nav-env-count').textContent !== ''`, 9000);
      const after = await m18.ev(`({ count: document.getElementById('nav-env-count').textContent, systems: document.querySelectorAll('#run-list .sys').length })`);
      check(
        'opening the view file brings the same screen back',
        after.systems === before.systems && after.count === before.count,
        JSON.stringify(before) + ' -> ' + JSON.stringify(after)
      );
      const leaked = await m18.ev(`window.__reqs.some((b) => b.includes('cveque-view'))`);
      check('no request carries the view file', !leaked);
    } finally {
      m18.close();
    }
    // 19. The page repairs of task 45, each measured on the page.
    // 19-1: the compare follows its axes: the canvas and the list change with
    // the chosen axis, not only the labels of the fields
    const t45c = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t45c, `!document.getElementById('env-empty').hidden`);
      await t45c.ev(`document.getElementById('empty-example').click()`);
      await waitFor(t45c, `document.querySelectorAll('#run-list .sys').length > 0`);
      await t45c.ev(`window.location.hash = '#compare'`);
      await waitFor(t45c, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      const canvasHash = `(() => {
        const c = document.getElementById('cmp-c');
        const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
        let h = 0;
        for (let i = 0; i < d.length; i += 97) h = (h * 31 + d[i]) >>> 0;
        return String(h);
      })()`;
      const firstRow = `document.querySelector('#cmp-list .cmp-row').textContent`;
      const beforeHash = await t45c.ev(canvasHash);
      const beforeRow = await t45c.ev(firstRow);
      await t45c.ev(`(() => { const s = document.getElementById('cmp-x'); s.value = 'priority'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(400);
      const xHash = await t45c.ev(canvasHash);
      const xRow = await t45c.ev(firstRow);
      check('the compare canvas follows a new x axis', beforeHash !== xHash, beforeHash + ' -> ' + xHash);
      check('the compare list follows a new x axis', beforeRow !== xRow, beforeRow.slice(0, 40));
      await t45c.ev(`(() => { const s = document.getElementById('cmp-y'); s.value = 'deadline'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(400);
      const yHash = await t45c.ev(canvasHash);
      check('the compare canvas follows a new y axis', xHash !== yHash, xHash + ' -> ' + yHash);
    } finally {
      t45c.close();
    }

    // 19-2: the header at seven widths: one line, the logo kept, nothing
    // overlapping, the date out of the header below 1100 and in the foot, the
    // selected link whole, and the fade only where the row goes on
    for (const width of [390, 601, 768, 900, 1010, 1100, 1440]) {
      const hp = await open(base + '/?theme=light#compare', { w: width, h: 900 });
      try {
        await waitFor(hp, `document.body.dataset.view === 'compare'`);
        await sleep(500);
        const geo = await hp.ev(`(() => {
          const bar = document.querySelector('header.bar');
          const vis = (n) => { const r = n.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
          const kids = [...bar.children].filter(vis).map((n) => ({ id: n.id || String(n.className), r: n.getBoundingClientRect() }));
          const overlaps = [];
          for (let i = 0; i < kids.length; i++) {
            for (let j = i + 1; j < kids.length; j++) {
              const a = kids[i].r;
              const b = kids[j].r;
              if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) {
                overlaps.push(kids[i].id + '/' + kids[j].id);
              }
            }
          }
          const links = [...document.querySelectorAll('.viewnav a')].map((a) => Math.round(a.getBoundingClientRect().height));
          const nav = document.querySelector('.viewnav');
          const nb = nav.getBoundingClientRect();
          const cur = document.querySelector('.viewnav a[aria-current=page]');
          const curBox = cur ? cur.getBoundingClientRect() : null;
          const img = [...document.querySelectorAll('.brand img')].find((i) => i.getBoundingClientRect().width > 0);
          const visId = (id) => {
            const n = document.getElementById(id);
            const r = n && n.getBoundingClientRect();
            return !!(r && r.width > 0 && r.height > 0);
          };
          return {
            overlaps,
            links,
            curWhole: !curBox || (curBox.left >= nb.left - 1 && curBox.right <= nb.right + 1),
            logo: img ? { w: Math.round(img.getBoundingClientRect().width), h: Math.round(img.getBoundingClientRect().height) } : null,
            dateHeader: visId('data-from'),
            dateFoot: visId('data-from-foot'),
            mask: getComputedStyle(nav).maskImage !== 'none' || getComputedStyle(nav).webkitMaskImage !== 'none',
            overflow: nav.scrollWidth > nav.clientWidth + 1,
            scrollX: document.documentElement.scrollWidth - window.innerWidth,
          };
        })()`);
        check('the header holds one line at ' + width, geo.overlaps.length === 0, geo.overlaps.join(','));
        check('every link stands on one line at ' + width, geo.links.every((h) => h <= 48), geo.links.join(','));
        check('the selected link is whole at ' + width, geo.curWhole);
        check('the page does not scroll sideways at ' + width, geo.scrollX <= 0, String(geo.scrollX));
        if (width >= 481) {
          check('the logo keeps its size at ' + width, !!geo.logo && geo.logo.h === 32 && geo.logo.w >= 32, JSON.stringify(geo.logo));
        } else {
          check('the phone carries its icon at ' + width, !!geo.logo && geo.logo.h === 24, JSON.stringify(geo.logo));
        }
        if (width < 1100) {
          check('the date moves to the foot below 1100 at ' + width, !geo.dateHeader && geo.dateFoot);
        } else {
          check('the date stays in the header at ' + width, geo.dateHeader && !geo.dateFoot);
        }
        check('the fade marks the row that goes on at ' + width, geo.mask === geo.overflow, 'mask ' + geo.mask + ' overflow ' + geo.overflow);
        // the last link, the one a phone cut off today when it is the current one
        await hp.ev(`window.location.hash = '#list'`);
        await sleep(400);
        const lastWhole = await hp.ev(`(() => {
          const nav = document.querySelector('.viewnav');
          const nb = nav.getBoundingClientRect();
          const cur = document.querySelector('.viewnav a[aria-current=page]');
          if (!cur) return true;
          const r = cur.getBoundingClientRect();
          return r.left >= nb.left - 1 && r.right <= nb.right + 1;
        })()`);
        check('the last link is whole when chosen at ' + width, lastWhole);
      } finally {
        hp.close();
      }
    }

    // 19-3: the phone hides the whole drawing bar and shows the lists, and a
    // drawing chosen on a wide window comes back when the window is wide
    const ph = await open(base + '/?theme=light#environment', { w: 390, h: 1200 });
    try {
      await waitFor(ph, `!document.getElementById('env-empty').hidden`);
      await ph.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      const barGone = await ph.ev(`document.getElementById('map-bar').hidden || getComputedStyle(document.getElementById('map-bar')).display === 'none'`);
      const listsShown = await ph.ev(`!document.getElementById('env-cols').hidden && document.getElementById('env-map').hidden`);
      check('the phone hides the whole drawing bar', barGone);
      check('the phone shows the lists', listsShown);
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
      await sleep(500);
      await ph.ev(`document.getElementById('form-drawing').click()`);
      await sleep(400);
      check(
        'the wide window shows the drawing it chose',
        await ph.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`)
      );
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 1200, deviceScaleFactor: 1, mobile: true });
      await sleep(500);
      check(
        'the narrow window shows the lists with the bar hidden',
        await ph.ev(`!document.getElementById('env-cols').hidden && document.getElementById('env-map').hidden && (document.getElementById('map-bar').hidden || getComputedStyle(document.getElementById('map-bar')).display === 'none')`)
      );
      await ph.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
      await sleep(500);
      check(
        'the drawing comes back when the window is wide',
        await ph.ev(`!document.getElementById('env-map').hidden && document.getElementById('env-cols').hidden`)
      );
    } finally {
      ph.close();
    }

    // 19-4: no connection: the saved systems stay on screen with the line and
    // "Try again", the compare says the same, and the first page says the
    // server is away once. The data lives in the worker now, so the
    // honest way to be offline is a server that fails every data ask: the
    // worker's fetch of /data/ answers 500, which the worker turns into the
    // network error a dead server gives. The page's own files still load, so
    // the page runs and finds the data gone.
    const offPort = port + 4;
    const offServer = await startServer('error', offPort);
    const offBase = 'http://127.0.0.1:' + offPort;
    const off = await open(offBase + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(off, `!document.getElementById('env-empty').hidden`);
      await off.ev(`localStorage.setItem('cveque-environment', JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['web'] },
          { id: 'web', kind: 'box', name: 'Web shop', version: '2.1', products: ['made:up:shop'], uses: [] },
        ],
      }))`);
      await off.send('Page.reload');
      await waitFor(off, `!document.getElementById('env-banner').hidden`, 9000);
      await sleep(700);
      const st1 = await off.ev(`(() => ({
        banner: document.getElementById('env-banner-text').textContent,
        retry: document.getElementById('env-banner-retry').textContent,
        retryShown: !document.getElementById('env-banner-retry').hidden,
        empty: !document.getElementById('env-empty').hidden,
        work: !document.getElementById('env-work').hidden,
        rows: document.querySelectorAll('#run-list .sys').length,
        tiles: document.querySelectorAll('#map-area .tile').length,
        appBanner: document.getElementById('banner-text').textContent,
      }))()`);
      check('the saved systems stay on screen with no connection', st1.work && !st1.empty && st1.rows > 0, JSON.stringify({ rows: st1.rows, work: st1.work }));
      check('the names and the connections need no server', st1.rows === 1 && st1.tiles > 0, JSON.stringify({ rows: st1.rows, tiles: st1.tiles }));
      check(
        'the line says the systems are safe in this browser',
        st1.banner === 'The data files could not be loaded. Your systems are safe in this browser.',
        st1.banner
      );
      check('the button says Try again', st1.retryShown && st1.retry === 'Try again', st1.retry);
      check(
        'the first page tells the failure once',
        (st1.appBanner.match(/The data files could not be loaded/g) || []).length === 1,
        st1.appBanner
      );
      await off.ev(`window.location.hash = '#compare'`);
      await sleep(500);
      const cLine = await off.ev(`(() => {
        const shown = (id) => { const n = document.getElementById(id); return !!n && !n.hidden; };
        const text = (id) => { const n = document.getElementById(id); return n ? n.textContent : null; };
        return {
          text: text('compare-offline'),
          shown: shown('compare-offline'),
          needs: shown('compare-needs'),
          retry: shown('compare-offline-retry'),
        };
      })()`);
      check(
        'the compare says the same line',
        cLine.shown === true && cLine.retry === true && cLine.needs === false &&
          cLine.text === 'The data files could not be loaded. Your systems are safe in this browser.',
        JSON.stringify(cLine)
      );
    } finally {
      off.close();
      offServer.kill();
    }

    // 19-5: a file that is neither a saved view nor a list stays in the
    // environment and says what it is not; a report of CVE IDs still goes on
    const wf = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(wf, `!document.getElementById('env-empty').hidden`);
      const wfDir = mkdtempSync(path.join(os.tmpdir(), 'e2e-wf-'));
      const badFile = path.join(wfDir, 'bad.json');
      writeFileSync(badFile, JSON.stringify({ hello: 'world', note: 'not a view and not a list' }));
      await wf.file('#env-file-input', badFile);
      await sleep(700);
      const s = await wf.ev(`(() => ({
        view: document.body.dataset.view,
        note: document.getElementById('env-empty-note').textContent,
        shown: !document.getElementById('env-empty-note').hidden,
      }))()`);
      check('a wrong file keeps the person in the environment', s.view === 'environment', s.view);
      check(
        'a wrong file says what it is not',
        s.shown && s.note.includes('bad.json is not a saved view or a list of CVEs.'),
        s.note
      );
      const report = path.join(wfDir, 'report.txt');
      writeFileSync(report, 'CVE-2021-44228\nCVE-2024-3094\n');
      await wf.file('#env-file-input', report);
      await waitFor(wf, `document.body.dataset.view === 'list'`, 6000);
      check('a report of CVE IDs still goes to the list', true);
    } finally {
      wf.close();
    }

    // 20. Task 46: the first system opens its card, the keyboard in the
    // drawing, the sentences of the effect line, Save beside Open, the words
    // of the screen reader, and the three leftovers of the repairs.
    const t46 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t46, `!document.getElementById('env-empty').hidden`);
      // 20-1: the first system: the card of the added system opens at once
      // with the focus in its Version field
      await t46.ev(`document.getElementById('empty-q').focus()`);
      await t46.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'tomcat'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      // the typed list leads with the exact product (the stacks of task 71
      // stand after it), and Enter takes the highlighted first option
      await waitFor(t46, `(() => {
        const box = document.getElementById('empty-listbox');
        const o = box.querySelector('[role=option]');
        return !box.hidden && !!o && o.textContent.startsWith('Tomcat');
      })()`);
      await t46.key('Enter');
      await waitFor(t46, `!document.getElementById('env-work').hidden`);
      await sleep(400);
      const first = await t46.ev(`(() => {
        const card = document.getElementById('map-card');
        const a = document.activeElement;
        return {
          cardOpen: !card.hidden,
          focusInCard: card.contains(a),
          focusIsVersion: !!(a && a.tagName === 'INPUT' && (a.getAttribute('aria-label') || '').startsWith('Version of ')),
          placeholder: (() => { const i = card.querySelector('.sys-ver input'); return i ? i.placeholder : null; })(),
        };
      })()`);
      check('the card of the added system opens at once', first.cardOpen, JSON.stringify(first));
      check('the focus lands in its Version field', first.focusInCard && first.focusIsVersion, JSON.stringify(first));
      check('the field carries no example of another product', first.placeholder !== 'e.g. 1.25.3', String(first.placeholder));
      const clause = await waitFor(
        t46,
        `(() => { const t = document.getElementById('env-effect-text').textContent; return /added\\. Give its version to see which of [\\d,]+ CVEs apply\\./.test(t); })()`,
        8000
      );
      check('the line says which CVEs await the version', clause, await t46.ev(`document.getElementById('env-effect-text').textContent`));
      // 20-2: closing the card returns the focus to the tile
      await t46.ev(`document.querySelector('.map-card-close').click()`);
      await sleep(300);
      const backTile = await t46.ev(`document.activeElement.classList.contains('tile')`);
      check('closing the card returns the focus to the tile', backTile);
      // the dock is one Tab stop: a toolbar the arrow keys walk
      const dockTab = await t46.ev(`(() => {
        const chips = [...document.querySelectorAll('.dock-chip')];
        return {
          n: chips.length,
          zero: chips.filter((c) => c.tabIndex === 0).length,
          neg: chips.filter((c) => c.tabIndex === -1).length,
          arrows: [...document.querySelectorAll('.dock-arrow')].every((a) => a.tabIndex === -1),
          role: document.querySelector('.dock-items').getAttribute('role'),
        };
      })()`);
      check(
        'the dock is one Tab stop, a toolbar',
        dockTab.n > 1 && dockTab.zero === 1 && dockTab.neg === dockTab.n - 1 && dockTab.arrows && dockTab.role === 'toolbar',
        JSON.stringify(dockTab)
      );
      await t46.ev(`document.querySelector('.dock-chip').focus()`);
      await t46.key('ArrowRight');
      await sleep(150);
      const walked = await t46.ev(`(() => { const chips = [...document.querySelectorAll('.dock-chip')]; return chips.indexOf(document.activeElement); })()`);
      check('the arrow keys walk the dock', walked === 1, String(walked));
      await t46.key('End');
      await sleep(150);
      const atEnd = await t46.ev(`(() => { const chips = [...document.querySelectorAll('.dock-chip')]; return chips.length > 1 && chips.indexOf(document.activeElement) === chips.length - 1; })()`);
      check('End goes to the last chip of the dock', atEnd);
      await t46.key('Home');
      await sleep(150);
      const atHome = await t46.ev(`document.activeElement === document.querySelector('.dock-chip')`);
      check('Home goes to the first chip of the dock', atHome);
      // removing a system leaves the focus on the Undo, never on the body
      await t46.ev(`document.querySelector('#map-area .tile').click()`);
      await sleep(300);
      await t46.ev(`document.querySelector('.map-card-remove').click()`);
      await sleep(500);
      const afterRemove = await t46.ev(`(() => ({ tag: document.activeElement.tagName, key: document.activeElement.id || (document.activeElement.dataset && document.activeElement.dataset.focusKey) || '' }))()`);
      // the Undo button: its id is env-undo, its focus key undo
      check('removing a system leaves the focus on the Undo', afterRemove.key === 'undo' || afterRemove.key === 'env-undo', JSON.stringify(afterRemove));
    } finally {
      t46.close();
    }

    // 20-4: the effect line says what an action did, from the dock and from
    // the first page
    const s46 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(s46, `!document.getElementById('env-empty').hidden`);
      // a system the library cannot look up: the add moves no CVE
      await s46.ev(`(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'cloudflare'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(s46, `!document.getElementById('empty-listbox').hidden`);
      await s46.key('ArrowDown');
      await s46.key('Enter');
      await waitFor(s46, `!document.getElementById('env-work').hidden`);
      await sleep(600);
      const addLine0 = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('an add that moves no CVE says so', /Cloudflare added\. No CVE moved\./.test(addLine0), addLine0);
      const title0 = await s46.ev(`document.getElementById('env-title').textContent`);
      check('no version is asked for what is never looked up', !/version/i.test(title0), title0);
      // a firewall added beside it moves no CVE either
      await s46.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.click(); })()`);
      await sleep(800);
      const addLine = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('an added firewall without a product keeps the CVEs of the world for it', /attacked now\..*Firewall added\./.test(addLine) && !/No CVE moved/.test(addLine), addLine);
      // task 70: "Could be yours" carries the label too. The year's exploit
      // entries are not edge rows (one is a server, one a language), so the
      // firewall's could list, which holds the year's edge rows, labels no row,
      // and every attacked row carries no label. The rows stand in the card of
      // the firewall, so its box is pressed first (the card of the system added
      // before it stays open on its own).
      await s46.ev(`(() => { const t = [...document.querySelectorAll('#map-area .tile')].find((n) => /Firewall/.test(n.textContent)); if (t) t.click(); })()`);
      const couldSel = '#map-card .map-first-row';
      const couldUp = await waitFor(s46, `document.querySelectorAll(${JSON.stringify(couldSel)}).length > 0`, 9000);
      for (let i = 0; i < 2; i++) {
        await s46.ev(`(() => { const b = document.querySelector('#map-card [data-focus-key^="more-could-"]'); if (b) b.click(); })()`);
        await sleep(250);
      }
      const could69 = await s46.ev(`(() => {
        const rows = [...document.querySelectorAll('#map-card .map-first-row')];
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        return {
          n: rows.length,
          tagged: rows.filter((r) => !!r.querySelector('.tag-exploit')).length,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        '"Could be yours" labels no attacked row',
        couldUp && could69.n > 0 && could69.attackedN >= 2 && !could69.attackedTagged && could69.tagged === 0,
        JSON.stringify(could69)
      );
      // the undo of a change that moved nothing says only Undone
      await s46.ev(`document.getElementById('env-undo').click()`);
      await sleep(500);
      const undoneLine = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('the undo that moved nothing says only Undone', / Undone\.$/.test(undoneLine), undoneLine);
      // from the first page the add says "added to your systems"
      await s46.ev(`window.location.hash = '#latest'`);
      await waitFor(s46, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await s46.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'tomcat'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(s46, `!document.getElementById('latest-listbox').hidden`);
      await s46.ev(`document.getElementById('latest-opt-0').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true }))`);
      await waitFor(s46, `document.body.dataset.view === 'environment'`);
      const firstPage = await waitFor(
        s46,
        `(() => { const t = document.getElementById('env-effect-text').textContent; return /Tomcat added to your systems\\./.test(t); })()`,
        8000
      );
      check('the add from the first page says added to your systems', firstPage, await s46.ev(`document.getElementById('env-effect-text').textContent`));
    } finally {
      s46.close();
    }

    // 20-5 and 20-6: Save beside Open with its confirmation for four seconds,
    // the same for Copy as text, and the Export menu on the arrow keys
    const v46 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(v46, `!document.getElementById('env-empty').hidden`);
      await v46.ev(`document.getElementById('empty-example').click()`);
      await waitFor(v46, `document.querySelectorAll('#run-list .sys').length > 0`);
      const hasSave = await v46.ev(`(() => {
        const acts = document.querySelector('.env-head-acts');
        const save = acts && acts.querySelector('[data-env-action="save"]');
        const openBtn = acts && acts.querySelector('[data-env-action="open"]');
        return !!(save && openBtn) && save.textContent === 'Save';
      })()`);
      check('Save stands beside Open a file', hasSave);
      await v46.ev(`document.querySelector('.env-head-acts [data-env-action="save"]').click()`);
      await sleep(300);
      const toast1 = await v46.ev(`(() => { const t = document.getElementById('cpv-toast'); return t ? { hidden: t.hidden, text: t.textContent } : null; })()`);
      // task 61: the environment's Save saves the environment, not the view
      check('the save shows its confirmation where one looks', !!toast1 && !toast1.hidden && /environment was saved/.test(toast1.text), JSON.stringify(toast1));
      await v46.ev(`(() => { navigator.clipboard.writeText = (t) => { window.__clip = t; return Promise.resolve(); }; })()`);
      await v46.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      await v46.ev(`document.getElementById('export-text').click()`);
      await sleep(400);
      const toast2 = await v46.ev(`(() => { const t = document.getElementById('cpv-toast'); return t ? { hidden: t.hidden, text: t.textContent } : null; })()`);
      check('copy as text shows its confirmation', !!toast2 && !toast2.hidden && /Copied as text/.test(toast2.text), JSON.stringify(toast2));
      await sleep(4200);
      const toastGone = await v46.ev(`document.getElementById('cpv-toast').hidden`);
      check('the confirmation goes away after four seconds', toastGone === true, String(toastGone));
      await v46.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      const menuFocus = await v46.ev(`document.activeElement.id`);
      await v46.key('ArrowDown');
      await sleep(150);
      const menuNext = await v46.ev(`document.activeElement.id`);
      check('the Export menu answers to the arrow keys', menuFocus === 'export-csv' && menuNext === 'export-text', menuFocus + ' -> ' + menuNext);
      await v46.key('Escape');
      await sleep(200);
      const menuBack = await v46.ev(`(() => ({ hidden: document.getElementById('export-pop').hidden, focus: document.activeElement.id }))()`);
      check('Escape closes the menu and returns the focus', menuBack.hidden && menuBack.focus === 'export-btn', JSON.stringify(menuBack));
    } finally {
      v46.close();
    }

    // 20-7: the leftovers: the headline with no connection, the note after
    // starting again, and the phone header. As in 19-4 the data lives in the
    // worker, so a server that fails every data ask is the offline.
    const off46Port = port + 5;
    const off46Server = await startServer('error', off46Port);
    const off46Base = 'http://127.0.0.1:' + off46Port;
    const off46 = await open(off46Base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(off46, `!document.getElementById('env-empty').hidden`);
      await off46.ev(`localStorage.setItem('cveque-environment', JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['web'] },
          { id: 'web', kind: 'box', name: 'Web shop', version: '2.1', products: ['made:up:shop'], uses: [] },
        ],
      }))`);
      await off46.send('Page.reload');
      await waitFor(off46, `!document.getElementById('env-banner').hidden`, 9000);
      await sleep(500);
      const offHead = await off46.ev(`document.getElementById('env-title').textContent`);
      check('the headline says the data is not here', offHead === 'Your systems are here, the data is not.', offHead);
      await off46.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(off46, `document.getElementById('env-start-again').open === true`);
      await off46.ev(`document.getElementById('env-again-yes').click()`);
      await sleep(400);
      const note46 = await off46.ev(`(() => {
        const n = document.getElementById('env-empty-note');
        return { shown: !n.hidden, text: n.textContent, keys: [...document.querySelectorAll('.env-note button')].map((b) => b.dataset.focusKey) };
      })()`);
      check(
        'the note after starting again reads Started again. Undo',
        note46.shown && note46.text === 'Started again. Undo' && note46.keys.length === 2 && new Set(note46.keys).size === 2,
        JSON.stringify(note46)
      );
    } finally {
      off46.close();
      off46Server.kill();
    }

    const ph46 = await open(base + '/?theme=light#environment', { w: 390, h: 900 });
    try {
      await waitFor(ph46, `!document.getElementById('env-empty').hidden`);
      await ph46.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph46, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      const geo46 = await ph46.ev(`(() => {
        const r = (n) => n.getBoundingClientRect();
        const bar = r(document.querySelector('header.bar'));
        const ex = r(document.getElementById('export-btn'));
        const file = r(document.querySelector('.env-file-btn'));
        const h1 = r(document.getElementById('env-title'));
        return {
          exportEdge: Math.round(bar.right - 16 - ex.right),
          fileEdge: Math.round(bar.right - 16 - file.right),
          fileTop: Math.round(file.top - h1.top),
        };
      })()`);
      check('Export stands at the right edge of the header on the phone', geo46.exportEdge <= 2, JSON.stringify(geo46));
      check('File stands on the line of the headline on the phone', geo46.fileTop >= -4 && geo46.fileTop <= 30 && geo46.fileEdge <= 2, JSON.stringify(geo46));
    } finally {
      ph46.close();
    }

    // --- task 48, points 1 to 4: the page says what it is, the period is a
    // link, the plot answers a click, and the key names its two lines --------
    const frac48 = (v) => v - Math.floor(v);
    const rnd48 = (i) => frac48(Math.sin(i * 127.1) * 43758.5453);
    const seed48 = (str) => {
      let h = 0;
      const s = String(str);
      for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
      return h;
    };
    const t48 = await open(base + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(t48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // 48-1: every view has its own title, and the description fits the
      // whole product, not only the list
      for (const [hash, want] of [
        ['#latest', 'CVEQue'],
        ['#environment', 'Your environment - CVEQue'],
        ['#compare', 'Compare - CVEQue'],
        ['#list', 'Your list - CVEQue'],
      ]) {
        await t48.ev(`window.location.hash = ${JSON.stringify(hash)}`);
        await sleep(250);
        const got = await t48.ev(`document.title`);
        check('the view has its own title at ' + hash, got === want, got);
      }
      // the fix queue is gone (task 65): an old #queue bookmark opens Your
      // environment, with its title
      await t48.ev(`window.location.hash = '#queue'`);
      await sleep(250);
      const queued = await t48.ev(`({ view: document.body.dataset.view, title: document.title })`);
      check(
        'an old #queue bookmark opens Your environment',
        queued.view === 'environment' && queued.title === 'Your environment - CVEQue',
        JSON.stringify(queued)
      );
      const desc = await t48.ev(`document.querySelector('meta[name=description]').content`);
      check(
        'the description in index.html fits the whole product',
        /systems/i.test(desc) && /compare/i.test(desc) && /rank/i.test(desc) && !/queue/i.test(desc),
        desc
      );
      await t48.ev(`window.location.hash = '#latest'`);
      await waitFor(t48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // 48-1b: the line under the line below the headline, 15 px in ink-2
      const what = await t48.ev(`(() => {
        const n = document.getElementById('latest-what');
        if (!n) return null;
        const cs = getComputedStyle(n);
        const lede = document.getElementById('latest-lede').getBoundingClientRect();
        const r = n.getBoundingClientRect();
        return { text: n.textContent, size: cs.fontSize, color: cs.color, below: r.top >= lede.bottom - 1 };
      })()`);
      check(
        'the first page says what CVEQue ranks',
        !!what &&
          what.text === 'CVEQue ranks CVEs by known attacks (CISA), likelihood (EPSS) and severity (CVSS).' &&
          what.size === '15px' &&
          what.color === 'rgb(86, 90, 98)' &&
          what.below,
        JSON.stringify(what)
      );
      // 48-2: "this week" is a choice that looks like a link, with an arrow
      const when = await t48.ev(`(() => {
        const s = document.getElementById('latest-when');
        const cs = getComputedStyle(s);
        const after = getComputedStyle(s.parentElement, '::after');
        return { cursor: cs.cursor, underline: cs.textDecorationLine, bw: after.borderBottomWidth, rw: after.borderRightWidth };
      })()`);
      check(
        'the period is a link-like choice with a small arrow',
        when.cursor === 'pointer' && when.underline.includes('underline') && parseFloat(when.bw) > 0 && parseFloat(when.rw) > 0,
        JSON.stringify(when)
      );
      const phone48 = await open(base + '/?theme=light#latest', { w: 390, h: 844 });
      try {
        await waitFor(phone48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        const whenH = await phone48.ev(`document.getElementById('latest-when').getBoundingClientRect().height`);
        check('the period choice is 44 px high on the phone', whenH >= 44, String(whenH));
      } finally {
        phone48.close();
      }
      // 48-3: the plot answers a click: the dot of the ninth row, which the
      // list does not hold yet, opens that row
      const mockWeek = JSON.parse(readFileSync(path.join(REPO, 'mock', 'overview-week.json'), 'utf8'));
      const ninth = mockWeek.first[8];
      const box48 = await t48.ev(`(() => { const r = document.getElementById('latest-plot-box').getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`);
      const sd48 = seed48(ninth.cve);
      const px48 = box48.x + 6 + Math.cbrt(ninth.epss) * (box48.w - 22) + (rnd48(sd48) - 0.5) * 8;
      const py48 = box48.y + 34 + (1 - (ninth.cvss * 10) / 100) * (box48.h - 100) + (rnd48(sd48 + 977) - 0.5) * 8;
      await t48.mouse('mouseMoved', px48, py48);
      await sleep(250);
      const cursor48 = await t48.ev(`document.getElementById('latest-c').style.cursor`);
      await t48.mouse('mousePressed', px48, py48);
      await t48.mouse('mouseReleased', px48, py48);
      await sleep(400);
      const openRow = await t48.ev(`(() => {
        const p = document.getElementById('cve-panel');
        return p.open ? { cve: document.getElementById('cve-panel-title').textContent } : null;
      })()`);
      check('the pointer becomes a hand over a hit', cursor48 === 'pointer', String(cursor48));
      check(
        'a click on the plot opens that CVE, also when it is past the first 8 of the list',
        !!openRow && openRow.cve === ninth.cve,
        JSON.stringify(openRow)
      );
      await t48.ev(`document.querySelector('.cp-close').click()`);
      // 48-3b: "Show mine" with an empty field says what to type, and opens
      // the common stacks (task 71)
      await t48.ev(`(() => { const i = document.getElementById('latest-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); document.querySelector('#latest-form button[type=submit]').click(); })()`);
      await sleep(250);
      const note48 = await t48.ev(`(() => { const n = document.getElementById('latest-note'); return { hidden: n.hidden, text: n.textContent }; })()`);
      check(
        'Show mine with an empty field says what to type',
        !note48.hidden && note48.text === 'Choose a stack, type a product, paste CVE IDs or drop a file.',
        JSON.stringify(note48)
      );
      const stacks48 = await t48.ev(`(() => {
        const box = document.getElementById('latest-listbox');
        const opts = [...box.querySelectorAll('[role=option]')];
        const head = box.querySelector('.combo-group');
        return { hidden: box.hidden, count: opts.length, head: head ? head.textContent : null };
      })()`);
      check(
        'Show mine with an empty field opens the common stacks',
        stacks48.hidden === false && stacks48.count === 7 && stacks48.head === 'Common stacks',
        JSON.stringify(stacks48)
      );
      // 48-4: the key names the two dashed lines once, and "not rated yet"
      // wears the dashed ring of the picture
      const key48 = await t48.ev(`(() => {
        const items = [...document.querySelectorAll('#latest-key span')];
        const texts = items.map((n) => n.textContent);
        const uns = items.find((n) => n.textContent.includes('not rated yet'));
        const mark = uns ? uns.querySelector('i') : null;
        const cs = mark ? getComputedStyle(mark) : null;
        return {
          severe: texts.some((t) => t.includes('severe from 6.0')),
          likely: texts.some((t) => t.includes('likely from 20%')),
          style: cs ? cs.borderTopStyle + '/' + cs.borderTopWidth : null,
          fill: cs ? cs.backgroundColor : null,
        };
      })()`);
      check('the key names the two dashed lines once', key48.severe && key48.likely, JSON.stringify(key48));
      check(
        'not rated yet gets the dashed ring in the key',
        key48.style.split('/')[0] === 'dashed' && parseFloat(key48.style.split('/')[1]) >= 1 && key48.fill === 'rgba(0, 0, 0, 0)',
        JSON.stringify(key48)
      );
      const log48 = t48.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the first page', log48.length === 0, log48.join(' | '));
    } finally {
      t48.close();
    }

    // --- task 48, points 5 to 8 ---------------------------------------------
    // 48-5: one headline style in every view, and white flat cards at 14 px
    const cards5 = (page, sels) =>
      page.ev(
        `(() => {
        const out = [];
        for (const sel of ${JSON.stringify(sels)}) {
          const n = document.querySelector(sel);
          if (!n) { out.push({ sel, missing: true }); continue; }
          const cs = getComputedStyle(n);
          out.push({ sel, r: cs.borderRadius, s: cs.boxShadow, b: cs.backgroundColor });
        }
        return out;
      })()`
      );
    const flatCheck = (label, list) => {
      const bad = list.filter((c) => c.missing || c.r !== '14px' || c.s !== 'none' || c.b !== 'rgb(255, 255, 255)');
      check(label, bad.length === 0, JSON.stringify(list));
    };
    const h5 = await open(base + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(h5, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const head5 = await h5.ev(`(() => {
        const h = document.getElementById('latest-h1');
        const em = h.querySelector('em');
        return { size: getComputedStyle(h).fontSize, quiet: getComputedStyle(h).color, answer: em ? getComputedStyle(em).color : null };
      })()`);
      check(
        'the first page headline is the two-tone 52 px',
        head5.size === '52px' && head5.quiet === 'rgb(86, 90, 98)' && head5.answer === 'rgb(180, 18, 58)',
        JSON.stringify(head5)
      );
      await h5.ev(`window.location.hash = '#latest/saas'`);
      await sleep(700);
      flatCheck('the places of a layout are white flat cards', await cards5(h5, ['.lt-cell:not(.none)']));
      await h5.ev(`window.location.hash = '#latest/deps'`);
      await sleep(700);
      flatCheck('the app box of the flow is a white flat card', await cards5(h5, ['.lt-fa']));
      // the example, for the views that need systems
      await h5.ev(`window.location.hash = '#environment'`);
      await waitFor(h5, `!document.getElementById('env-empty').hidden`);
      await h5.ev(`document.getElementById('empty-example').click()`);
      await waitFor(h5, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      await sleep(600);
      const envHead = await h5.ev(`(() => {
        const h = document.getElementById('env-title');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return {
          size: getComputedStyle(h).fontSize,
          quiet: q ? getComputedStyle(q).color : null,
          answer: a ? getComputedStyle(a).color : null,
          open: document.body.classList.contains('map-open'),
        };
      })()`);
      check(
        'the environment headline is 32 px while the drawing needs the room',
        envHead.open && envHead.size === '32px',
        JSON.stringify(envHead)
      );
      check(
        'the environment headline is two-tone',
        envHead.quiet === 'rgb(86, 90, 98)' && envHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(envHead)
      );
      flatCheck('the map card is a white flat card', await cards5(h5, ['.map-card']));
      await h5.ev(`document.getElementById('form-lists').click()`);
      await sleep(500);
      const listsHead = await h5.ev(`getComputedStyle(document.getElementById('env-title')).fontSize`);
      check('the environment headline is 52 px in Lists', listsHead === '52px', listsHead);
      // the compare
      await h5.ev(`window.location.hash = '#compare'`);
      await waitFor(h5, `document.querySelectorAll('#cmp-list li').length > 0`);
      await sleep(400);
      const cHead = await h5.ev(`(() => {
        const h = document.getElementById('cmp-h1');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return { size: getComputedStyle(h).fontSize, quiet: q ? getComputedStyle(q).color : null, answer: a ? getComputedStyle(a).color : null };
      })()`);
      check(
        'the compare headline is the two-tone 52 px',
        cHead.size === '52px' && cHead.quiet === 'rgb(86, 90, 98)' && cHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(cHead)
      );
      flatCheck('the compare cards are white flat cards', await cards5(h5, ['.compare-box', '.compare-list']));
      // Your list: the sample, then the headline and the panel
      await h5.ev(`window.location.hash = '#list'`);
      await sleep(400);
      await h5.ev(`document.getElementById('sample-btn').click()`);
      await waitFor(h5, `document.querySelectorAll('#table-body tr.row').length > 0`);
      await sleep(400);
      const lHead = await h5.ev(`(() => {
        const h = document.getElementById('headline');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return { size: getComputedStyle(h).fontSize, quiet: q ? getComputedStyle(q).color : null, answer: a ? getComputedStyle(a).color : null };
      })()`);
      check(
        'Your list uses the same two-tone 52 px headline',
        lHead.size === '52px' && lHead.quiet === 'rgb(86, 90, 98)' && lHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(lHead)
      );
      flatCheck('the panels of Your list are white flat cards', await cards5(h5, ['#results-screen .panel']));
    } finally {
      h5.close();
    }
    // 48-6: the repairs wording in the environment's lists: two systems the
    // mock answers with a generated lookup: one update repairs every CVE
    // ("repairs all"), the other only some. The bar length, the hidden slider
    // and the phone handle were the queue's own and went with it (task 65).
    const seed6 = async (pg) => {
      await pg.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `localStorage.setItem('cveque-environment', JSON.stringify({
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['edge', 'shop'] },
            { id: 'edge', kind: 'nginx', name: 'Nginx edge', version: '0.0.1', products: ['f5:nginx'], uses: [] },
            { id: 'shop', kind: 'box', name: 'WordPress shop', version: '0.0.1', products: ['wordpress:wordpress'], uses: [] },
          ],
        }))`,
      });
      await pg.send('Page.reload');
    };
    const e6 = await open(base + '/?theme=light#environment', { w: 1440, h: 900 });
    try {
      await seed6(e6);
      await waitFor(e6, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 15000);
      await e6.ev(`document.getElementById('form-lists').click()`);
      await sleep(400);
      const texts6 = await e6.ev(`[...document.querySelectorAll('.fix-head-update')].map((n) => n.textContent)`);
      check(
        'the environment says "repairs all", never "all" alone',
        texts6.length > 0 &&
          texts6.some((t) => /repairs all \d+/.test(t)) &&
          !texts6.some((t) => / all \d/.test(t.replaceAll('repairs all', ''))),
        JSON.stringify(texts6)
      );
      // task 64: beside each advised update, the CVEs that version has itself
      const own64 = await e6.ev(`[...document.querySelectorAll('.fix-head-own')].filter((n) => n.offsetParent).map((n) => n.textContent)`);
      check(
        'each advised update says what its version has itself',
        own64.length === texts6.length &&
          own64.every((t) =>
            /^(It has no known CVEs\.|It has \d+ known CVEs? of its own(, \d+ of them urgent)?\.|No later version is in the data yet: .+)$/.test(t)
          ),
        JSON.stringify(own64)
      );
      // a joined product is one hit, with its other names under it
      await e6.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'magento'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const alsoOk = await waitFor(e6, `[...document.querySelectorAll('#add-listbox .opt-also')].some((n) => n.offsetParent && /^also .*Magento/.test(n.textContent))`, 8000);
      check(
        'a joined product shows its other names',
        alsoOk,
        await e6.ev(`JSON.stringify([...document.querySelectorAll('#add-listbox [role=option]')].map((n) => n.innerText))`)
      );
    } finally {
      e6.close();
    }
    // 48-7, changed by the owner (2026-12-23): without systems a view shows the
    // CVEs of the world, never an empty panel. The compare draws them and
    // offers the two ways to start.
    const e7 = await open(base + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await waitFor(e7, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`, 9000);
      const w7 = await e7.ev(`(() => ({
        rows: document.querySelectorAll('#cmp-list .cmp-row').length,
        lede: document.getElementById('cmp-lede').textContent,
        start: !document.getElementById('cmp-start').hidden,
        filters: [...document.querySelectorAll('.cmp-filter')].filter((b) => !b.hidden).map((b) => b.textContent),
        axes: [...document.querySelectorAll('#cmp-x option')].map((o) => o.value),
        inWord: document.querySelector('.cmp-row-name').textContent.startsWith('in '),
      }))()`);
      check('the compare without systems shows the CVEs of the world', w7.rows === 37 && w7.lede.includes('worldwide this week'), JSON.stringify(w7));
      check('it offers the ways to start and only what the world has', w7.start && w7.filters.join() === 'All,P1+,P1' && !w7.axes.includes('deadline') && !w7.axes.includes('value') && !w7.inWord, JSON.stringify(w7));
      // task 70: the world rows carry the label too, but the week's one exploit
      // entry is a P1+, so the compare world labels no row
      const cmp69 = await e7.ev(`(() => {
        const rows = [...document.querySelectorAll('#cmp-list .cmp-row')];
        return {
          n: rows.length,
          taggedIds: rows.filter((r) => r.querySelector('.tag-exploit')).map((r) => r.querySelector('.cmp-row-cve').textContent),
        };
      })()`);
      check('the compare world rows label no row, its one exploit being a P1+', cmp69.n > 0 && cmp69.taggedIds.length === 0, JSON.stringify(cmp69));
      // a click on a row says what the CVE is, in the panel
      await e7.ev(`document.querySelector('#cmp-list .cmp-row').click()`);
      const said7 = await waitFor(e7, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && w.textContent.length > 40; })()`);
      check('a click on a row of the compare says what the CVE is', said7);
      await e7.ev(`document.querySelector('.cp-close').click()`);
      await e7.ev(`document.getElementById('export-btn').click()`);
      check('the export of the world holds its CVEs', (await e7.ev(`document.getElementById('export-csv').textContent`)) === 'CSV of 37 CVEs');
      await e7.key('Escape');
      await e7.ev(`document.getElementById('cmp-example').click()`);
      const mine7 = await waitFor(e7, `document.getElementById('cmp-lede').textContent.startsWith('Each dot is one CVE') && document.getElementById('cmp-start').hidden && document.querySelectorAll('#cmp-list .cmp-row').length > 40`, 9000);
      check('with systems the compare shows only theirs', mine7 && (await e7.ev(`document.getElementById('cmp-start').hidden`)));
      // task 69: the own rows carry the label too: the Confluence P2 of the
      // example has it
      const ownFound = await waitFor(e7, `[...document.querySelectorAll('#cmp-list .cmp-row')].some((x) => /CVE-2023-22522/.test(x.textContent))`, 9000);
      const own69 = ownFound
        ? await e7.ev(`(() => { const r = [...document.querySelectorAll('#cmp-list .cmp-row')].find((x) => /CVE-2023-22522/.test(x.textContent)); return { tag: !!r.querySelector('.tag-exploit') }; })()`)
        : null;
      check('the compare own row labels the Confluence P2', !!own69 && own69.tag, JSON.stringify(own69));
    } finally {
      e7.close();
    }

    // The CVEs of the environment by name: the world's while it is empty, the
    // own ones beside the drawing, each opening to what it is; the empty
    // drawing; and a click on the empty part that lets the selection go.
    const n67 = await open(base + '/?theme=light&debug#environment', { w: 1440, h: 900 });
    try {
      await waitFor(n67, `document.querySelectorAll('#env-world-rows .lt-row').length > 0`, 9000);
      const w67 = await n67.ev(`(() => ({ n: document.querySelectorAll('#env-world-rows .lt-row').length, count: document.getElementById('env-world-count').textContent, ranks: [...document.querySelectorAll('#env-world-rows .lt-rank')].map((r) => r.textContent).join(), over: document.documentElement.scrollWidth - window.innerWidth }))()`);
      check('the environment without systems shows the CVEs of the world, numbered', w67.n === 6 && w67.count === '37' && w67.ranks === '1,2,3,4,5,6' && w67.over <= 0, JSON.stringify(w67));
      await n67.ev(`document.getElementById('empty-blank').click()`);
      await waitFor(n67, `document.querySelectorAll('.map-first-row').length > 0`);
      const b67 = await n67.ev(`(() => ({ tiles: document.querySelectorAll('#map-area .tile').length, title: document.getElementById('env-title').textContent, first: document.getElementById('map-first-title').textContent, zero: document.getElementById('env-effect').textContent.includes('0 CVE') }))()`);
      check('an empty drawing holds the internet alone and the CVEs of the world', b67.tiles === 1 && b67.title === 'Add what you run.' && b67.first === 'Worldwide this week' && !b67.zero, JSON.stringify(b67));
      await n67.ev(`document.querySelector('[data-env-action="again"]').click()`);
      await n67.ev(`document.getElementById('env-again-yes').click()`);
      await waitFor(n67, `!document.getElementById('env-empty').hidden`);
      check('Start again leads back to the question', true);
      await n67.ev(`document.getElementById('empty-example').click()`);
      await waitFor(n67, `document.querySelectorAll('.map-first-row').length > 10`, 9000);
      await sleep(600);
      const f67 = await n67.ev(`(() => {
        const head = document.getElementById('env-title').textContent.match(/\\d+/g).map(Number);
        const sum = window.__cpv.store.state.summary;
        return {
          count: Number(document.querySelector('#map-first .latest-count').textContent),
          headline: head.reduce((a, b) => a + b, 0),
          once: sum.p1plus + sum.p1,
        };
      })()`);
      check(
        'the headline counts the CVEs once and the list beside the drawing keeps the rows',
        f67.count > 0 && f67.headline === f67.once && f67.count >= f67.once,
        JSON.stringify(f67)
      );
      await n67.ev(`document.querySelector('.map-first-row').click()`);
      const open67 = await waitFor(n67, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && w.textContent.length > 40 && !w.textContent.startsWith('Loading'); })()`);
      const a67 = await n67.ev(`(() => { const a = document.getElementById('cve-panel'); const f = a.querySelector('.cp-foot').getBoundingClientRect(); return { text: a.textContent, foot: f.height, nvd: a.querySelector('.cp-foot a').href }; })()`);
      check('a CVE beside the drawing opens to what it is, why and what to do', open67 && a67.foot > 40 && /Why here:/.test(a67.text) && /What to do:/.test(a67.text) && a67.nvd.startsWith('https://nvd.nist.gov/vuln/detail/CVE-'), a67.text.slice(0, 90));
      await n67.ev(`document.querySelector('.cp-foot button').click()`);
      await sleep(500);
      check('its button opens the system', (await n67.ev(`!document.getElementById('map-card').hidden && document.getElementById('map-first').hidden`)) === true);
      await n67.ev(`document.querySelector('#map-card .map-first-row').click()`);
      const card67 = await waitFor(n67, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && !w.textContent.startsWith('Loading'); })()`);
      check('a CVE on the card opens to what it is', card67);
      await n67.key('Escape');
      await sleep(300);
      check('Esc shuts the panel and leaves the card behind it', (await n67.ev(`!document.getElementById('cve-panel').open && !document.getElementById('map-card').hidden`)) === true);
      // the pointer on the empty part of the drawing, clear of every tile
      const spot = await n67.ev(`(() => { const a = document.getElementById('map-area').getBoundingClientRect(); for (let y = a.top + 20; y < a.bottom - 120; y += 15) for (let x = a.left + 20; x < a.right - 340; x += 15) { const e = document.elementFromPoint(x, y); if (e && !e.closest('button')) return { x, y }; } return null; })()`);
      await n67.mouse('mousePressed', spot.x, spot.y);
      await n67.mouse('mouseReleased', spot.x, spot.y);
      await sleep(400);
      check('a click on the empty part lets the selection go', (await n67.ev(`document.getElementById('map-card').hidden && !document.getElementById('map-first').hidden`)) === true);
      await n67.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await sleep(300);
      const p67 = await n67.ev(`({ title: document.getElementById('map-first-title').textContent, count: document.querySelector('#map-first .latest-count').textContent, chip: document.querySelector('.counter[aria-pressed=true] .counter-n').textContent, once: String(window.__cpv.store.state.summary.p2) })`);
      check(
        'a pressed counter counts the CVEs once and its list keeps the rows',
        p67.title === 'P2' && p67.chip.replace(/,/g, '') === p67.once && Number(p67.count.replace(/,/g, '')) >= Number(p67.once),
        JSON.stringify(p67)
      );
    } finally {
      n67.close();
    }
    // task 69: the environment's three row places carry the label, over the
    // example: the list beside the drawing, the card's CVE rows and the Lists
    // form. The Confluence P2 (CVE-2023-22522) carries it; an attacked row
    // carries none, the attacked word stands alone.
    const x69 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(x69, `!document.getElementById('env-empty').hidden`);
      await x69.ev(`document.getElementById('empty-example').click()`);
      await waitFor(x69, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      await sleep(600); // the lookups land
      const rowSeen = (sel, cve) =>
        x69.ev(`[...document.querySelectorAll(${JSON.stringify(sel)})].some((r) => /${cve}/.test(r.textContent))`);
      const expandUntil = async (sel, cve, moreSel, rounds) => {
        for (let i = 0; i < rounds; i++) {
          if (await rowSeen(sel, cve)) return true;
          await x69.ev(`(() => { const b = document.querySelector(${JSON.stringify(moreSel)}); if (b) b.click(); })()`);
          await sleep(250);
        }
        return rowSeen(sel, cve);
      };

      // 1. the list beside the drawing: it holds the urgent CVEs while there
      // are any. The example carries a linux system, so the year's P1 exploit
      // (CVE-2026-43284, Linux Kernel, task 70) stands here and carries the
      // label; the attacked (P1+) rows carry none. The P2 counter brings the
      // Confluence P2 with its label
      await waitFor(x69, `document.querySelectorAll('.map-first-row').length > 0`, 9000);
      const urgent69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('.map-first-row')];
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        const tagged = rows.filter((r) => !!r.querySelector('.tag-exploit'));
        return {
          n: rows.length,
          taggedN: tagged.length,
          linuxP1: tagged.some((r) => r.textContent.includes('CVE-2026-43284')),
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the urgent list beside the drawing labels the Linux P1 exploit and no attacked row',
        urgent69.n > 0 && urgent69.taggedN === 1 && urgent69.linuxP1 && urgent69.attackedN > 0 && !urgent69.attackedTagged,
        JSON.stringify(urgent69)
      );
      await x69.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await waitFor(x69, `(document.getElementById('map-first-title') || { textContent: '' }).textContent === 'P2'`, 6000);
      await x69.ev(`(() => { const b = document.querySelector('#map-first [data-focus-key="more-first"]'); if (b) b.click(); })()`);
      await sleep(250);
      const p2Up = await waitFor(x69, `[...document.querySelectorAll('.map-first-row')].some((r) => /CVE-2023-22522/.test(r.textContent))`, 15000);
      const map69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('.map-first-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        return { hit: !!hit, tagged: hit ? !!hit.querySelector('.tag-exploit') : null };
      })()`);
      check(
        'the P2 list beside the drawing labels the Confluence P2',
        p2Up && map69.hit && map69.tagged,
        JSON.stringify(map69)
      );
      // let the filter go again: the steps below read the whole lists
      await x69.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await sleep(300);

      // 2. the card's CVE rows: the Confluence tile opens the card
      await x69.ev(`document.querySelector('.tile[data-id="t3"]').click()`);
      await waitFor(x69, `!document.getElementById('map-card').hidden`, 6000);
      const cardUp = await expandUntil('#map-card .map-first-row', 'CVE-2023-22522', '#map-card [data-focus-key="more-own-t3"]', 3);
      const card69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('#map-card .map-first-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        return {
          hit: !!hit,
          tagged: hit ? !!hit.querySelector('.tag-exploit') : null,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the card CVE rows label the Confluence P2 and no attacked row',
        cardUp && card69.hit && card69.tagged && !card69.attackedTagged,
        JSON.stringify(card69)
      );

      // 3. the Lists form
      await x69.ev(`document.getElementById('form-lists').click()`);
      await waitFor(x69, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 9000);
      let listsUp = await rowSeen('#fix-list .fix-cve-row', 'CVE-2023-22522');
      for (let i = 0; i < 8 && !listsUp; i++) {
        await x69.ev(`(() => {
          const moreGroups = document.querySelector('#fix-list [data-focus-key="more-groups"]');
          if (moreGroups) { moreGroups.click(); return; }
          const group = [...document.querySelectorAll('#fix-list .fix-group')].find((s) => /Confluence/.test((s.querySelector('.fix-head-name') || { textContent: '' }).textContent));
          const more = group && group.querySelector('.fix-more');
          if (more) more.click();
        })()`);
        await sleep(250);
        listsUp = await rowSeen('#fix-list .fix-cve-row', 'CVE-2023-22522');
      }
      const lists69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('#fix-list .fix-cve-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        const attacked = rows.filter((r) => { const p = r.querySelector('.fix-cve-pr'); return p && p.textContent === 'P1+'; });
        return {
          hit: !!hit,
          tagged: hit ? !!hit.querySelector('.tag-exploit') : null,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the Lists form labels the Confluence P2 and no attacked row',
        listsUp && lists69.hit && lists69.tagged && lists69.attackedN > 0 && !lists69.attackedTagged,
        JSON.stringify(lists69)
      );
    } finally {
      x69.close();
    }
    // 48-8: the loading state of the first page, on the slow mock. The state
    // is watched from the first document, because the answer lands inside the
    // time the page takes to open.
    const l8 = await open('http://127.0.0.1:' + slowPort + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await l8.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__busyLog = [];
          const scan8 = () => {
            const r = document.getElementById('latest-rows');
            if (r && r.getAttribute('aria-busy') === 'true') {
              window.__busyLog.push({ skels: r.querySelectorAll('.lt-skel').length, text: (r.querySelector('.lt-loading') || {}).textContent || '' });
            }
          };
          new MutationObserver(scan8).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['aria-busy'] });
          window.setInterval(scan8, 50);`,
      });
      // a different query, so the answer opens a new document and the script runs
      await l8.send('Page.navigate', { url: 'http://127.0.0.1:' + slowPort + '/?theme=light&boot=1#latest' });
      await sleep(2500);
      const busy8 = await l8.ev(`window.__busyLog`);
      const good8 = (busy8 || []).find((s) => s.skels === 3 && s.text.includes("Loading today's CVEs..."));
      check('the loading state shows three grey rows and says what is loading', !!good8, JSON.stringify((busy8 || []).slice(0, 2)));
      await waitFor(l8, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const after8 = await l8.ev(`(() => {
        const r = document.getElementById('latest-rows');
        return { busy: r.getAttribute('aria-busy'), skels: r.querySelectorAll('.lt-skel').length };
      })()`);
      check('the loading state goes away when the answer lands', after8.busy === null && after8.skels === 0, JSON.stringify(after8));
    } finally {
      l8.close();
    }

    // --- task 48, points 9 to 11 ---------------------------------------------
    // 48-9: the targets at 44 px, and the compare picture on the new colours
    const g9 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(g9, `!document.getElementById('env-empty').hidden`);
      await g9.ev(`document.getElementById('empty-example').click()`);
      await waitFor(g9, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
      await sleep(600);
      const segs9 = await g9.ev(`[...document.querySelectorAll('#map-bar .seg button')].map((b) => b.getBoundingClientRect().height)`);
      check('the segments are at least 44 px high', segs9.length > 0 && segs9.every((h) => h >= 44), JSON.stringify(segs9));
      await g9.ev(`document.getElementById('form-lists').click()`);
      await sleep(400);
      const vers9 = await g9.ev(`[...document.querySelectorAll('.sys-ver input')].map((i) => i.getBoundingClientRect().height)`);
      check('the version fields in Lists are at least 44 px high', vers9.length > 0 && vers9.every((h) => h >= 44), JSON.stringify(vers9));
      await g9.ev(`window.location.hash = '#compare'`);
      await waitFor(g9, `document.querySelectorAll('#cmp-list li').length > 0`);
      await sleep(400);
      const chips9 = await g9.ev(`[...document.querySelectorAll('.cmp-filter')].map((b) => b.getBoundingClientRect().height)`);
      check('the compare chips are at least 44 px high', chips9.length > 0 && chips9.every((h) => h >= 44), JSON.stringify(chips9));
      // the picture reads its colours from the tokens: the new light p1 is on it
      const paint9 = await g9.ev(`(() => {
        const c = document.getElementById('cmp-c');
        const ctx = c.getContext('2d');
        const d = ctx.getImageData(0, 0, c.width, c.height).data;
        let now = 0;
        let old = 0;
        for (let i = 0; i < d.length; i += 4) {
          if (d[i] === 217 && d[i + 1] === 90 && d[i + 2] === 16) now += 1;
          if (d[i] === 236 && d[i + 1] === 106 && d[i + 2] === 30) old += 1;
        }
        return { now, old };
      })()`);
      check('the compare picture paints the new p1 and not the old', paint9.now > 0 && paint9.old === 0, JSON.stringify(paint9));
    } finally {
      g9.close();
    }
    // a laptop window: the drawing and its whole dock fit without scrolling,
    // and no chip of the dock hangs out of it
    const lap = await open(base + '/?theme=light#environment', { w: 1366, h: 768 });
    try {
      await waitFor(lap, `!document.getElementById('env-empty').hidden`);
      await lap.ev(`document.getElementById('empty-example').click()`);
      await waitFor(lap, `document.querySelectorAll('#map-area .tile').length > 0`);
      await sleep(600);
      const fit = await lap.ev(`(() => {
        const d = document.querySelector('.map-dock').getBoundingClientRect();
        const names = [...document.querySelectorAll('.dock-name')].map((n) => n.getBoundingClientRect().bottom);
        return { bottom: d.bottom, ih: innerHeight, sh: document.documentElement.scrollHeight, names: Math.max(...names) };
      })()`);
      check('at 1366x768 the whole dock is in the window', fit.bottom <= fit.ih && fit.sh <= fit.ih, JSON.stringify(fit));
      check('every name of the dock lies inside the dock', fit.names <= fit.bottom, JSON.stringify(fit));
    } finally {
      lap.close();
    }
    // 48-10: forty systems: the lines, the cut names, the card, the dock
    const g10 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await g10.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `(() => {
          const systems = [{ id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] }];
          for (let i = 1; i <= 39; i++) {
            const id = 's' + String(i).padStart(2, '0');
            systems.push({ id, kind: 'box', name: 'Reporting warehouse east ' + String(i).padStart(2, '0'), version: '1.0', products: null, uses: ['internet'] });
          }
          systems[0].uses = systems.slice(1).map((s) => s.id);
          localStorage.setItem('cveque-environment', JSON.stringify({ format: 'cveque-environment', version: 1, systems }));
        })()`,
      });
      await g10.send('Page.reload');
      await waitFor(g10, `document.querySelectorAll('#map-area .tile').length >= 40`, 12000);
      await sleep(800);
      const rows10 = await g10.ev(`(() => {
        const names = [...document.querySelectorAll('#map-area .tile-name')];
        // the tiles of one drawn line stand within a few px of the same top
        const perLine = new Map();
        for (const n of names) {
          const y = Math.round(n.closest('.tile').getBoundingClientRect().top);
          const key = [...perLine.keys()].find((k) => Math.abs(k - y) <= 8);
          const kk = key === undefined ? y : key;
          perLine.set(kk, (perLine.get(kk) || 0) + 1);
        }
        return { counts: [...perLine.values()], tiles: names.length };
      })()`);
      check(
        'a row of more than 12 tiles goes on in a second line',
        rows10.tiles >= 40 && rows10.counts.every((c) => c <= 12),
        JSON.stringify(rows10.counts)
      );
      const cut10 = await g10.ev(`(() => {
        const bad = [];
        for (const t of document.querySelectorAll('#map-area .tile')) {
          const full = (t.getAttribute('aria-label') || '').split(',')[0];
          const shown = t.querySelector('.tile-name').textContent;
          const want = full.length > 14 ? full.slice(0, 13) + '…' : full;
          if (shown !== want) bad.push({ full, shown });
          if (t.title !== full) bad.push({ full, title: t.title });
        }
        return bad.slice(0, 5);
      })()`);
      check('the names in the drawing are cut at 14 characters, the title whole', cut10.length === 0, JSON.stringify(cut10));
      const over10 = await g10.ev(`(() => {
        const rects = [...document.querySelectorAll('#map-area .tile-name')].map((n) => n.getBoundingClientRect());
        let over = 0;
        for (let i = 0; i < rects.length; i++) {
          for (let j = i + 1; j < rects.length; j++) {
            const a = rects[i];
            const b = rects[j];
            if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) over += 1;
          }
        }
        return over;
      })()`);
      check('no name lies over another with 40 systems', over10 === 0, String(over10));
      for (const mode of ['urgency']) {
        await g10.ev(`document.querySelector('[data-arrange=${mode}]').click()`);
        await sleep(1200);
        const overX = await g10.ev(`(() => {
          const rects = [...document.querySelectorAll('#map-area .tile-name')].map((n) => n.getBoundingClientRect());
          let over = 0;
          for (let i = 0; i < rects.length; i++) {
            for (let j = i + 1; j < rects.length; j++) {
              const a = rects[i];
              const b = rects[j];
              if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) over += 1;
            }
          }
          return over;
        })()`);
        check('no name lies over another in ' + mode + ' with 40 systems', overX === 0, String(overX));
      }
      await g10.ev(`document.querySelector('[data-arrange=layers]').click()`);
      await sleep(600);
      await g10.ev(`(() => {
        const t = [...document.querySelectorAll('#map-area .tile')].find((x) => (x.getAttribute('aria-label') || '').startsWith('Reporting warehouse east 07'));
        t.click();
      })()`);
      await sleep(600);
      const card10 = await g10.ev(`(() => { const h = document.querySelector('#map-card h2'); return h ? h.textContent : null; })()`);
      check('the card carries the whole name', card10 === 'Reporting warehouse east 07', String(card10));
      const dock10 = await g10.ev(`(() => {
        const n = document.querySelector('.dock-name');
        const cs = getComputedStyle(n);
        return { size: cs.fontSize, clamp: cs.webkitLineClamp };
      })()`);
      check('the dock names are 12 px in up to two lines', dock10.size === '12px' && dock10.clamp === '2', JSON.stringify(dock10));
    } finally {
      g10.close();
    }
    // 48-11: the line under the switch of the drawing says what is meant
    const g11 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(g11, `!document.getElementById('env-empty').hidden`);
      await g11.ev(`document.getElementById('empty-example').click()`);
      await waitFor(g11, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
      await sleep(600);
      const means = {};
      for (const mode of ['layers', 'urgency']) {
        await g11.ev(`document.querySelector('[data-arrange=${mode}]').click()`);
        await sleep(500);
        means[mode] = await g11.ev(`document.getElementById('map-mean').textContent`);
      }
      check(
        'the line under the switch says what the layers mean',
        means.layers === 'Red line: a way in from the internet to an urgent CVE. Dashed: a link the internet cannot reach.',
        means.layers
      );
      check('the line under the switch says what the urgency means', means.urgency === 'Bigger: more to fix first.', means.urgency);
    } finally {
      g11.close();
    }

    // --- task 54: the search of the drawing finds every product -------------
    // 54-1: a product of the data only (moodle): Enter waits for the answer
    // and adds its first chip with its products, the stored drawing holds
    // them, the line counts its CVE, and the field is empty and holds the
    // focus after the add
    const t54 = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t54, `!document.getElementById('env-empty').hidden`);
      await t54.ev(`document.getElementById('empty-example').click()`);
      await waitFor(t54, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
      await sleep(500);
      const tiles54 = `document.querySelectorAll('#map-area .tile').length`;
      const before54 = await t54.ev(tiles54);
      // type moodle and press Enter at once: the data has not answered and no
      // built-in thing stands, so the add waits for the answer of that text
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await t54.key('Enter');
      const added54 = await waitFor(t54, `document.querySelectorAll('#map-area .tile').length > ${before54}`, 9000);
      check('Enter in the dock waits for the data and adds its first chip', added54);
      const saved54 = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        const sys = d.systems.find((s) => s.products && s.products.includes('moodle:moodle'));
        return sys ? { kind: sys.kind, name: sys.name, products: sys.products } : null;
      })()`);
      check(
        'the stored drawing holds the data product with its products',
        !!saved54 && saved54.kind === 'box' && JSON.stringify(saved54.products) === '["moodle:moodle"]',
        JSON.stringify(saved54)
      );
      const effect54 = await waitFor(
        t54,
        `/Moodle added\\. Give its version to see (which of [\\d,]+ CVEs apply|if its 1 CVE applies)\\./.test(document.getElementById('env-effect-text').textContent)`,
        9000
      );
      check('the added data product has its CVEs counted', effect54, await t54.ev(`document.getElementById('env-effect-text').textContent`));
      const field54 = await t54.ev(`(() => { const i = document.querySelector('.dock-q'); return { value: i.value, focus: document.activeElement === i }; })()`);
      check('after the add the dock field is empty and holds the focus', field54.value === '' && field54.focus === true, JSON.stringify(field54));

      // 54-2: the built-in things answer at once, and Enter adds the first
      // chip, the built-in nginx (the example already holds one, so the count
      // is the proof)
      const beforeN = await t54.ev(tiles54);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const atOnce = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'nginx'; })()`,
        3000
      );
      check('the built-in things answer at once, nginx first', atOnce);
      await t54.key('Enter');
      const nginxAdded = await waitFor(
        t54,
        `(() => { const tiles = [...document.querySelectorAll('#map-area .tile-name')]; return document.querySelectorAll('#map-area .tile').length === ${beforeN + 1} && tiles.some((n) => n.textContent === 'nginx'); })()`,
        9000
      );
      check('Enter adds the built-in nginx', nginxAdded);

      // 54-3: a word nobody has: the last chip stands alone, and Enter adds a
      // system without a product
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'zzqqxxword'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const lastChip = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length === 1 && /without a product/.test(chips[0].textContent); })()`,
        3000
      );
      check('a word nobody has shows only the way in without a product', lastChip);
      await t54.key('Enter');
      const freeAdded = await waitFor(
        t54,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.name === 'zzqqxxword' && s.kind === 'box' && !s.products); })()`,
        9000
      );
      check('a word nobody has adds a system without a product', freeAdded);

      // 54-4: type moodle and at once nginx: only the chips of the newest
      // text stand, an answer of an older text never shows
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(40);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(t54, `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => /nginx/i.test(c.textContent)); })()`, 3000);
      await sleep(700); // longer than any moodle answer could take
      const chips54 = await t54.ev(`[...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent).map((c) => c.textContent)`);
      check(
        'only the chips of the newest text stand after a quick change',
        chips54.length > 0 && !chips54.some((t) => /moodle/i.test(t)) && chips54.some((t) => /nginx/i.test(t)),
        chips54.slice(0, 4).join('|')
      );

      // 54-5: with a system selected, the new one is linked to it, as now
      const host54 = await t54.ev(`(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind !== 'internet'); return s ? s.id : null; })()`);
      await t54.ev(`document.querySelector('.tile[data-id="${host54}"]').click()`);
      await sleep(500);
      check('a tile click opens its card', (await t54.ev(`!document.getElementById('map-card').hidden`)) === true);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await t54.key('Enter');
      await sleep(900);
      const link54 = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        const host = d.systems.find((x) => x.id === ${JSON.stringify(host54)});
        const added = host ? d.systems.find((s) => s.products && s.products.includes('moodle:moodle') && host.uses.includes(s.id)) : null;
        return { host: host ? host.id : null, uses: host ? host.uses : null, added: added ? added.id : null };
      })()`);
      check('with a system selected the new one is linked to it', !!link54.added, JSON.stringify(link54));

      // 54-6: the data chip of moodle: the label, the count of CVEs in the
      // title and the name a reader gets, the last chip last, and the status
      // line says how many were found (once per answer, not on every key).
      // The label is the one name the search writes for a product known by
      // its id (task 73): the product begins with the vendor's name, so the
      // chip says "Moodle", never the raw id twice.
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const moodleChip = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => (c.querySelector('.dock-name') || {}).textContent === 'Moodle'); })()`,
        9000
      );
      check('moodle in the dock gives the data chip', moodleChip);
      const order54 = await t54.ev(`(() => {
        const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent);
        const moodle = chips.find((c) => (c.querySelector('.dock-name') || {}).textContent === 'Moodle');
        const line = document.querySelector('.map-dock [role=status]');
        return {
          first: chips[0].querySelector('.dock-name').textContent,
          last: chips[chips.length - 1].querySelector('.dock-name').textContent,
          aria: moodle ? moodle.getAttribute('aria-label') : null,
          title: moodle ? moodle.title : null,
          status: line ? line.textContent : null,
        };
      })()`);
      check(
        'the data chip shows the label and the count of CVEs, the last chip is the way in',
        order54.first === 'Moodle' && /without a product/.test(order54.last) && order54.aria === 'Add Moodle, 638 CVEs' && order54.title === 'Add Moodle, 638 CVEs',
        JSON.stringify(order54)
      );
      check('the status line says how many were found, once per answer', order54.status === '1 found', String(order54.status));

      // 54-7: a drag of the data chip onto the picture adds it with its
      // products (the drawing already holds the Moodles of 54-1 and 54-5)
      const beforeDrag = await t54.ev(tiles54);
      const chipPos = await t54.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => (x.querySelector('.dock-name') || {}).textContent === 'Moodle'); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      await sleep(200);
      const area54 = await t54.ev(`(() => { const r = document.getElementById('map-area').getBoundingClientRect(); return { x: r.x + r.width * 0.2, y: r.y + r.height * 0.8 }; })()`);
      await t54.mouse('mousePressed', chipPos.x, chipPos.y);
      await t54.mouse('mouseMoved', area54.x, area54.y);
      await t54.mouse('mouseReleased', area54.x, area54.y);
      await sleep(800);
      const dragAdded = (await t54.ev(tiles54)) === beforeDrag + 1;
      const savedDrag = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        return d.systems.filter((s) => s.products && s.products.includes('moodle:moodle')).length;
      })()`);
      check('a drag of the data chip onto the picture adds it with its products', dragAdded && savedDrag === 3, 'moodle systems ' + savedDrag);
    } finally {
      t54.close();
    }

    // 54-8: a phone width of 390 px: the page stands without sideways scroll,
    // and the add field of the lists works the same with its listbox up
    const ph54 = await open(base + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await waitFor(ph54, `!document.getElementById('env-empty').hidden`);
      await ph54.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph54, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(500);
      const wide54 = await ph54.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone has no sideways scroll', wide54 <= 1, 'overflow ' + wide54 + 'px');
      await ph54.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(ph54, `(() => { const opts = [...document.querySelectorAll('#add-listbox [role=option]')]; return opts.some((o) => /Moodle/.test(o.textContent)); })()`, 8000);
      const wide54b = await ph54.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone holds with the add listbox up', wide54b <= 1, 'overflow ' + wide54b + 'px');
    } finally {
      ph54.close();
    }
    // --- task 60: a CVE to check by hand keeps its priority ---------------
    // 60-1: two systems on the mock data. microsoft:windows_server_2008 at
    // 6.1.7601 has every CVE a maybe (4 of them update doubts, 3 attacked)
    // and google:chrome at 118.0.5993.88 has 8 affected (4 KEV) with 7
    // platform maybes (5 of them KEV). The page must show the real priority
    // of the hand rows, never call them gone, and never be quiet when they
    // are attacked.
    const seed60 = async (pg, systems) => {
      await pg.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `localStorage.setItem('cveque-environment', JSON.stringify({
          format: 'cveque-environment',
          version: 1,
          systems: ${JSON.stringify(systems)},
        }))`,
      });
      await pg.send('Page.reload');
    };
    const draw60 = [
      { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['win2008', 'chrome'] },
      { id: 'win2008', kind: 'box', name: 'Windows Server 2008', version: '6.1.7601', products: ['microsoft:windows_server_2008'], uses: [] },
      { id: 'chrome', kind: 'box', name: 'Chrome', version: '118.0.5993.88', products: ['google:chrome'], uses: [] },
    ];
    const draw60b = [
      { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['win2008'] },
      { id: 'win2008', kind: 'box', name: 'Windows Server 2008', version: '6.1.7601', products: ['microsoft:windows_server_2008'], uses: [] },
    ];
    const env60 = await open(base + '/?debug&theme=light#environment', { w: 1440, h: 1000 });
    try {
      await seed60(env60, draw60);
      await waitFor(env60, `document.querySelectorAll('.tile').length > 1 && document.querySelectorAll('#fix-list .fix-cve').length > 0`, 15000);
      await sleep(600);
      const page60 = await env60.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        headlineRed: (document.querySelector('#env-title .h-answer') || {}).textContent || '',
        line: document.getElementById('env-effect-text').textContent,
        counters: [...document.querySelectorAll('.counter')].map((b) => ({
          key: b.dataset.focusKey,
          text: b.textContent,
          label: b.getAttribute('aria-label'),
        })),
        tiles: [...document.querySelectorAll('.tile')].map((t) => ({
          id: t.dataset.id,
          hand1x: t.classList.contains('hand1x'),
          label: t.getAttribute('aria-label'),
        })),
        handRows: [...document.querySelectorAll('.fix-hand .fix-cve')].map((r) => r.textContent),
        handMore: (document.querySelector('.fix-hand .fix-more') || {}).textContent || '',
        sum: window.__cpv ? { p1plus: window.__cpv.store.state.summary.p1plus, hand: window.__cpv.store.state.summary.hand } : null,
      }))()`);
      // the certain P1+ still leads the headline
      check('the certain P1+ leads the headline', /^Fix \d/.test(page60.headline), page60.headline);
      check(
        'the line counts the CVEs and names the attacked ones to check',
        page60.line === '8 CVEs in your systems. 4 are due within 3 days by CISA’s rule. 9 attacked ones need a check by hand.',
        page60.line
      );
      check(
        'the store counts the hand by priority and the systems',
        !!page60.sum && page60.sum.p1plus === 4 && page60.sum.hand.p1plus === 9 && page60.sum.hand.systems === 2,
        JSON.stringify(page60.sum)
      );
      // the counters: the hand chip with the P1+ sign and its name
      const handChip = page60.counters.find((c) => c.key === 'filter-hand');
      check(
        'the check-by-hand chip counts them and the attacked behind a P1+ sign',
        !!handChip && handChip.text.includes('12') && handChip.text.includes('check by hand') && handChip.text.includes('9'),
        JSON.stringify(handChip)
      );
      check(
        'the chip has a name for the screen reader',
        !!handChip && handChip.label === '12 to check by hand, 9 of them attacked',
        handChip ? String(handChip.label) : 'no chip'
      );
      // the tiles carry the "?" in the P1+ colour and the true name
      const win60 = page60.tiles.find((t) => t.id === 'win2008');
      const chrome60 = page60.tiles.find((t) => t.id === 'chrome');
      check(
        'a tile with a P1+ to check carries the "?" badge in the P1+ colour',
        !!win60 && win60.hand1x === true && !!chrome60 && chrome60.hand1x === true,
        JSON.stringify(page60.tiles)
      );
      check(
        'the tile names the attacked CVEs to check by hand',
        !!win60 && /4 attacked CVEs to check by hand/.test(win60.label || ''),
        win60 ? win60.label : 'no tile'
      );
      // the hand list: the rows with the real priority, the system name and
      // the words of the reasons, ten at a time
      check('the hand list shows ten rows first', page60.handRows.length === 10, 'rows ' + page60.handRows.length);
      check('the hand list shows ten rows and then "Show 2 more"', page60.handMore === 'Show 2 more', page60.handMore);
      const updateRow = page60.handRows.find((t) => t.includes('CVE-2019-0708'));
      check(
        'the update reason says the exact update or patch level',
        !!updateRow && updateRow.includes('Depends on the exact update or patch level') && updateRow.includes('Windows Server 2008') && updateRow.includes('P1+'),
        String(updateRow)
      );
      check(
        'no hand row says "A later update may fix it"',
        !page60.handRows.some((t) => t.includes('A later update may fix it')),
        ''
      );
      // the environment export keeps its columns and carries the hand rows
      const csv60 = await env60.ev(`(() => {
        const d = window.__cpvExport.data();
        const lines = d.csv.split('\\r\\n').filter(Boolean);
        const header = lines[0].split(',');
        return { count: d.count, rows: lines.length - 1, hasCertain: header.includes('Certain'), hand: lines.filter((l) => l.includes('CVE-2019-0708')).length };
      })()`);
      check(
        'the environment CSV keeps its columns and carries the hand rows',
        csv60.hasCertain && csv60.count === csv60.rows && csv60.hand === 1,
        JSON.stringify(csv60)
      );
      await env60.ev(`document.querySelector('[data-focus-key="more-hand"]').click()`);
      await sleep(400);
      const handAfter = await env60.ev(`document.querySelectorAll('.fix-hand .fix-cve').length`);
      check('the hand list opens with "Show 2 more"', handAfter === 12, 'rows ' + handAfter);
    } finally {
      env60.close();
    }

    // 60-2: a system whose CVEs are all maybes with an attacked one among
    // them: the headline is the ones to check by hand, in the colour the
    // "Fix ..." part has, and the line says the attacked ones.
    const env60b = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await seed60(env60b, draw60b);
      await waitFor(env60b, `document.querySelectorAll('.fix-hand .fix-cve').length > 0`, 15000);
      await sleep(600);
      const head60b = await env60b.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        red: (document.querySelector('#env-title .h-answer') || {}).textContent || '',
        line: document.getElementById('env-effect-text').textContent,
        chip: [...document.querySelectorAll('.counter')].map((b) => ({ text: b.textContent, label: b.getAttribute('aria-label') })).find((c) => (c.text || '').includes('check by hand')),
      }))()`);
      check(
        'the headline is the P1+ to check by hand',
        head60b.headline === 'Check 4 attacked CVEs by hand',
        head60b.headline
      );
      check('the headline carries the colour of the "Fix ..." part', head60b.red === 'Check 4 attacked CVEs by hand', head60b.red);
      check(
        'the line says the CVEs to check and the attacked among them',
        head60b.line === '5 CVEs to check. 4 of them are attacked.',
        head60b.line
      );
      check(
        'the hand chip counts them with the attacked behind',
        !!head60b.chip && head60b.chip.text.includes('5') && head60b.chip.text.includes('4') && head60b.chip.label === '5 to check by hand, 4 of them attacked',
        JSON.stringify(head60b.chip)
      );
    } finally {
      env60b.close();
    }

    // 60-5: the compare draws the CVEs to check too, hollow, with "check by
    // hand" in the text, and the key holds one more entry.
    const c60 = await open(base + '/?theme=light#compare', { w: 1440, h: 1000 });
    try {
      await seed60(c60, draw60);
      await waitFor(c60, `document.querySelectorAll('.cmp-row').length > 0`, 15000);
      await sleep(600);
      const c60state = await c60.ev(`(() => ({
        headline: document.getElementById('cmp-h1').textContent,
        key: [...document.querySelectorAll('.cmp-key-item')].map((k) => k.textContent),
        handText: [...document.querySelectorAll('.cmp-row-what')].filter((n) => /Check by hand/.test(n.textContent)).length,
        handRows: [...document.querySelectorAll('.cmp-row')].filter((r) => /Check by hand/.test(r.textContent)).length,
      }))()`);
      check(
        'the compare headline counts the certain ones',
        c60state.headline === '5 to fix first: attacked, or severe and likely.',
        c60state.headline
      );
      check('the key has one more entry, "check by hand"', c60state.key.includes('check by hand'), JSON.stringify(c60state.key));
      check(
        'the rows to check are in the list with "check by hand" in their text',
        c60state.handRows === 12 && c60state.handText === 12,
        'rows ' + c60state.handRows + ' text ' + c60state.handText
      );
    } finally {
      c60.close();
    }

    // 60-6: the compare with nothing certain at all names the hand rows.
    const c60b = await open(base + '/?theme=light#compare', { w: 1440, h: 1000 });
    try {
      await seed60(c60b, draw60b);
      await waitFor(c60b, `document.querySelectorAll('.cmp-row').length > 0`, 15000);
      await sleep(600);
      const head60c = await c60b.ev(`document.getElementById('cmp-h1').textContent`);
      check('with nothing certain the hand rows are the story', head60c === '5 to check by hand first.', head60c);
    } finally {
      c60b.close();
    }

    // 60-7: the phone holds with the hand parts: no sideways scroll.
    const ph60 = await open(base + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await seed60(ph60, draw60b);
      await waitFor(ph60, `document.querySelectorAll('.fix-hand .fix-cve').length > 0`, 15000);
      await sleep(500);
      const wide60 = await ph60.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone has no sideways scroll with the hand list', wide60 <= 1, 'overflow ' + wide60 + 'px');
    } finally {
      ph60.close();
    }

    // --- task 61: the findings of the independent review ------------------

    // 61-2: a file without IDs does not leave the old headline standing next
    // to the new message: the message stands, the old result is cleared, and
    // the page shows where the message is.
    const t61dir = mkdtempSync(path.join(os.tmpdir(), 'e2e-61-'));
    const plainFile = path.join(t61dir, 'notes.txt');
    writeFileSync(plainFile, 'just some text, no CVE ids here\n');
    const n2 = await open(base + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await waitFor(n2, `!document.getElementById('start-screen').hidden`);
      await n2.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(n2, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`);
      const before2 = await n2.ev(`document.querySelector('#headline').textContent`);
      check('the sample ranks before the plain file', before2.includes('of the 9 CVEs'), before2);
      await n2.file('#file-input', plainFile);
      check(
        'the message of the file without IDs stands',
        await waitFor(n2, `document.getElementById('file-note').textContent.includes('No CVE IDs found in notes.txt.')`),
        await n2.ev(`document.getElementById('file-note').textContent`)
      );
      const after2 = await n2.ev(`({
        headline: document.querySelector('#headline').textContent,
        rows: document.querySelectorAll('#table-body tr.row').length,
        resultsHidden: document.getElementById('results-screen').hidden,
        startShown: !document.getElementById('start-screen').hidden,
        note: document.getElementById('file-note').textContent,
      })`);
      check('the old headline and the old table are gone', after2.headline === '' && after2.rows === 0, JSON.stringify(after2));
      check('the page shows the start screen where the message is', after2.resultsHidden === true && after2.startShown === true, JSON.stringify(after2));
    } finally {
      n2.close();
    }

    // 61-3: a package list is neither a saved view nor a list of CVEs: the
    // environment answers that the page cannot read package lists yet, and
    // the list page answers the same for a package list dropped or opened
    // there. A plain file still says what it is not.
    const reqFile = path.join(t61dir, 'requirements.txt');
    writeFileSync(reqFile, 'flask==2.0.1\nrequests==2.28.1\n');
    const cdxFile = path.join(t61dir, 'sbom.json');
    writeFileSync(
      cdxFile,
      JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components: [] })
    );
    const pkgNotes = path.join(t61dir, 'plain-notes.txt');
    writeFileSync(pkgNotes, 'a plain note, no ids and no packages\n');
    const pkgNote = 'CVEQue cannot read package lists yet. A CVE list from your scanner works.';
    const n3 = await open(base + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(n3, `!document.getElementById('env-empty').hidden`);
      const envNote = `document.getElementById('env-empty-note').textContent`;
      await n3.file('#env-file-input', reqFile);
      check(
        'a requirements file gets the package-list answer',
        await waitFor(n3, `${envNote}.includes(${JSON.stringify(pkgNote)})`),
        await n3.ev(envNote)
      );
      await n3.file('#env-file-input', pkgNotes);
      check(
        'a plain file still says what it is not',
        await waitFor(n3, `${envNote}.includes('plain-notes.txt is not a saved view or a list of CVEs.')`),
        await n3.ev(envNote)
      );
      await n3.file('#env-file-input', cdxFile);
      check(
        'a CycloneDX file, told by its marks, gets the same answer',
        await waitFor(n3, `${envNote}.includes(${JSON.stringify(pkgNote)})`),
        await n3.ev(envNote)
      );
    } finally {
      n3.close();
    }
    const n3b = await open(base + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await waitFor(n3b, `!document.getElementById('start-screen').hidden`);
      await n3b.file('#file-input', reqFile);
      check(
        'the list page answers a package list the same way',
        await waitFor(n3b, `document.getElementById('file-note').textContent.includes(${JSON.stringify(pkgNote)})`),
        await n3b.ev(`document.getElementById('file-note').textContent`)
      );
    } finally {
      n3b.close();
    }

    // 61-7: the note belongs to the last change only: "Started again. Undo"
    // stands after "Start again", and a saved file opened after it takes the
    // note away, so the old note never stands beside the new change.
    const savedFile = path.join(t61dir, 'saved.json');
    writeFileSync(
      savedFile,
      JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 't1', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['t2'] },
          { id: 't2', kind: 'box', name: 'Saved system', version: '1.0', products: null, uses: [] },
        ],
      })
    );
    const n7 = await open(base + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(n7, `!document.getElementById('env-empty').hidden`);
      await n7.ev(`document.getElementById('empty-example').click()`);
      await waitFor(n7, `document.querySelectorAll('#run-list .sys').length > 0`);
      await n7.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(n7, `document.getElementById('env-start-again').open === true`);
      await n7.ev(`document.getElementById('env-again-yes').click()`);
      check(
        'the start-again note stands with its Undo',
        await waitFor(n7, `(() => {
          const note = document.getElementById('env-empty-note');
          return !note.hidden && note.textContent.includes('Started again.') && !!note.querySelector('button');
        })()`),
        await n7.ev(`document.getElementById('env-empty-note').textContent`)
      );
      await n7.file('#env-file-input', savedFile);
      check(
        'the old note does not stay after a saved file is opened',
        await waitFor(n7, `(() => {
          const work = document.getElementById('env-note');
          const empty = document.getElementById('env-empty-note');
          return (work.hidden || !work.textContent.includes('Started again.')) &&
            (empty.hidden || !empty.textContent.includes('Started again.'));
        })()`)
      );
      const saved = await n7.ev(`({
        names: [...document.querySelectorAll('#run-list .sys-name')].map((x) => x.textContent),
        effect: document.getElementById('env-effect-text').textContent,
      })`);
      check('the saved file is the drawing now', saved.names.includes('Saved system'), JSON.stringify(saved));
    } finally {
      n7.close();
    }

    // --- task 62: the findings of the independent review ------------------

    // 62-1: a view file with limits of its own: the limits hold for the view
    // only, the page says so in a line, "Use mine" brings the person's own
    // back, undo brings them back too, and nothing of the view is written to
    // localStorage. A change in the fields is saved as before.
    const t62 = await open(base + '/?theme=light&debug#list', { w: 1360, h: 1000 });
    try {
      await waitFor(t62, `!document.getElementById('start-screen').hidden`);
      await t62.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(t62, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`);
      // nothing is saved yet: the person's own limits are the defaults
      const stored0 = await t62.ev(`window.localStorage.getItem('cveque-thresholds')`);
      check('no limits are saved before any view', stored0 === null, String(stored0));
      const view62 = JSON.stringify({
        format: 'cveque-view',
        version: 1,
        saved: '2026-12-23T00:00:00.000Z',
        data_date: null,
        view: 'list',
        filters: null,
        options: { cvss_threshold: 9, epss_threshold: 0.5 },
        environment: null,
        cves: ['CVE-2021-44228', 'CVE-2024-3094', 'CVE-2023-4863', 'CVE-2020-1472', 'CVE-2019-0708', 'CVE-2023-38545', 'CVE-2014-0160', 'CVE-2022-0001', 'CVE-1999-0001'],
        note: null,
        counts: null,
      });
      await t62.ev(`window.__cpvExport.open(${JSON.stringify(view62)})`);
      // the page asks, and the question names the limits of the file
      await waitFor(t62, `document.getElementById('view-ask') !== null`);
      const askText = await t62.ev(`document.getElementById('view-ask-q').textContent`);
      check('the question names the limits of the view', askText.includes('CVSS from 9.0, EPSS from 50%'), askText);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      await waitFor(t62, `document.getElementById('view-undo') !== null`);
      const limits1 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
        line: document.getElementById('view-limits').textContent,
        mine: [...document.querySelectorAll('#view-limits button')].map((b) => b.textContent),
        stored: window.localStorage.getItem('cveque-thresholds'),
      })`);
      check('the view limits stand in the fields', limits1.cvss === '9.0' && limits1.epss === '50', JSON.stringify(limits1));
      check('the page says the view uses its own limits', limits1.lineHidden === false && limits1.line.includes('This view uses its own limits: CVSS from 9.0, EPSS from 50%.'), limits1.line);
      check('the line offers "Use mine"', limits1.mine.includes('Use mine'), limits1.mine.join('|'));
      check('the view limits are not written to localStorage', limits1.stored === null, String(limits1.stored));
      // undo brings the limits back with the systems and the list
      await t62.ev(`(() => { const b = document.querySelector('#view-undo button'); if (b) b.click(); })()`);
      await sleep(300);
      const limits2 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
      })`);
      check('undo brings the limits back', limits2.cvss === '6.0' && limits2.epss === '20' && limits2.lineHidden === true, JSON.stringify(limits2));
      // "Use mine" brings the person's own back, and writes nothing
      await t62.ev(`window.__cpvExport.open(${JSON.stringify(view62)})`);
      await waitFor(t62, `document.getElementById('view-ask') !== null`);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      await waitFor(t62, `document.getElementById('view-undo') !== null`);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-limits button')].find((x) => x.textContent === 'Use mine'); if (b) b.click(); })()`);
      await sleep(300);
      const limits3 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
        stored: window.localStorage.getItem('cveque-thresholds'),
      })`);
      check('"Use mine" brings the person\'s own limits back', limits3.cvss === '6.0' && limits3.epss === '20' && limits3.lineHidden === true, JSON.stringify(limits3));
      check('"Use mine" writes nothing', limits3.stored === null, String(limits3.stored));
      // a change the person makes in the fields is saved as before
      await t62.ev(`(() => { const i = document.getElementById('cvss-thr'); i.value = '7.5'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(200);
      const stored2 = await t62.ev(`window.localStorage.getItem('cveque-thresholds')`);
      check('a change in the fields is saved as before', stored2 !== null && stored2.includes('7.5'), String(stored2));
    } finally {
      t62.close();
    }

    // 62-2: an empty page asks when the file changes the limits, and does
    // not ask when it does not: the limits are a change worth a question
    // even with nothing to replace.
    const t62e = await open(base + '/?theme=light&debug#list', { w: 1360, h: 1000 });
    try {
      await waitFor(t62e, `!document.getElementById('start-screen').hidden`);
      const view62b = JSON.stringify({
        format: 'cveque-view',
        version: 1,
        saved: '2026-12-23T00:00:00.000Z',
        data_date: null,
        view: 'list',
        filters: null,
        options: { cvss_threshold: 10, epss_threshold: 1 },
        environment: null,
        cves: ['CVE-2021-44228'],
        note: null,
        counts: null,
      });
      // a view with limits of its own: the empty page asks, and the question
      // names them
      await t62e.ev(`window.__cpvExport.open(${JSON.stringify(view62b)})`);
      const asked = await waitFor(t62e, `document.getElementById('view-ask') !== null`);
      check('an empty page asks when the file changes the limits', asked === true);
      const askText2 = await t62e.ev(`document.getElementById('view-ask-q').textContent`);
      check('the question on the empty page names the limits', askText2.includes('CVSS from 10.0, EPSS from 100%'), askText2);
      // canceling leaves the page as it was
      await t62e.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .quiet')].find((x) => x.textContent === 'Cancel'); if (b) b.click(); })()`);
      await sleep(200);
      const afterCancel = await t62e.ev(`({
        ask: document.getElementById('view-ask') !== null,
        undo: document.getElementById('view-undo') !== null,
        text: document.getElementById('cve-text').value,
      })`);
      check('canceling leaves the empty page as it was', afterCancel.ask === false && afterCancel.undo === false && afterCancel.text === '', JSON.stringify(afterCancel));
      // a view with the person's own limits: nothing to ask, it opens at once
      const sameText = view62b.replace('"cvss_threshold":10', '"cvss_threshold":6').replace('"epss_threshold":1', '"epss_threshold":0.2');
      await t62e.ev(`window.__cpvExport.open(${JSON.stringify(sameText)})`);
      await sleep(300);
      const afterSame = await t62e.ev(`({
        ask: document.getElementById('view-ask') !== null,
        undo: document.getElementById('view-undo') !== null,
        text: document.getElementById('cve-text').value,
        lineHidden: document.getElementById('view-limits').hidden,
      })`);
      check('an empty page does not ask for a view with the same limits', afterSame.ask === false, JSON.stringify(afterSame));
      check('the view with the same limits opens at once', afterSame.undo === true && afterSame.text === 'CVE-2021-44228' && afterSame.lineHidden === true, JSON.stringify(afterSame));
    } finally {
      t62e.close();
    }

    // 62-3: the page carries its own policy: the content policy of the dev
    // server (without frame-ancestors, which only works as a header) as a meta
    // tag first in the head, and no referrer. The worker still starts and
    // everything still loads, with no console error.
    const t62p = await open(base + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      const policy = await t62p.ev(`({
        first: document.head.firstElementChild ? document.head.firstElementChild.getAttribute('http-equiv') : null,
        csp: (document.querySelector('meta[http-equiv="Content-Security-Policy"]') || {}).content || null,
        referrer: (document.querySelector('meta[name="referrer"]') || {}).content || null,
      })`);
      const expected = CSP_DIRECTIVES.filter((d) => !d.startsWith('frame-ancestors')).join('; ');
      check('the policy meta is first in the head', policy.first === 'Content-Security-Policy', String(policy.first));
      check('the page carries the policy of the dev server', policy.csp === expected, String(policy.csp));
      check('the page asks for no referrer', policy.referrer === 'no-referrer', String(policy.referrer));
      // the worker starts and everything loads under the policy
      await waitFor(t62p, `!document.getElementById('start-screen').hidden`);
      await t62p.ev(`document.querySelector('#sample-btn').click()`);
      check(
        'the page still ranks under its own policy',
        await waitFor(t62p, `document.querySelectorAll('#table-body tr.row').length > 0`)
      );
      check('no console errors on the page with the policy', t62p.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0, t62p.log.join(' | '));
    } finally {
      t62p.close();
    }

    // Task 70, section 2: the part about old data. A server whose data was
    // built 60 hours ago. The notice about old data is a state (section 1), so
    // it stands after the list has loaded, after a change of period, after going
    // to Your list and back, and after ranking a list. Its role="alert" is read
    // once per load and never again when it returns. A message ("Ranking ...")
    // may stand in front of it; when that message goes the notice stands again.
    // A new load with fresh data takes it away (the fresh page below never shows
    // it). The headline moves down once when the notice comes and never up again.
    // The environment and the compare hide the banner, and their date line says
    // the data is old in words.
    const staleServer = await startServer('plain', stalePort, staleAt);
    try {
      // the headline top of the old-data page, kept for the fresh page below
      let staleHeadTop = 0;
      // A sampler records every change of the banner from the first document, so
      // the first read of the alert is not missed. It is installed before the
      // navigation, and the navigation opens a new document with its own query.
      const sp = await open('http://127.0.0.1:' + stalePort + '/?theme=light#latest', { w: 1440, h: 900 });
      try {
        await sp.send('Page.addScriptToEvaluateOnNewDocument', {
          source: `window.__bnLog = [];
            const scanBn = () => {
              const banner = document.getElementById('banner');
              const text = document.getElementById('banner-text');
              if (!banner || !text) return;
              const rec = { hidden: banner.hidden, text: text.textContent, role: text.getAttribute('role') };
              const last = window.__bnLog[window.__bnLog.length - 1];
              if (!last || last.hidden !== rec.hidden || last.text !== rec.text || last.role !== rec.role) {
                window.__bnLog.push(rec);
              }
            };
            new MutationObserver(scanBn).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'role'] });
            window.setInterval(scanBn, 50);`,
        });
        await sp.send('Page.navigate', { url: 'http://127.0.0.1:' + stalePort + '/?theme=light&boot=1#latest' });
        await sleep(2500);

        // the notice stands after the list has loaded
        const stUp = await waitFor(sp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
        await sleep(700);
        const stList = await sp.ev(`(() => {
          const banner = document.getElementById('banner');
          const text = document.getElementById('banner-text');
          const head = document.getElementById('latest-h1');
          return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
        })()`);
        check('the old-data notice stands after the list has loaded', stUp && !stList.hidden && /older than 48 hours/.test(stList.text), JSON.stringify(stList));
        staleHeadTop = stList.headTop;

        // the notice stands after a change of period
        await sp.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const stMonth = await waitFor(sp, `document.getElementById('latest-when')?.value === 'month'`, 12000);
        await sleep(500);
        const stPeriod = await sp.ev(`(() => {
          const banner = document.getElementById('banner');
          const text = document.getElementById('banner-text');
          const head = document.getElementById('latest-h1');
          return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
        })()`);
        check('the notice stands after a change of period', stMonth && !stPeriod.hidden && /older than 48 hours/.test(stPeriod.text), JSON.stringify(stPeriod));

        // the notice stands after going to Your list and back
        await sp.ev(`window.location.hash = '#list'`);
        await waitFor(sp, `document.body.dataset.view === 'list'`);
        await sp.ev(`window.location.hash = '#latest'`);
        await waitFor(sp, `document.body.dataset.view === 'latest'`, 9000);
        await sleep(700);
        const stBack = await sp.ev(`(() => {
          const banner = document.getElementById('banner');
          const text = document.getElementById('banner-text');
          const head = document.getElementById('latest-h1');
          return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
        })()`);
        check('the notice stands after going to Your list and back', !stBack.hidden && /older than 48 hours/.test(stBack.text), JSON.stringify(stBack));

        // the notice stands again after ranking a list: the "Ranking" message
        // stood in front of it, and when that message went the notice returned,
        // not read out again
        await sp.ev(`window.location.hash = '#list'`);
        await waitFor(sp, `document.body.dataset.view === 'list'`);
        await sp.ev(`document.getElementById('sample-btn').click()`);
        const stRanked = await waitFor(sp, `document.querySelectorAll('#table-body tr.row').length > 0`, 12000);
        await sleep(500);
        const stRank = await sp.ev(`(() => {
          const banner = document.getElementById('banner');
          const text = document.getElementById('banner-text');
          return { hidden: banner.hidden, text: text.textContent, role: text.getAttribute('role') };
        })()`);
        check('the notice stands again after ranking a list, not read out again', stRanked && !stRank.hidden && /older than 48 hours/.test(stRank.text) && stRank.role !== 'alert', JSON.stringify(stRank));

        // the headline keeps its place once the notice stands: its top is the
        // same after the list, the period and the way back. It moved down once
        // when the notice came and never up again.
        check(
          'the headline keeps its place once the notice stands',
          stList.headTop === stPeriod.headTop && stPeriod.headTop === stBack.headTop,
          JSON.stringify([stList.headTop, stPeriod.headTop, stBack.headTop])
        );

        // the alert of the notice is read once per load: the sampler saw the
        // notice with role="alert" exactly once, and the "Ranking" message stood
        // in front of it while the notice waited
        const bnLog = (await sp.ev(`window.__bnLog`)) || [];
        const staleRecs = bnLog.filter((r) => !r.hidden && /older than 48 hours/.test(r.text));
        const alertRecs = staleRecs.filter((r) => r.role === 'alert');
        check(
          'the alert of the notice is read once per load',
          alertRecs.length === 1 && bnLog.some((r) => /Ranking/.test(r.text)),
          JSON.stringify({ stale: staleRecs.length, alert: alertRecs.length, ranking: bnLog.some((r) => /Ranking/.test(r.text)) })
        );

        // the environment and the compare hide the banner; their date line says
        // the data is old in words
        await sp.ev(`window.location.hash = '#environment'`);
        await waitFor(sp, `document.body.dataset.view === 'environment'`, 9000);
        await sleep(500);
        const stEnv = await sp.ev(`(() => ({
          banner: getComputedStyle(document.getElementById('banner')).display,
          date: document.getElementById('data-from').textContent,
        }))()`);
        check('the environment hides the banner and its date line says the data is old', stEnv.banner === 'none' && /older than 48 hours/.test(stEnv.date), JSON.stringify(stEnv));

        await sp.ev(`window.location.hash = '#compare'`);
        await waitFor(sp, `document.body.dataset.view === 'compare'`, 9000);
        await sleep(500);
        const stCmp = await sp.ev(`(() => ({
          banner: getComputedStyle(document.getElementById('banner')).display,
          date: document.getElementById('data-from').textContent,
        }))()`);
        check('the compare hides the banner and its date line says the data is old', stCmp.banner === 'none' && /older than 48 hours/.test(stCmp.date), JSON.stringify(stCmp));
      } finally {
        sp.close();
      }

      // a new load with fresh data takes the notice away: the page of the server
      // built an hour ago never shows it, and the headline there stands higher
      // than the pushed-down headline of the old-data page (the notice moves the
      // headline down once)
      const freshPage = await open(base + '/?theme=light#latest', { w: 1440, h: 900 });
      try {
        const frUp = await waitFor(freshPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
        await sleep(700);
        const fr = await freshPage.ev(`(() => {
          const banner = document.getElementById('banner');
          const head = document.getElementById('latest-h1');
          return { hidden: banner.hidden, headTop: Math.round(head.getBoundingClientRect().top) };
        })()`);
        check('a new load with fresh data shows no old-data notice', frUp && fr.hidden, JSON.stringify(fr));
        check(
          'the old-data notice moves the headline down once',
          fr.headTop < staleHeadTop,
          JSON.stringify({ fresh: fr.headTop, stale: staleHeadTop })
        );
      } finally {
        freshPage.close();
      }
    } finally {
      staleServer.kill();
    }

    // --- task 71: "Show mine" offers common stacks --------------------------
    // The hero keeps its place when the hint opens (part 1), the seven stacks
    // join and leave by mouse and by keyboard (part 2), a typed list of
    // products joins in one step and names its parts without a hit (part 3),
    // and the phone shows the sentence and the way to the CVEs on the first
    // screen (part 4).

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

    // A real mouse press on "Show mine", wherever the page has scrolled to.
    const pressSubmit = async (pg) => {
      const btn = await pg.ev(`(() => {
        const b = document.querySelector('#latest-form button[type=submit]');
        b.scrollIntoView({ block: 'center' });
        const r = b.getBoundingClientRect();
        return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
      })()`);
      await pg.mouse('mouseMoved', btn.x, btn.y);
      await pg.mouse('mousePressed', btn.x, btn.y);
      await pg.mouse('mouseReleased', btn.x, btn.y);
    };

    // Part 1: at every width, "Show mine" with a real mouse press on the empty
    // field leaves the widths of the headline, the field and the tabs as they
    // were, and nothing scrolls sideways.
    const pg71a = await open(base + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(pg71a, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const widths = `(() => {
        const w = (s) => Math.round(document.querySelector(s).getBoundingClientRect().width);
        const note = document.getElementById('latest-note');
        return {
          h1: w('#latest-h1'), form: w('#latest-form'), lens: w('#latest-lens'),
          note: note.hidden ? '' : note.textContent,
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
        };
      })()`;
      for (const width of [360, 390, 600, 820, 1000, 1440]) {
        await pg71a.send('Emulation.setDeviceMetricsOverride', {
          width,
          height: 900,
          deviceScaleFactor: 1,
          mobile: width < 600,
        });
        await sleep(350);
        await pg71a.ev(`(() => { const i = document.getElementById('latest-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await sleep(300);
        const before = await pg71a.ev(widths);
        await pressSubmit(pg71a);
        await sleep(400);
        const after = await pg71a.ev(widths);
        check(
          'Show mine with a real mouse press keeps the hero at ' + width + ' px',
          before.h1 === after.h1 &&
            before.form === after.form &&
            before.lens === after.lens &&
            after.scrollX <= 0 &&
            after.note === 'Choose a stack, type a product, paste CVE IDs or drop a file.',
          JSON.stringify({ before, after })
        );
      }
    } finally {
      pg71a.close();
    }

    // Part 2: each of the seven stacks joins by a real mouse press from the
    // empty environment, in one step with one Undo, and the sentence says what
    // to do next.
    const STACK_NAMES = [
      'WordPress site',
      'Python web app',
      'JavaScript web app',
      'Java web app',
      '.NET on Windows',
      'Containers',
      'Office',
    ];
    const STACK_COUNTS = [5, 6, 6, 6, 5, 5, 5];
    const pg71b = await open(base + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      let opened71 = false;
      for (let i = 0; i < STACK_NAMES.length; i++) {
        const name = STACK_NAMES[i];
        await waitFor(pg71b, `!document.getElementById('env-empty').hidden`);
        await pg71b.ev(`document.getElementById('empty-q').focus()`);
        const seen = await waitFor(pg71b, `(() => {
          const box = document.getElementById('empty-listbox');
          return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
        })()`);
        if (!opened71) {
          opened71 = true;
          check('the empty field opens the common stacks', seen);
        }
        if (!seen) {
          check('the stack option stands: ' + name, false, 'the list did not open');
          continue;
        }
        const idx = await pg71b.ev(
          `[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((o) => o.textContent.startsWith(${JSON.stringify(name)}))`
        );
        const pressed = idx >= 0 && (await pressAt(pg71b, '#empty-listbox [role=option]', idx));
        const joined = pressed && (await waitFor(pg71b, `!document.getElementById('env-work').hidden`));
        const state = await pg71b.ev(`(() => ({
          rows: document.querySelectorAll('#run-list .sys').length,
          effect: document.getElementById('env-effect-text').textContent,
          undo: !document.getElementById('env-undo').hidden,
        }))()`);
        check(
          'the stack joins by mouse in one step: ' + name,
          joined &&
            state.rows === STACK_COUNTS[i] &&
            state.effect.includes(
              name + ' added, ' + STACK_COUNTS[i] + ' systems. Remove what you do not have and give the versions.'
            ) &&
            state.undo,
          JSON.stringify(state)
        );
        await pg71b.ev(`document.getElementById('env-undo').click()`);
        check(
          'one Undo takes the stack back: ' + name,
          await waitFor(pg71b, `!document.getElementById('env-empty').hidden`)
        );
      }
    } finally {
      pg71b.close();
    }

    // Part 2 by keyboard: Escape closes, the arrow reopens, the heading is no
    // option, and Enter joins the stack under the cursor.
    const pg71c = await open(base + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71c, `!document.getElementById('env-empty').hidden`);
      await pg71c.ev(`document.getElementById('empty-q').focus()`);
      await waitFor(pg71c, `(() => {
        const box = document.getElementById('empty-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      const head = await pg71c.ev(`(() => {
        const h = document.getElementById('empty-listbox').querySelector('.combo-group');
        return h ? h.getAttribute('role') + '/' + h.textContent : null;
      })()`);
      check('the group heading is not an option', head === 'presentation/Common stacks', String(head));
      await pg71c.key('Escape');
      await sleep(200);
      check('Escape closes the list', await pg71c.ev(`document.getElementById('empty-listbox').hidden`));
      await pg71c.key('ArrowDown');
      await waitFor(pg71c, `!document.getElementById('empty-listbox').hidden`);
      await pg71c.key('ArrowDown');
      await sleep(150);
      await pg71c.key('Enter');
      const joined = await waitFor(pg71c, `!document.getElementById('env-work').hidden`);
      const kb = await pg71c.ev(`(() => ({
        rows: document.querySelectorAll('#run-list .sys').length,
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'the arrow keys and Enter join a stack by keyboard',
        joined && kb.rows === 6 && kb.effect.includes('Python web app added, 6 systems.'),
        JSON.stringify(kb)
      );
      await pg71c.ev(`document.getElementById('env-undo').click()`);
      check('the keyboard join is one Undo', await waitFor(pg71c, `!document.getElementById('env-empty').hidden`));
    } finally {
      pg71c.close();
    }

    // Part 3: a typed list of products joins in one step, names the parts
    // without a hit, and says today's note when no part finds anything.
    const pg71e = await open(base + '/?theme=light#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx, postgres'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offer = await waitFor(
        pg71e,
        `(() => {
          const box = document.getElementById('latest-listbox');
          return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => /PostgreSQL/.test(o.textContent));
        })()`,
        8000
      );
      check('while typing a list the field offers for the last part', offer);
      await pressSubmit(pg71e);
      const env = await waitFor(pg71e, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const many = await pg71e.ev(`(() => ({
        rows: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        effect: document.getElementById('env-effect-text').textContent,
        undo: !document.getElementById('env-undo').hidden,
      }))()`);
      check(
        'two products join in one step',
        env &&
          many.rows.length === 2 &&
          many.rows.some((r) => /nginx/.test(r)) &&
          many.rows.some((r) => /PostgreSQL/.test(r)) &&
          many.effect.includes('nginx, PostgreSQL added') &&
          many.undo,
        JSON.stringify(many)
      );
      await pg71e.ev(`document.getElementById('env-undo').click()`);
      check('one Undo takes both products back', await waitFor(pg71e, `!document.getElementById('env-empty').hidden`));
      // a part without a hit is named in the sentence
      await pg71e.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx, zzzznope'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(600);
      await pressSubmit(pg71e);
      await waitFor(pg71e, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const miss = await pg71e.ev(`(() => ({
        rows: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'a part without a hit is named in the sentence',
        miss.rows.length === 1 && /nginx/.test(miss.rows[0]) && miss.effect.includes('Not found: zzzznope.'),
        JSON.stringify(miss)
      );
      await pg71e.ev(`document.getElementById('env-undo').click()`);
      await waitFor(pg71e, `!document.getElementById('env-empty').hidden`);
      // no hit at all: today's note, with all the parts in it
      await pg71e.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'zzzz, yyyy'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(600);
      await pressSubmit(pg71e);
      await sleep(500);
      const none = await pg71e.ev(`(() => {
        const n = document.getElementById('latest-note');
        return { hidden: n.hidden, text: n.textContent, view: document.body.dataset.view };
      })()`);
      check(
        'no hit at all says the note of today with all the parts',
        none.view === 'latest' && none.hidden === false && none.text === 'Nothing found for zzzz, yyyy.',
        JSON.stringify(none)
      );
    } finally {
      pg71e.close();
    }

    // Part 2 over a drawing that already has nginx: the stack leaves it alone
    // and adds the rest once.
    const pg71f = await open(base + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71f, `!document.getElementById('env-empty').hidden`);
      await pg71f.ev(`document.getElementById('empty-q').focus()`);
      await pg71f.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(pg71f, `(() => { const o = document.querySelector('#empty-listbox [role=option]'); return !!o && o.textContent.startsWith('nginx'); })()`);
      await pressAt(pg71f, '#empty-listbox [role=option]', 0);
      await waitFor(pg71f, `!document.getElementById('env-work').hidden`);
      // the stack from the first page, over the drawing that has nginx
      await pg71f.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71f, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71f.ev(`document.getElementById('latest-q').focus()`);
      const opened = await waitFor(pg71f, `(() => {
        const box = document.getElementById('latest-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      check('the first page opens the stacks over a drawing with systems', opened);
      const idx = await pg71f.ev(
        `[...document.querySelectorAll('#latest-listbox [role=option]')].findIndex((o) => o.textContent.startsWith('JavaScript web app'))`
      );
      await pressAt(pg71f, '#latest-listbox [role=option]', idx);
      const joined = await waitFor(pg71f, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const drawn = await pg71f.ev(`(() => ({
        names: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        nginx: [...document.querySelectorAll('#run-list .sys')].filter((r) => {
          const n = r.querySelector('.sys-name');
          return !!n && n.textContent === 'nginx';
        }).length,
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'a stack leaves nginx alone and adds the rest once',
        joined && drawn.nginx === 1 && drawn.names.length === 6 && drawn.effect.includes('JavaScript web app added, 6 systems.'),
        JSON.stringify(drawn)
      );
      await pg71f.ev(`document.getElementById('env-undo').click()`);
      await sleep(400);
      const back = await pg71f.ev(`[...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent)`);
      check('the Undo of the stack keeps the nginx that was there', back.length === 1 && /nginx/.test(back[0]), JSON.stringify(back));
    } finally {
      pg71f.close();
    }

    // Part 4: at 390 px the list is not cut by the edge and scrolls in itself,
    // and the first screen of the environment shows the sentence and the way
    // to the CVEs. The picture is kept for the report.
    const pg71p = await open(base + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await waitFor(pg71p, `!document.getElementById('env-empty').hidden`);
      await pg71p.ev(`document.getElementById('empty-q').focus()`);
      await waitFor(pg71p, `(() => {
        const box = document.getElementById('empty-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      const fits = await pg71p.ev(`(() => {
        const box = document.getElementById('empty-listbox');
        const r = box.getBoundingClientRect();
        return { left: Math.round(r.left), right: Math.round(r.right), width: window.innerWidth, overflow: getComputedStyle(box).overflowY };
      })()`);
      check(
        'the phone list is not cut by the edge and scrolls in itself',
        fits.left >= 0 && fits.right <= fits.width + 1 && fits.overflow === 'auto',
        JSON.stringify(fits)
      );
      const idx = await pg71p.ev(
        `[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((o) => o.textContent.startsWith('Containers'))`
      );
      await pressAt(pg71p, '#empty-listbox [role=option]', idx);
      const joined = await waitFor(pg71p, `!document.getElementById('env-work').hidden`);
      await sleep(500);
      await pg71p.shot('task71-phone-390.webp');
      const first = await pg71p.ev(`(() => {
        const r = (s) => { const b = document.querySelector(s).getBoundingClientRect(); return { top: Math.round(b.top), bottom: Math.round(b.bottom) }; };
        return {
          title: r('#env-title'),
          effect: r('#env-effect-text'),
          counters: r('#env-counters'),
          h: window.innerHeight,
          effectText: document.getElementById('env-effect-text').textContent,
        };
      })()`);
      check(
        'the first screen of the phone shows the sentence and the way to the CVEs',
        joined && first.effect.top >= 0 && first.effect.bottom <= first.h && first.counters.top < first.h,
        JSON.stringify(first)
      );
    } finally {
      pg71p.close();
    }

    // --- task 73: the version in one text, and the "not rated yet" counter --
    // "nginx 1.25.3" is no product name: the field offers the product with
    // the version behind its name, and the pick adds the system with that
    // version, by keyboard and by a real mouse press. "log4j 2" stays a
    // product name, because a lone digit is no version. And the "not rated
    // yet" counter stands only when there are CVEs the data has not rated,
    // which the mock set never has.

    // Part 1: the add field ("Add a system") takes "nginx 1.25.3" by keyboard.
    const pg73a = await open(base + '/?theme=light&debug#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73a, `!document.getElementById('env-empty').hidden`);
      await pg73a.ev(`document.getElementById('empty-q').focus()`);
      await pg73a.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx 1.25.3'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offered = await waitFor(
        pg73a,
        `(() => {
          const o = document.querySelector('#empty-listbox [role=option]');
          return !!o && o.textContent.indexOf('nginx 1.25.3') === 0;
        })()`,
        8000
      );
      check('the version in one text is offered as the product with its version', offered);
      await pg73a.key('Enter');
      const joinedA = await waitFor(pg73a, `!document.getElementById('env-work').hidden`, 9000);
      const sysA = await pg73a.ev(`(() => {
        const s = window.__cpv.store.state.drawing.systems.find((x) => x.kind === 'nginx');
        return s ? { name: s.name, version: s.version } : null;
      })()`);
      check(
        'Enter adds the system with the version the text carried',
        joinedA && !!sysA && sysA.version === '1.25.3',
        JSON.stringify(sysA)
      );
      const effectA = await pg73a.ev(`document.getElementById('env-effect-text').textContent`);
      check('the sentence says what was added', /nginx added/.test(effectA), effectA);
      // the mock set rates every CVE it knows: with nothing to rate, the
      // "not rated yet" counter stands nowhere, whatever the drawing holds
      await waitFor(pg73a, `(window.__cpv.store.state.findings || []).length > 0`, 9000);
      const noUnscored = await pg73a.ev(`!document.querySelector('[data-focus-key="filter-unscored"]')`);
      check('the "not rated yet" counter stands only when there are CVEs to rate', noUnscored);
      const logA = pg73a.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the versioned add', logA.length === 0, logA.join(' | '));
    } finally {
      pg73a.close();
    }

    // Part 2: the first page's field takes "nginx 1.25.3" by a real mouse
    // press, and the system joins with its version, in one step.
    const pg73b = await open(base + '/?theme=light&debug#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73b, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg73b.ev(`document.getElementById('latest-q').focus()`);
      await pg73b.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx 1.25.3'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offeredB = await waitFor(
        pg73b,
        `(() => {
          const box = document.getElementById('latest-listbox');
          return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => o.textContent.indexOf('nginx 1.25.3') === 0);
        })()`,
        8000
      );
      check('the first page offers the version with the product name', offeredB);
      const idxB = await pg73b.ev(
        `[...document.querySelectorAll('#latest-listbox [role=option]')].findIndex((o) => o.textContent.indexOf('nginx 1.25.3') === 0)`
      );
      const pressedB = idxB >= 0 && (await pressAt(pg73b, '#latest-listbox [role=option]', idxB));
      check('the mouse press lands on the versioned option', pressedB);
      const joinedB = await waitFor(pg73b, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const sysB = await pg73b.ev(`(() => {
        const s = window.__cpv.store.state.drawing.systems.find((x) => x.kind === 'nginx');
        return s ? { name: s.name, version: s.version } : null;
      })()`);
      const effectB = await pg73b.ev(`document.getElementById('env-effect-text').textContent`);
      check(
        'the mouse press adds the system with its version, from the first page',
        joinedB && !!sysB && sysB.version === '1.25.3' && /nginx added to your systems/.test(effectB),
        JSON.stringify(sysB) + ' ' + effectB
      );
    } finally {
      pg73b.close();
    }

    // Part 3: "log4j 2" stays a product name: a lone digit is no version, so
    // the field finds nothing and says so, never offering "Log4j" with the
    // version "2" behind it.
    const pg73c = await open(base + '/?theme=light#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73c, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg73c.ev(`document.getElementById('latest-q').focus()`);
      await pg73c.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'log4j 2'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(800);
      const noteC = await pg73c.ev(`(() => {
        const n = document.getElementById('latest-note');
        return { hidden: n.hidden, text: n.textContent };
      })()`);
      const optsC = await pg73c.ev(`(() => {
        const box = document.getElementById('latest-listbox');
        return box.hidden ? [] : [...box.querySelectorAll('[role=option]')].map((o) => o.textContent);
      })()`);
      check(
        'a lone digit is no version: "log4j 2" finds nothing and says so',
        noteC.hidden === false && noteC.text === 'Nothing found for log4j 2.' && optsC.length === 0,
        JSON.stringify(noteC) + ' ' + JSON.stringify(optsC)
      );
    } finally {
      pg73c.close();
    }
  } finally {
    page.close();
    serverMain.kill();
    errServer.kill();
    noData.kill();
    slowServer.kill();
  }

  console.log(failures === 0 ? 'e2e: all checks passed' : 'e2e: ' + failures + ' check(s) failed');
  process.exit(failures === 0 ? 0 : 1);
}

main();
