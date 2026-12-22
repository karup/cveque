// End-to-end checks against dev.mjs --mock, driven over CDP. No npm packages.
// Run with `npm run e2e`; `node --test tests/` does not run this file.
import { spawn } from 'node:child_process';
import { writeFileSync, mkdtempSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
let failures = 0;

function check(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''));
  if (!ok) failures += 1;
}

async function startServer(mode, port) {
  const args = [path.join(REPO, 'dev.mjs'), '--port=' + port];
  if (mode) args.push('--mock' + (mode === 'plain' ? '' : '=' + mode));
  const child = spawn(process.execPath, args, { stdio: 'ignore' });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/api/v1/health');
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
  rows: [...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => n.textContent),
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
  const serverMain = await startServer('plain', port);
  const errServer = await startServer('error', errPort);
  const noData = await startServer('no_data', dataPort);
  const slowServer = await startServer('slow', slowPort);
  const base = 'http://127.0.0.1:' + port;
  const page = await open(base + '/');

  try {
    // 1. sample ranking, headline and the default order
    await page.ev(`document.querySelector('#sample-btn').click()`);
    check('sample ranks', await waitFor(page, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`));
    let s = await page.ev(state);
    check('headline', s.headline === '5 of 9 CVEs are already being exploited', s.headline);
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
    check('terms open with the four terms', opened.open && opened.dts === 'CVSS|EPSS|KEV|Your limits', JSON.stringify(opened));
    check('the map keeps its size when the terms open', mapBefore === mapAfter, mapBefore + ' -> ' + mapAfter);
    await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
    await sleep(150);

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
    check('due date first click sorts earliest first', dueSort === 'ascending' && topDue === '21 Sept 2020', dueSort + '/' + topDue);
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

    // 7. bad threshold: real key presses, error shown, no request sent
    const requestsBefore = page.scoreRequests();
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.focus();i.select();})()`);
    await page.key('9');
    await page.key('9');
    await sleep(900);
    const errShown = await page.ev(`getComputedStyle(document.querySelector('#cvss-thr-error')).display`);
    const ariaInvalid = await page.ev(`document.querySelector('#cvss-thr').getAttribute('aria-invalid')`);
    const headlineHeld = await page.ev(`document.querySelector('#headline').textContent`);
    check('bad value shows the error text', errShown !== 'none', errShown);
    check('bad value sets aria-invalid', ariaInvalid === 'true', String(ariaInvalid));
    check('bad value sends no request', page.scoreRequests() === requestsBefore, String(page.scoreRequests() - requestsBefore));
    check('bad value keeps the last good ranking', headlineHeld.includes('of 9 CVEs'), headlineHeld);
    await page.ev(`document.querySelector('#cvss-thr').select()`);
    await page.key('Backspace');
    await sleep(900);
    const emptyErr = await page.ev(`getComputedStyle(document.querySelector('#cvss-thr-error')).display`);
    const emptyAria = await page.ev(`document.querySelector('#cvss-thr').getAttribute('aria-invalid')`);
    check('empty field shows the error text', emptyErr !== 'none', emptyErr);
    check('empty field sets aria-invalid', emptyAria === 'true', String(emptyAria));
    check('empty field sends no request', page.scoreRequests() === requestsBefore, String(page.scoreRequests() - requestsBefore));
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='6';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(700);

    // A1: the snapshot follows commits, not focus
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.focus();i.value='9';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(900);
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='99';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(400);
    const knobNow = await page.ev(`document.querySelector('[role=slider]').getAttribute('aria-valuenow')`);
    const savedNow = await page.ev(`JSON.parse(localStorage.getItem('cpv-thresholds')).cvss_threshold`);
    check(
      'a bad value returns to the last committed limit',
      knobNow === '9' && savedNow === 9,
      knobNow + ' / ' + savedNow
    );
    await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='6';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await sleep(700);

    // 8. details open, with the NVD source and sentence-case severity
    await page.ev(`document.querySelector('#table-body .x').click()`);
    check('detail row opens', await waitFor(page, `document.querySelector('#table-body tr.detail') != null`));
    const detail = await page.ev(`document.querySelector('#table-body tr.detail .box').textContent`);
    check('detail says NVD', detail.includes('scored by NVD'), '');
    check('detail severity is sentence case', detail.includes('Critical'), '');
    check('detail hides Status when ok', !detail.includes('Status'), '');
    check('aria-controls while expanded', (await page.ev(`document.querySelector('#table-body .x').getAttribute('aria-controls')`)) !== null, '');
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await sleep(150);
    check('aria-controls gone when collapsed', (await page.ev(`document.querySelector('#table-body .x').getAttribute('aria-controls')`)) === null, '');

    // 15-2: the open row gives the description the full width, dates above it
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await waitFor(page, `document.querySelector('#table-body tr.detail .box dd') != null`);
    await sleep(300);
    const geom = await page.ev(
      `(()=>{
        const box=document.querySelector('#table-body tr.detail .box');
        const probe=document.createElement('span');
        probe.style.display='inline-block';
        probe.style.width='75ch';box.append(probe);
        const ch75=probe.getBoundingClientRect().width;probe.remove();
        const cs=getComputedStyle(box);
        const boxInner=box.clientWidth-parseFloat(cs.paddingLeft)-parseFloat(cs.paddingRight);
        const dts=[...box.querySelectorAll('dt')];
        const pub=dts.find((t)=>t.textContent==='Published');
        const mod=dts.find((t)=>t.textContent==='Modified');
        const desc=box.querySelector('.desc dd');
        const descBox=desc && desc.closest('.desc');
        if(!desc) return {descW:-1,textW:-1,ch75,boxInner,
          pubTop:pub?pub.getBoundingClientRect().top:-1,modTop:mod?mod.getBoundingClientRect().top:-1,descTop:-1};
        const range=document.createRange();range.selectNodeContents(desc);
        const descDt=desc.parentElement.querySelector('dt');
        return {descW:descBox.getBoundingClientRect().width,textW:range.getBoundingClientRect().width,ch75,boxInner,
          pubTop:pub?pub.getBoundingClientRect().top:-1,modTop:mod?mod.getBoundingClientRect().top:-1,
          descTop:descDt?descDt.getBoundingClientRect().top:-1};
      })()`
    );
    check('description takes the full width of the box', Math.abs(geom.descW - geom.boxInner) <= 8, geom.descW + ' vs ' + geom.boxInner);
    check('description text stays about 75 characters wide', geom.textW <= geom.ch75 + 2, geom.textW + ' vs ' + geom.ch75);
    check('published and modified share one row', geom.pubTop === geom.modTop && geom.pubTop >= 0, geom.pubTop + '/' + geom.modTop);
    check('description sits below the dates', geom.descTop > geom.pubTop, geom.descTop + '/' + geom.pubTop);
    const epss1 = await page.ev(
      `(()=>{const dt=[...document.querySelectorAll('#table-body tr.detail dt')].find((d)=>d.textContent==='EPSS');return dt?dt.nextElementSibling.textContent:''})()`
    );
    check(
      'EPSS sentence reads plainly at the top',
      epss1 === 'More than 99.9% chance of attack in the next 30 days. Higher than 99.9% of all CVEs.',
      epss1
    );
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='CVE-2022-0001';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(300);
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await waitFor(page, `document.querySelector('#table-body tr.detail .box') != null`);
    await sleep(300);
    const epss2 = await page.ev(
      `(()=>{const dt=[...document.querySelectorAll('#table-body tr.detail dt')].find((d)=>d.textContent==='EPSS');return dt?dt.nextElementSibling.textContent:''})()`
    );
    check(
      'EPSS sentence reads plainly below the top',
      epss2 === '0.51% chance of attack in the next 30 days. Higher than 78.0% of all CVEs.',
      epss2
    );
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await page.ev(`(()=>{const i=document.querySelector('#filter');i.value='';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await sleep(200);

    // A7: vendor and product come from their own fields
    await page.ev(`(()=>{const i=document.querySelector('#cve-text');i.value='CVE-2024-34000';i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
    await page.ev(`document.querySelector('#rank-btn').click()`);
    // wait for the new ranking, not just for a vendor cell to exist (the old
    // table already had them)
    await waitFor(
      page,
      `document.querySelector('#table-body tr.row .c-v span') && document.querySelector('#table-body tr.row .c-v span').textContent.includes('palo alto networks') && document.querySelectorAll('#table-body tr.row').length === 1`
    );
    const cells = await page.ev(
      `[...document.querySelectorAll('#table-body tr.row .c-v span')].map((s)=>(s.className||'plain')+':'+s.textContent).join('|')`
    );
    check('vendor cell splits vendor and product', cells === 'plain:palo alto networks|sub:pan-os', cells);

    // 9. a UTF-16 file with malformed IDs ranks straight away
    const dir = mkdtempSync(path.join(os.tmpdir(), 'e2e-file-'));
    const file = path.join(dir, 'scan.txt');
    writeFileSync(file, Buffer.from('\uFEFFCVE-2021-44228\nCVE-21-1234\nCVE 2021 44228\n', 'utf16le'));
    await page.ev(`location.href='/'`);
    await sleep(1200);
    await page.file('#file-input', file);
    check('file ranks without another click', await waitFor(page, `!document.querySelector('#results-screen').hidden`));
    s = await page.ev(state);
    check('UTF-16 file found its one CVE', s.note.startsWith('Found 1 CVE in scan.txt.'), s.note);
    check('malformed IDs are listed with the count', s.note.includes('2 not recognised: CVE-21-1234, CVE 2021 44228.'), s.note);
    check('only the valid id was ranked', s.rows.length === 1 && s.rows[0] === 'CVE-2021-44228', s.rows.join(','));
    check(
      'malformed listed under the headline',
      s.invalid.includes('2 not recognised: CVE-21-1234, CVE 2021 44228.'),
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
    const unknown = await page.ev(`document.querySelector('.detail .box').textContent`);
    check('unknown CVE shows its status, not an error', unknown.includes('Not found') && !unknown.includes('could not be loaded'), unknown);
    check(
      'no console errors overall',
      page.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0,
      page.log.join(' | ')
    );

    // 10. no sideways scroll at 360 px
    const phone = await open(base + '/?sample&theme=light', { w: 360, h: 800 });
    try {
      await waitFor(phone, `document.querySelectorAll('#table-body tr.row').length > 0`);
      const scroll = await phone.ev(`document.documentElement.scrollWidth - window.innerWidth`);
      check('no sideways scroll at 360', scroll <= 0, String(scroll));
    } finally {
      phone.close();
    }

    // A5: paging moves the table into view, announces, and keeps focus sane
    const denseIds = Object.keys(
      JSON.parse(readFileSync(path.join(REPO, 'mock', 'dense.json'), 'utf8'))
    );
    const pager = await open(base + '/');
    try {
      await pager.ev(`(()=>{const i=document.querySelector('#cve-text');i.value=${JSON.stringify(denseIds)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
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
      check('a smaller result set clamps the page', clamped === 'Showing 101 to 144 of 144', clamped);
      await pager.ev(`document.querySelector('[data-group=P4]').click()`);
      await sleep(200);
    } finally {
      pager.close();
    }

    // B1-2/C1: two quick limit changes in slow mode, with abort disabled, so
    // only the score gate can stop the late old answer
    const racer = await open('http://127.0.0.1:' + slowPort + '/');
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
    const expPhone = await open(base + '/?sample', { w: 360, h: 900 });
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
      // 15-1: the terms list is one column on a phone
      await expPhone.ev(`(()=>{const d=document.querySelectorAll('details.terms')[1];if(!d.open)d.querySelector('summary').click();})()`);
      await sleep(200);
      const cols = await expPhone.ev(`getComputedStyle(document.querySelectorAll('details.terms')[1].querySelector('dl')).gridTemplateColumns`);
      check('terms list is one column on a phone', cols.split(' ').length === 1, cols);
    } finally {
      expPhone.close();
    }

    // 11. error state with Retry
    const errPage = await open('http://127.0.0.1:' + errPort + '/');
    try {
      await waitFor(errPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await errPage.ev(`document.querySelector('#banner-text').textContent`);
      const retryShown = await errPage.ev(`!document.querySelector('#banner-retry').hidden`);
      check('error state shows a banner', bannerText.startsWith('Could not'), bannerText);
      check('error state offers Retry', retryShown);
      await errPage.ev(`document.querySelector('#banner-retry').click()`);
      await sleep(600);
      check('Retry keeps the error while the backend is down', (await errPage.ev(`!document.querySelector('#banner').hidden`)) === true);
    } finally {
      errPage.close();
    }

    // 12. no-data state
    const dataPage = await open('http://127.0.0.1:' + dataPort + '/');
    try {
      await waitFor(dataPage, `!document.querySelector('#banner').hidden`);
      const bannerText = await dataPage.ev(`document.querySelector('#banner-text').textContent`);
      check('no data says the download is running', bannerText.includes('The first data download is running.'), bannerText);
    } finally {
      dataPage.close();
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
