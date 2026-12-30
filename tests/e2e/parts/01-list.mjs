// Part 01: the list view, the old run.mjs sections 1 to 9, on one page: the sample ranking and the default order, the theme change, the terms, the labels, the filters, the exports, the sorting, the threshold line, the details panel and the UTF-16 file.
// estimate: 30 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep, waitFor, state } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  const page = await open(servers.main + '/#list');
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
  check('terms open with the six terms', opened.open && opened.dts === 'CVSS|EPSS|KEV|Your limits|Public exploit|Easy to automate, full control', JSON.stringify(opened));
  check('the map keeps its size when the terms open', mapBefore === mapAfter, mapBefore + ' -> ' + mapAfter);
  await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
  await sleep(150);

  // the quiet "Public exploit" label in Your list: the P2 row with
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

  // 5. the limits are set in the number fields; the chart shows them as labels
  check('no slider in the list', (await page.ev(`document.querySelectorAll('[role=slider]').length`)) === 0);
  const before = await page.ev(`document.querySelector('#cvss-thr').value`);
  await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='7';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
  await sleep(700);
  const afterField = await page.ev(`document.querySelector('#cvss-thr').value`);
  const knobLabel = await page.ev(`document.querySelector('#results-plot .knob[data-axis=x]').textContent`);
  check(
    'the field sets the limit and the label shows it',
    afterField !== before && knobLabel === '7.0',
    before + ' -> ' + afterField + ' / ' + knobLabel
  );
  await page.ev(`(()=>{const i=document.querySelector('#cvss-thr');i.value='6';i.dispatchEvent(new Event('input',{bubbles:true}));i.dispatchEvent(new Event('change',{bubbles:true}))})()`);
  await sleep(700);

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
  const knobNow = await page.ev(`document.querySelector('#results-plot .knob[data-axis=x]').textContent`);
  const savedNow = await page.ev(`JSON.parse(localStorage.getItem('cveque-thresholds')).cvss_threshold`);
  check(
    'a bad value returns to the last committed limit',
    knobNow === '9.0' && savedNow === 9,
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
  // after the text stands the "How EPSS works" link, so the row's
  // text ends with its words
  check(
    'the chance reads plainly at the top',
    epss1 === 'More than 99.9% in the next 30 days. Higher than 99.9% of all CVEs. How EPSS works',
    epss1
  );
  // the panel says the public exploit as a fact, P1+ too (this row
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
    // the real set's percentile for CVE-2022-0001 is 44.9%, not the old mock's 78.0%;
    // the "How EPSS works" link stands after the text
    epss2 === '0.51% in the next 30 days. Higher than 44.9% of all CVEs. How EPSS works',
    epss2
  );
  const exploit2 = await page.ev(panelFact('Exploit'));
  check('the panel says the public exploit for the P2 row too', exploit2 === 'Public, says CISA or NVD', exploit2);
  await page.ev(`document.querySelector('.cp-close').click()`);
  // a row without the bit says nothing: no Exploit line, and the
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
  // says the one name the search writes for it, never the id twice
  check('vendor cell splits vendor and product', cells === 'plain:Moodle', cells);

  // 9. a UTF-16 file with a dashed id, a broken id and a space-shaped id
  // ranks straight away (the en dash and the space are read)
  const dir = mkdtempSync(path.join(os.tmpdir(), 'e2e-file-'));
  const file = path.join(dir, 'scan.txt');
  writeFileSync(
    file,
    Buffer.from('\uFEFFCVE-2021-44228\nCVE\u20132021\u201344228\nCVE-21-1234\nCVE 2024 3094\n', 'utf16le')
  );
  await page.send('Page.reload');
  await waitFor(page, `!document.getElementById('start-screen').hidden && document.getElementById('results-screen').hidden`);
  // the start screen stands in the HTML before the script listens to the
  // field: a file handed over earlier is lost, so wait for the whole load
  await waitFor(page, `document.readyState === 'complete'`, 30000);
  await page.file('#file-input', file);
  check('file ranks without another click', await waitFor(page, `!document.querySelector('#results-screen').hidden`));
  // the screen opens before the ranking is done: the rows are the end
  await waitFor(page, `document.querySelectorAll('#table-body tr.row').length === 2`);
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

  } finally {
    page.close();
  }
}
