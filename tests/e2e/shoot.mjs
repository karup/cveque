// Writes the screenshots in docs/screens/ with headless Chrome over CDP:
// start and results at 1360 in both themes, a 620-row list at 1360 in both
// themes, the 390 px iframe composite, and the big list at 390 in both themes.
// Run with `npm run shots` against dev.mjs --mock.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import zlib from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SHOTS = path.join(REPO, 'docs', 'screens');

// The first `count` CVE ids of the real mock set, read from the packed file, so
// the big-list shots rank real CVEs and not synthetic ones.
function realIds(count) {
  const packed = JSON.parse(zlib.gunzipSync(readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const ids = [];
  for (const name of Object.keys(packed.files)) {
    if (!/^c\//.test(name)) continue;
    const file = JSON.parse(Buffer.from(packed.files[name], 'base64').toString('utf8'));
    for (const entry of file.cves || []) ids.push(entry.cve);
  }
  return ids.slice(0, count);
}

async function startServer(port) {
  const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--mock', '--port=' + port], {
    stdio: 'ignore',
  });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/data/index.json');
      return child;
    } catch {
      await sleep(120);
    }
  }
  child.kill();
  throw new Error('dev server did not start');
}

async function main() {
  const chrome = findChrome();
  if (!chrome) {
    console.log('SKIP: no Chrome found (set CHROME_PATH to take the screenshots)');
    process.exit(0);
  }
  const port = 8900 + Math.floor(Math.random() * 90);
  const server = await startServer(port);
  const base = 'http://127.0.0.1:' + port;
  const bigIds = realIds(620);

  try {
    for (const theme of ['light', 'dark']) {
      const page = await open(base + '/?theme=' + theme + '#list');
      await sleep(800);
      await page.shot(path.join(SHOTS, 'start-' + theme + '-1360.webp'));
      await page.ev(`document.querySelector('#sample-btn').click()`);
      for (let i = 0; i < 50; i++) {
        await sleep(150);
        if (await page.ev(`document.querySelectorAll('#table-body tr.row').length > 0`)) break;
      }
      await sleep(400);
      await page.shot(path.join(SHOTS, 'results-' + theme + '-1360.webp'), true);

      // the terms open, and an open row: light only, next to the results shot
      if (theme === 'light') {
        await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
        await sleep(250);
        await page.shot(path.join(SHOTS, 'terms-open-1360.webp'), true);
        await page.ev(`document.querySelectorAll('details.terms')[1].querySelector('summary').click()`);
        await sleep(150);
        await page.ev(`document.querySelector('#table-body .x').click()`);
        await sleep(700);
        await page.shot(path.join(SHOTS, 'open-row-1360.webp'), true);
        await page.ev(`document.querySelector('#table-body .x').click()`);
        await sleep(150);
      }

      // the big list: 620 ranked CVEs
      await page.ev(`(()=>{const i=document.querySelector('#cve-text');i.value=${JSON.stringify(bigIds)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
      await page.ev(`document.querySelector('#rank-btn').click()`);
      for (let i = 0; i < 80; i++) {
        await sleep(150);
        if (await page.ev(`document.querySelector('#list-title').textContent.includes('620')`)) break;
      }
      await sleep(600);
      await page.shot(path.join(SHOTS, 'big-' + theme + '-1360.webp'), true);
      page.close();

      const phone = await open(base + '/?theme=' + theme + '#list', { w: 390, h: 2000 });
      await phone.ev(`(()=>{const i=document.querySelector('#cve-text');i.value=${JSON.stringify(bigIds)};i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
      await phone.ev(`document.querySelector('#rank-btn').click()`);
      for (let i = 0; i < 80; i++) {
        await sleep(150);
        if (await phone.ev(`document.querySelector('#list-title').textContent.includes('620')`)) break;
      }
      await sleep(600);
      await phone.shot(path.join(SHOTS, 'big-phone-' + theme + '.webp'), true);
      phone.close();
    }

    // the environment view: empty, the example, one system opened, in light
    // and dark at 1440 and 390
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 1000], [390, 1400]]) {
        const envPage = await open(base + '/?theme=' + theme + '#environment', { w: width, h: height });
        await sleep(900);
        const tag = theme + '-' + width;
        await envPage.shot(path.join(SHOTS, 'env-empty-' + tag + '.webp'), true);
        await envPage.ev(`document.getElementById('empty-example').click()`);
        for (let i = 0; i < 50; i++) {
          await sleep(150);
          if (await envPage.ev(`document.querySelectorAll('#fix-list .fix-cve').length > 0`)) break;
        }
        await sleep(500);
        await envPage.shot(path.join(SHOTS, 'env-example-' + tag + '.webp'), true);
        await envPage.ev(`document.querySelector('#run-list .sys-open').click()`);
        await sleep(400);
        await envPage.shot(path.join(SHOTS, 'env-open-' + tag + '.webp'), true);
        envPage.close();
      }
    }

    // the first page: light and dark at 1440 and 390, and one row opened
    // beside the 1440 shots
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 900], [390, 1400]]) {
        const pg = await open(base + '/?theme=' + theme, { w: width, h: height });
        await sleep(900);
        const tag = theme + '-' + width;
        await pg.shot(path.join(SHOTS, 'latest-' + tag + '.webp'), width !== 1440);
        if (width === 1440) {
          await pg.ev(`document.querySelectorAll('#latest-rows summary')[1].click()`);
          await sleep(300);
          await pg.shot(path.join(SHOTS, 'latest-open-' + tag + '.webp'));
          // the month: the P1 rows join, with their circles beside the diamonds
          await pg.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change')); })()`);
          await sleep(900);
          await pg.shot(path.join(SHOTS, 'latest-month-' + tag + '.webp'));
        }
        pg.close();
      }
    }

    // the six views of the first page, whole page: ranked, SaaS, App,
    // Dependencies, Company, Way in, in light and dark at 1440, 390 and 360
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 900], [390, 1200], [360, 1200]]) {
        for (const view of ['rank', 'saas', 'app', 'deps', 'office', 'way']) {
          const pg = await open(base + '/?theme=' + theme + '#latest/' + view, { w: width, h: height });
          await sleep(900);
          const want =
            view === 'rank'
              ? `document.querySelectorAll('#latest-rows .lt-row').length > 0`
              : `!document.getElementById('latest-layout').hidden && document.querySelectorAll('#latest-rows .lt-row').length > 0`;
          for (let i = 0; i < 40; i++) {
            await sleep(150);
            if (await pg.ev(want)) break;
          }
          await sleep(400);
          await pg.shot(path.join(SHOTS, 'latest-' + view + '-' + theme + '-' + width + '.webp'), true);
          pg.close();
        }
      }
    }

    // the drawing: the example at the start, the arrangements, one selected
    // and one with a firewall, in light and dark at 1440, and the phone
    const loadMap = async (pg) => {
      await sleep(900);
      await pg.ev(`document.getElementById('empty-example').click()`);
      for (let i = 0; i < 60; i++) {
        await sleep(150);
        if (await pg.ev(`document.querySelectorAll('#map-area .tile').length > 0`)) break;
      }
      await sleep(500);
    };
    for (const theme of ['light', 'dark']) {
      const pg = await open(base + '/?theme=' + theme + '#environment', { w: 1440, h: 1000 });
      await loadMap(pg);
      const tag = theme + '-1440';
      await pg.shot(path.join(SHOTS, 'map-start-' + tag + '.webp'), true);
      await pg.ev(`document.querySelector('[data-arrange=reach]').click()`);
      await sleep(900); // let the tiles glide to their new places
      await pg.shot(path.join(SHOTS, 'map-reach-' + tag + '.webp'), true);
      await pg.ev(`document.querySelector('[data-arrange=urgency]').click()`);
      await sleep(900);
      await pg.shot(path.join(SHOTS, 'map-urgency-' + tag + '.webp'), true);
      await pg.ev(`document.querySelector('[data-arrange=layers]').click()`);
      await sleep(900);
      // a system with findings and offers, not the internet: Jenkins
      await pg.ev(`(() => { const b = [...document.querySelectorAll('#map-area .tile')].find((t) => /Jenkins/.test(t.getAttribute('aria-label') || '')); (b || document.querySelector('#map-area .tile')).click(); })()`);
      await sleep(900);
      await pg.shot(path.join(SHOTS, 'map-selected-' + tag + '.webp'), true);
      const chip = await pg.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      const area = await pg.ev(`(() => { const r = document.getElementById('map-area').getBoundingClientRect(); return { x: r.x + r.width * 0.15, y: r.y + r.height * 0.85 }; })()`);
      await pg.mouse('mousePressed', chip.x, chip.y);
      await pg.mouse('mouseMoved', area.x, area.y);
      await pg.mouse('mouseReleased', area.x, area.y);
      await sleep(600);
      await pg.shot(path.join(SHOTS, 'map-firewall-' + tag + '.webp'), true);
      pg.close();
    }
    const phoneMap = await open(base + '/?theme=light#environment', { w: 390, h: 1400 });
    await loadMap(phoneMap);
    await phoneMap.shot(path.join(SHOTS, 'map-start-light-390.webp'), true);
    phoneMap.close();

    // the fix queue and the compare: light and dark at 1440, 768 and 390
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 1000], [768, 1000], [390, 1400]]) {
        const pg = await open(base + '/?theme=' + theme + '#environment', { w: width, h: height });
        await sleep(900);
        await pg.ev(`document.getElementById('empty-example').click()`);
        for (let i = 0; i < 60; i++) {
          await sleep(150);
          if (await pg.ev(`document.querySelectorAll('#run-list .sys').length > 0`)) break;
        }
        await pg.ev(`document.getElementById('env-run').click()`);
        for (let i = 0; i < 80; i++) {
          await sleep(150);
          if (await pg.ev(`document.getElementById('nav-env-count').textContent !== ''`)) break;
        }
        const tag = theme + '-' + width;
        await pg.ev(`window.location.hash = '#queue'`);
        for (let i = 0; i < 60; i++) {
          await sleep(150);
          if (await pg.ev(`document.querySelectorAll('.q-row').length > 0`)) break;
        }
        await sleep(400);
        await pg.shot(path.join(SHOTS, 'queue-' + tag + '.webp'), true);
        await pg.ev(`window.location.hash = '#compare'`);
        for (let i = 0; i < 60; i++) {
          await sleep(150);
          if (await pg.ev(`document.querySelectorAll('#cmp-list li').length > 0`)) break;
        }
        // the built-in axes are there as soon as the findings are
        for (let i = 0; i < 40; i++) {
          await sleep(150);
          if (await pg.ev(`document.getElementById('cmp-x').options.length > 0`)) break;
        }
        await sleep(400);
        // on a phone the list runs with the page, so the whole page is taller
        // than Chrome can capture: the view shot shows the list first
        await pg.shot(path.join(SHOTS, 'compare-' + tag + '.webp'), width !== 390);
        pg.close();
      }
    }

    // the search box with waf, router and splnk, light and dark at 1440 and 390
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 900], [390, 900]]) {
        for (const word of ['waf', 'router', 'splnk']) {
          const pg = await open(base + '/?theme=' + theme, { w: width, h: height });
          await sleep(800);
          await pg.ev(`(() => { const i = document.getElementById('latest-q'); i.value = ${JSON.stringify(word)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
          for (let i = 0; i < 40; i++) {
            await sleep(120);
            if (await pg.ev(`!document.getElementById('latest-listbox').hidden`)) break;
          }
          await sleep(300);
          await pg.shot(path.join(SHOTS, 'search-' + word + '-' + theme + '-' + width + '.webp'));
          pg.close();
        }
      }
    }

    // the Export menu, open in the header, with the example loaded so the
    // count shows, in light and dark at 1440 and 390
    for (const theme of ['light', 'dark']) {
      for (const [width, height] of [[1440, 900], [390, 900]]) {
        const pg = await open(base + '/?theme=' + theme + '#environment', { w: width, h: height });
        await sleep(800);
        await pg.ev(`document.getElementById('empty-example').click()`);
        for (let i = 0; i < 50; i++) {
          await sleep(150);
          if (await pg.ev(`document.querySelectorAll('#run-list .sys').length > 0`)) break;
        }
        await pg.ev(`document.getElementById('export-btn').click()`);
        await sleep(300);
        await pg.shot(path.join(SHOTS, 'export-menu-' + theme + '-' + width + '.webp'));
        pg.close();
      }
    }

    // the 390 px composite of the start and results screens
    const frame = await open(base + '/shots/phone.html', { w: 1720, h: 2500 });
    await sleep(2500);
    await frame.shot(path.join(SHOTS, 'phone.webp'));
    frame.close();
  } finally {
    server.kill();
  }
  console.log('screenshots written to docs/screens/');
  process.exit(0);
}

main();
