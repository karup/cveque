// Part 47: "Next up" on the first page: the P2 CVEs that CISA itself calls
// easy to automate with full control, below the rows of "Fix first". The
// heading and its number, the two quiet lines, the rows by the same rowNode
// with their numbers from 1, "Show all" and "Show less", the panel by mouse
// and by keyboard, the hidden product, the pressed level, the month with an
// empty list, older data without the keys, the contrast, and the phone.
// estimate: 45 seconds

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { REPO, getFreePort, sleep, waitFor } from '../helpers.mjs';

// A real mouse press on the element a selector names: into view first, so a
// row deep in the page is under the pointer.
async function press(pg, selector) {
  const box = await pg.ev(
    `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return null;
      n.scrollIntoView({ block: 'center' });
      const r = n.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`
  );
  if (!box || typeof box !== 'object') return false;
  await pg.mouse('mouseMoved', box.x, box.y);
  await pg.mouse('mousePressed', box.x, box.y);
  await pg.mouse('mouseReleased', box.x, box.y);
  return true;
}

// A real key press on the element a selector names: the focus first, then
// Enter, the way a keyboard sends it.
async function pressKey(pg, selector) {
  const focused = await pg.ev(
    `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return false;
      n.scrollIntoView({ block: 'center' });
      n.focus(); return document.activeElement === n; })()`
  );
  if (focused !== true) return false;
  await pg.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' });
  await pg.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  return true;
}

// Close the CVE panel and wait for it to be shut and settled. The panel is a
// native dialog, so Escape closes it; the close button stands at the far right
// edge, where the layout viewport (a scrollbar narrower than the window) can
// leave its centre off-screen, so the button is the fallback, not the first
// press. The panel gives the focus back after it closes: let it settle.
async function closePanel(pg) {
  if (!(await pg.ev(`document.getElementById('cve-panel').open`))) return;
  await pg.key('Escape');
  if (!(await waitFor(pg, `document.getElementById('cve-panel').open === false`, 1500))) {
    await pg.ev(`document.querySelector('.cp-close') && document.querySelector('.cp-close').click()`);
  }
  await waitFor(pg, `document.getElementById('cve-panel').open === false`);
  await sleep(250);
  await pg.ev(`(() => { const a = document.activeElement; if (a && a.blur) a.blur(); })()`);
}

// The buttons of the open panel, as their text.
function footButtons(pg) {
  return pg.ev(`[...document.querySelectorAll('#cve-panel .cp-foot button')].map((b) => b.textContent)`);
}

// The index of the panel button whose text holds a word, or -1.
async function footIndexOf(pg, word) {
  const texts = await footButtons(pg);
  return texts.findIndex((t) => String(t).includes(word));
}

// The shape of the "Next up" section, as one read.
const nextShape = (pg) =>
  pg.ev(`(() => {
    const sec = document.getElementById('latest-next');
    const rows = [...document.querySelectorAll('#latest-next-rows .lt-row')];
    const shown = document.getElementById('latest-next-shown');
    const more = document.getElementById('latest-next-more');
    return {
      hidden: sec.hidden,
      title: document.getElementById('latest-next-title').textContent,
      count: document.getElementById('latest-next-count').textContent,
      why: document.getElementById('latest-next-why').textContent,
      cves: rows.map((r) => r.dataset.cve),
      ranks: rows.map((r) => r.querySelector('.lt-rank').textContent),
      tags: rows.map((r) => r.querySelector('.lt-tag').textContent),
      all: (() => { const b = document.querySelector('#latest-next-rows .lt-rest button'); return b ? b.textContent : null; })(),
      less: !!document.querySelector('#latest-next-rows .list-less button'),
      cut: shown.hidden ? null : shown.textContent,
      more: more.hidden ? null : more.textContent,
      scrollX: document.documentElement.scrollWidth - window.innerWidth,
    };
  })()`);

// The contrast sweep of the part: every node of the section that carries its
// own text keeps a contrast of 4.5 to its background, as part 14 sweeps the
// buttons.
const nextContrast = (pg) =>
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
    const out = [];
    const root = document.getElementById('latest-next');
    if (!root || root.hidden) return ['the section is hidden'];
    for (const n of [root, ...root.querySelectorAll('*')]) {
      const r = n.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      const cs = getComputedStyle(n);
      if (cs.visibility === 'hidden' || cs.display === 'none') continue;
      if (![...n.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim())) continue;
      const fg = nums(cs.color);
      const bg = bgOf(n);
      const l1 = rel(fg);
      const l2 = rel(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      if (ratio < 4.5) out.push((n.className || n.tagName) + '=' + ratio.toFixed(2));
    }
    return out;
  })()`);

// The set without the "Next up" keys: a folder of the packed set whose week
// overview lost both keys, as an older export looks. The first page reads the
// index and the overview only, so the rest of the set is the packed one.
function makeOldSet(dir) {
  const packed = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const index = JSON.parse(Buffer.from(packed.files['index.json'], 'base64').toString('utf8'));
  index.built_at = new Date().toISOString();
  for (const [name, b64] of Object.entries(packed.files)) {
    if (name === 'index.json') continue;
    const full = path.join(dir, ...name.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    let bytes = Buffer.from(b64, 'base64');
    const m = /^overview-week\.[0-9a-f]{16}\.json$/.exec(name);
    if (m) {
      const o = JSON.parse(bytes.toString('utf8'));
      delete o.next_total;
      delete o.next;
      bytes = Buffer.from(JSON.stringify(o), 'utf8');
      const sha = crypto.createHash('sha256').update(bytes).digest('hex');
      const newName = 'overview-week.' + sha.slice(0, 16) + '.json';
      delete index.files[name];
      index.files[newName] = { bytes: bytes.length, sha256: sha };
      fs.writeFileSync(path.join(dir, newName), bytes);
      continue;
    }
    fs.writeFileSync(full, bytes);
  }
  fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index));
}

async function startExportServer(dir, port) {
  const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--port=' + port], {
    env: { ...process.env, CVEQUE_EXPORT: dir },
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
  throw new Error('dev server did not start on port ' + port);
}

export default async function ({ open, check, servers }) {
  {
    // the week at 1440: the heading, the number, the quiet lines, the five
    // rows with their numbers from 1, "Show all 7" and "Show less"
    const pg = await open(servers.main + '/?theme=light#latest/levels/week', { w: 1440, h: 900 });
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      const up = await waitFor(pg, `!document.getElementById('latest-next').hidden`, 9000);
      const shape = await nextShape(pg);
      check(
        'the week shows "Next up" with its number, the quiet line and five rows',
        up === true &&
          shape.hidden === false &&
          shape.title === 'Next up' &&
          shape.count === '7' &&
          shape.why === 'Severe, and CISA calls them easy to automate with full control. No known attacks.' &&
          shape.cves.length === 5 &&
          shape.ranks.join(',') === '1,2,3,4,5' &&
          shape.tags.every((t) => t === 'P2'),
        JSON.stringify(shape)
      );
      check(
        'the week line below counts the P2 beyond the list and the unscored',
        shape.more === '2,657 more are severe, with no known attacks. 786 are not rated yet.' && shape.cut === null,
        JSON.stringify({ more: shape.more, cut: shape.cut })
      );
      check('the week button opens all seven', shape.all === 'Show all 7', String(shape.all));
      await press(pg, '#latest-next-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-next-rows .lt-row').length === 7`, 5000);
      const open = await nextShape(pg);
      check('the week holds all seven and offers "Show less"', open.cves.length === 7 && open.less === true && open.all === null, JSON.stringify({ rows: open.cves.length, less: open.less }));
      await press(pg, '#latest-next-rows .list-less button');
      await waitFor(pg, `document.querySelectorAll('#latest-next-rows .lt-row').length === 5`, 5000);
      const shut = await nextShape(pg);
      check('the week "Show less" closes the list and shows its head', shut.cves.length === 5 && shut.less === false, JSON.stringify({ rows: shut.cves.length }));
      // the panel opens from a row, by the mouse
      const row = '#latest-next-rows .lt-row .lt-open';
      const firstCve = await pg.ev(`document.querySelector('#latest-next-rows .lt-row').dataset.cve`);
      await press(pg, row);
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const byMouse = await pg.ev(`document.getElementById('cve-panel-title').textContent`);
      check('the mouse opens the panel of a "Next up" row', byMouse === firstCve, JSON.stringify([byMouse, firstCve]));
      await closePanel(pg);
      // and by the keyboard: the second row, opened with Enter on its button
      const secondCve = await pg.ev(`document.querySelectorAll('#latest-next-rows .lt-row')[1].dataset.cve`);
      const keyed = await pressKey(pg, '#latest-next-rows .lt-row:nth-child(2) .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const byKey = await pg.ev(`document.getElementById('cve-panel-title').textContent`);
      check(
        'the keyboard opens the panel of a "Next up" row',
        keyed === true && byKey === secondCve && secondCve !== firstCve,
        JSON.stringify([keyed, byKey, secondCve, firstCve])
      );
      await closePanel(pg);
      // a product name with HTML stays text, in the row and in the panel
      const html = '#latest-next-rows .lt-row[data-cve="CVE-2016-5425"]';
      const asText = await pg.ev(`(() => {
        const p = document.querySelector(${JSON.stringify(html)} + ' .lt-product');
        if (!p) return null;
        return { text: p.textContent, marks: p.querySelectorAll('b, i, script').length };
      })()`);
      check(
        'a product name with HTML stays text in the row',
        !!asText && asText.text === 'Apache Tomcat <b>test</b>' && asText.marks === 0,
        JSON.stringify(asText)
      );
      // the hidden product: the two PHP rows go, and "Show again" brings them
      await press(pg, '#latest-next-rows .lt-row[data-cve="CVE-2024-8926"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const hideAt = await footIndexOf(pg, "I don't have PHP");
      check('the panel of a PHP "Next up" row says "I don\'t have PHP"', hideAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${hideAt + 1})`);
      await sleep(400);
      const gone = await nextShape(pg);
      check(
        'the hidden product takes its rows out of "Next up"',
        gone.hidden === false &&
          gone.cves.length === 5 &&
          !gone.cves.includes('CVE-2024-8926') &&
          !gone.cves.includes('CVE-2024-11236') &&
          gone.all === null,
        JSON.stringify({ rows: gone.cves.length, cves: gone.cves, all: gone.all })
      );
      await press(pg, '.latest-list .nm-line > .link');
      await sleep(200);
      await press(pg, '.latest-list .nm-pop .nm-pop-row button');
      await sleep(400);
      const back = await nextShape(pg);
      check(
        '"Show again" brings the rows back',
        back.cves.length === 5 && back.cves.includes('CVE-2024-8926') && back.cves.includes('CVE-2024-11236') && back.all === 'Show all 7',
        JSON.stringify({ rows: back.cves.length, all: back.all })
      );
      // a product that stands only in "Next up": the toast and the line of the
      // list count its CVEs, never "0 CVEs"
      await press(pg, '#latest-next-rows .lt-row[data-cve="CVE-2026-123634"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${(await footIndexOf(pg, "I don't have")) + 1})`);
      await waitFor(pg, `!document.querySelector('#latest-next-rows .lt-row[data-cve="CVE-2026-123634"]')`, 5000);
      const only = await pg.ev(`({
        line: document.querySelector('.latest-list .nm-text').textContent,
        toast: document.body.innerText.includes('Nginx Open Source is hidden, 2 CVEs.'),
        count: document.getElementById('latest-next-count').textContent,
      })`);
      check(
        'a product only in "Next up" is hidden with its count',
        only.line === '2 CVEs hidden: Nginx Open Source.' && only.toast === true && only.count === '5',
        JSON.stringify(only)
      );
      await press(pg, '.latest-list .nm-line > .link');
      await press(pg, '.latest-list .nm-pop .nm-pop-row button');
      await waitFor(pg, `document.getElementById('latest-next-count').textContent === '7'`, 5000);
      // the rows still answer the pointer after "Fix first" was drawn again
      await press(pg, '#latest-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length === 37`, 5000);
      const at = await pg.ev(`(() => { const n = document.querySelector('#latest-next-rows .lt-open'); n.scrollIntoView({ block: 'center' });
        const r = n.getBoundingClientRect(); return { x: r.left + 60, y: r.top + r.height / 2 }; })()`);
      await pg.mouse('mouseMoved', at.x, at.y);
      check(
        'a "Next up" row lights up under the pointer after "Fix first" was opened',
        (await waitFor(pg, `document.querySelector('#latest-next-rows .lt-row').classList.contains('hot')`, 3000)) === true
      );
      await press(pg, '#latest-rows .list-less button');
      // a pressed level hides the section; "Show all" in the head brings it
      // back. The tiles of the sources are divs and never filter, so the
      // press lands on a tile that carries aria-pressed (a button).
      await press(pg, '.lv-tile[aria-pressed]');
      await waitFor(pg, `document.getElementById('latest-next').hidden === true`, 5000);
      check('a pressed level hides "Next up"', (await pg.ev(`document.getElementById('latest-next').hidden`)) === true);
      await press(pg, '#latest-clear');
      await waitFor(pg, `!document.getElementById('latest-next').hidden`, 5000);
      check('the head "Show all" brings "Next up" back', (await pg.ev(`document.getElementById('latest-next').hidden`)) === false);
      // "Fix first" and the headline stay as they were
      const rest = await pg.ev(`({
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        red: document.querySelector('#latest-h1 em').textContent,
      })`);
      check(
        '"Fix first", its count and the headline stay as they were',
        rest.title === 'Fix first' && rest.count === '37' && rest.red === 'Fix these 37 first.',
        JSON.stringify(rest)
      );
    } finally {
      pg.close();
    }
  }

  {
    // the year at 1440: forty rows, the cut line, and the month with none
    const pg = await open(servers.main + '/?theme=light#latest/levels/year', { w: 1440, h: 900 });
    try {
      await waitFor(pg, `document.getElementById('latest-next-count').textContent === '206'`, 15000);
      const shape = await nextShape(pg);
      check(
        'the year shows the number 206 and five rows, and does not say that 40 are shown',
        shape.count === '206' &&
          shape.cves.length === 5 &&
          shape.all === 'Show 40' &&
          shape.cut === null,
        JSON.stringify({ count: shape.count, rows: shape.cves.length, all: shape.all, cut: shape.cut })
      );
      check(
        'the year line below counts the P2 beyond the list and the unscored',
        shape.more === '83,136 more are severe, with no known attacks. 6,411 are not rated yet.',
        String(shape.more)
      );
      await press(pg, '#latest-next-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-next-rows .lt-row').length === 40`, 8000);
      const open = await nextShape(pg);
      check(
        'the year shows its forty, says so, and offers "Show less"',
        open.cves.length === 40 && open.less === true && open.cut === '40 of 206 shown, the highest EPSS first.',
        JSON.stringify({ rows: open.cves.length, less: open.less, cut: open.cut })
      );
      await press(pg, '#latest-next-rows .list-less button');
      await waitFor(pg, `document.querySelectorAll('#latest-next-rows .lt-row').length === 5`, 5000);
      // a pressed place hides the section too, on a layout view: the pictures
      // hold only the rows of "Fix first"
      await pg.ev(`window.location.hash = '#latest/saas/year'`);
      await waitFor(pg, `!document.getElementById('latest-layout').hidden && document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      await sleep(300);
      check(
        'the section stands in a layout view while nothing is selected',
        (await pg.ev(`document.getElementById('latest-next').hidden`)) === false
      );
      await press(pg, '#latest-layout .lt-place:not(.none)');
      await waitFor(pg, `document.getElementById('latest-next').hidden === true`, 5000);
      check('a pressed place hides "Next up"', (await pg.ev(`document.getElementById('latest-next').hidden`)) === true);
      await press(pg, '#latest-clear');
      await waitFor(pg, `!document.getElementById('latest-next').hidden`, 5000);
      check('the head "Show all" brings "Next up" back in the layout view', (await pg.ev(`document.getElementById('latest-next').hidden`)) === false);
      // the month: the data holds none, so the section shows nothing and no error
      await pg.ev(`window.location.hash = '#latest/levels/month'`);
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      await sleep(400);
      const month = await pg.ev(`({
        hidden: document.getElementById('latest-next').hidden,
        rows: document.querySelectorAll('#latest-rows .lt-row').length,
        banner: document.getElementById('banner').hidden,
      })`);
      check(
        'the month with an empty list shows no "Next up" and no error',
        month.hidden === true && month.rows > 0 && month.banner === true,
        JSON.stringify(month)
      );
    } finally {
      pg.close();
    }
  }

  {
    // the contrast of the section, in light and in dark
    for (const theme of ['light', 'dark']) {
      const pg = await open(servers.main + '/?theme=' + theme + '#latest/levels/week', { w: 1440, h: 900 });
      try {
        await waitFor(pg, `!document.getElementById('latest-next').hidden`, 15000);
        const bad = await nextContrast(pg);
        check('the "Next up" section keeps its contrast in ' + theme, bad.length === 0, bad.slice(0, 6).join(' | '));
      } finally {
        pg.close();
      }
    }
  }

  {
    // the older data: a set whose week overview has neither key shows nothing
    // new here and no error
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cveque-next-up-'));
    const port = await getFreePort();
    let server = null;
    try {
      makeOldSet(dir);
      server = await startExportServer(dir, port);
      const pg = await open('http://127.0.0.1:' + port + '/?theme=light#latest/levels/week', { w: 1440, h: 900 });
      try {
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
        await sleep(400);
        const old = await pg.ev(`({
          hidden: document.getElementById('latest-next').hidden,
          rows: document.querySelectorAll('#latest-rows .lt-row').length,
          banner: document.getElementById('banner').hidden,
          bannerText: document.getElementById('banner-text').textContent,
        })`);
        check(
          'the data without the keys shows nothing new here and no error',
          old.hidden === true && old.rows > 0 && old.banner === true,
          JSON.stringify(old)
        );
      } finally {
        pg.close();
      }
    } finally {
      if (server) server.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  {
    // the phone at 390: the same section, nothing scrolls sideways
    const pg = await open(servers.main + '/?theme=light#latest/levels/week', { w: 390, h: 844 });
    try {
      await waitFor(pg, `!document.getElementById('latest-next').hidden`, 15000);
      const shape = await nextShape(pg);
      check(
        'the phone shows "Next up" with its rows and nothing scrolls sideways',
        shape.hidden === false && shape.cves.length === 5 && shape.count === '7' && shape.scrollX <= 0,
        JSON.stringify({ rows: shape.cves.length, count: shape.count, scrollX: shape.scrollX })
      );
      const row = '#latest-next-rows .lt-row[data-cve="' + (await pg.ev(`document.querySelector('#latest-next-rows .lt-row').dataset.cve`)) + '"] .lt-open';
      await press(pg, row);
      await waitFor(pg, `document.getElementById('cve-panel').open === true`, 5000);
      check('the phone opens the panel from a "Next up" row', (await pg.ev(`document.getElementById('cve-panel').open`)) === true);
      await press(pg, '.cp-close');
    } finally {
      pg.close();
    }
  }
}
