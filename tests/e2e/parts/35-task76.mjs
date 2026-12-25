// Part 35: the levels first page, task 76. The default tab and the addresses,
// the old addresses, every row placed, a pressed tile filtering, dragging a
// tile by mouse (a neighbour is pulled, it stays, no filter), Tidy up, Pause
// and reduced motion with no frames, hover on a row, the panel, a change of
// period. The sizes are in part 36.
// estimate: 25 seconds

import { sleep, waitFor } from '../helpers.mjs';

// Count the animation frames over a window, to prove the picture is still or
// still moving.
async function frames(pg, ms) {
  await pg.ev(`(() => {
    window.__fc = 0;
    if (!window.__frHooked) {
      window.__frHooked = true;
      const orig = window.requestAnimationFrame.bind(window);
      window.requestAnimationFrame = (cb) => { window.__fc++; return orig(cb); };
    }
    return true;
  })()`);
  await sleep(ms);
  return pg.ev(`window.__fc`);
}

export default async function ({ open, check, servers, ports }) {
  {
    // the default tab and the addresses
    const pg = await open(servers.main + '/');
    try {
      const up = await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      check(
        'the empty hash opens Levels first and pressed',
        up &&
          (await pg.ev(`document.body.dataset.view`)) === 'latest' &&
          (await pg.ev(`!document.getElementById('latest-levels').hidden`)) === true &&
          (await pg.ev(`document.querySelector('.latest-plot').hidden`)) === true &&
          (await pg.ev(`document.querySelector('#latest-lens button[aria-pressed=true]').textContent`)) === 'Levels',
        await pg.ev(`[...document.querySelectorAll('#latest-lens button')].map((b) => b.textContent).join('|')`)
      );
      // the badges carry the true number: the ways and the places each hold all
      const placed = await pg.ev(`(() => {
        const sum = (sel) => [...document.querySelectorAll(sel)].reduce((a, b) => a + (b.textContent ? 1 : 0), 0);
        const badgeSum = (pre) => [...document.querySelectorAll('.lv-tile')]
          .filter((t) => t.dataset.node.startsWith(pre))
          .reduce((a, t) => a + (t.querySelector('.lv-badge') ? Number(t.querySelector('.lv-badge').textContent) : 0), 0);
        return { w: badgeSum('w'), p: badgeSum('p'), rows: document.querySelectorAll('#latest-rows .lt-row').length };
      })()`);
      check('every row lands on one way and one place', placed.w === 37 && placed.p === 37, JSON.stringify(placed));
      // an old rank address still opens the dot chart
      await pg.ev(`window.location.hash = '#latest/rank/week'`);
      await waitFor(pg, `(document.querySelector('.latest-plot').hidden === false)`);
      check('the old rank address opens the dot chart', (await pg.ev(`document.querySelector('.latest-plot').hidden`)) === false);
      // an old way address opens Levels
      await pg.ev(`window.location.hash = '#latest/way/week'`);
      await waitFor(pg, `!document.getElementById('latest-levels').hidden`);
      check('the old way address opens Levels', (await pg.ev(`document.getElementById('latest-levels').hidden`)) === false);
    } finally {
      pg.close();
    }
  }

  {
    // press and filter, then the panel and hover
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await pg.ev(`document.querySelector('[data-node="wdirect"]').click()`);
      await sleep(250);
      const filtered = await pg.ev(`(() => ({
        pressed: document.querySelector('[data-node="wdirect"]').getAttribute('aria-pressed'),
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        clear: !document.getElementById('latest-clear').hidden,
      }))()`);
      check(
        'a pressed way tile filters the list and says its name',
        filtered.pressed === 'true' &&
          filtered.title === 'Fix first: Straight in' &&
          Number(filtered.count.replace(/\D/g, '')) > 0 &&
          filtered.clear,
        JSON.stringify(filtered)
      );
      // pressed again: all
      await pg.ev(`document.querySelector('[data-node="wdirect"]').click()`);
      await sleep(250);
      check(
        'pressed again the list holds all',
        (await pg.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first' &&
          (await pg.ev(`document.querySelector('[data-node="wdirect"]').getAttribute('aria-pressed')`)) === 'false'
      );
      // the sentence's CVE is a button that opens the panel
      await pg.ev(`document.querySelector('#lv-say .lv-cve').click()`);
      await sleep(300);
      check('the sentence CVE opens the panel', (await pg.ev(`document.getElementById('cve-panel').open`)) === true);
      await pg.ev(`document.querySelector('.cp-close').click()`);
      await sleep(200);
      // a click on a row opens the panel
      await pg.ev(`document.querySelectorAll('#latest-rows .lt-open')[2].click()`);
      await sleep(300);
      check('a row click opens the panel', (await pg.ev(`document.getElementById('cve-panel').open`)) === true);
      await pg.ev(`document.querySelector('.cp-close').click()`);
      // hover on a row shows that CVE in the sentence and holds the walk
      const rowBox = await pg.ev(`(() => { const r = document.querySelectorAll('#latest-rows .lt-open')[4].getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
      await pg.mouse('mouseMoved', rowBox.x, rowBox.y);
      await sleep(300);
      const cve = await pg.ev(`document.querySelectorAll('#latest-rows .lt-row')[4].dataset.cve`);
      check('hovering a row shows it in the sentence', (await pg.ev(`document.getElementById('lv-say').textContent`)).includes(cve), cve);
    } finally {
      pg.close();
    }
  }

  {
    // drag by mouse: a tile follows, a neighbour is pulled, it stays, no
    // filter; Tidy up puts it back
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(400);
      const at = () =>
        pg.ev(`Object.fromEntries([...document.querySelectorAll('.lv-tile')].map((t) => {
          const m = t.style.transform.match(/-?[\\d.]+/g).map(Number);
          return [t.dataset.node, m];
        }))`);
      const away = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1]);
      const before = await at();
      const box = await pg.ev(`(() => { const r = document.querySelector('[data-node="waccount"]').getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
      await pg.mouse('mousePressed', box.x, box.y);
      await pg.mouse('mouseMoved', box.x + 40, box.y + 30);
      await pg.mouse('mouseMoved', box.x + 90, box.y + 60);
      await sleep(900);
      const during = await at();
      await pg.mouse('mouseReleased', box.x + 90, box.y + 60);
      await sleep(1600);
      const after = await at();
      const page = await pg.ev(`({
        tidy: !document.getElementById('lv-tidy').hidden,
        pressed: document.querySelector('[data-node="waccount"]').getAttribute('aria-pressed'),
        title: document.getElementById('latest-list-title').textContent,
      })`);
      check(
        'a dragged tile stays where it was dropped, offers Tidy up and never filters',
        away(after.waccount, before.waccount) > 80 && page.tidy && page.pressed === 'false' && page.title === 'Fix first',
        JSON.stringify([before.waccount, after.waccount, page])
      );
      check(
        'its neighbour is pulled along during the drag and springs back',
        away(during.net, before.net) > 8 && away(after.net, before.net) < 3,
        JSON.stringify([before.net, during.net, after.net])
      );
      // the press after a drag counts
      const now = await pg.ev(`(() => { const r = document.querySelector('[data-node="waccount"]').getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
      await pg.mouse('mousePressed', now.x, now.y);
      await pg.mouse('mouseReleased', now.x, now.y);
      await sleep(300);
      const pressed = await pg.ev(`({ title: document.getElementById('latest-list-title').textContent, pale: document.querySelectorAll('.lv-tile.pale').length })`);
      check('a press after a drag filters', pressed.title === 'Fix first: With an account' && pressed.pale > 0, JSON.stringify(pressed));
      // another view and back: the tile and the list agree
      await pg.ev(`location.hash = '#latest/rank/week'`);
      await sleep(400);
      await pg.ev(`location.hash = '#latest/levels/week'`);
      await sleep(600);
      const back = await pg.ev(`({ title: document.getElementById('latest-list-title').textContent, on: document.querySelectorAll('.lv-tile[aria-pressed=true]').length, pale: document.querySelectorAll('.lv-tile.pale').length })`);
      check('another view and back lets the pressed tile go everywhere', back.title === 'Fix first' && back.on === 0 && back.pale === 0, JSON.stringify(back));
      await pg.ev(`document.getElementById('lv-tidy').click()`);
      await sleep(1600);
      const tidy = await at();
      check('Tidy up puts the tiles back', away(tidy.waccount, before.waccount) < 3 && (await pg.ev(`document.getElementById('lv-tidy').hidden`)) === true, JSON.stringify([before.waccount, tidy.waccount]));
    } finally {
      pg.close();
    }
  }

  {
    // Pause and reduced motion: no frames while paused and at rest
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(400);
      const running = await frames(pg, 1000);
      await pg.ev(`document.getElementById('lv-pause').click()`);
      await sleep(400);
      const pausedText = await pg.ev(`document.getElementById('lv-pause').textContent`);
      const still = await frames(pg, 1000);
      check('Pause stops the frames and says Play', pausedText === 'Play' && running > 20 && still === 0, JSON.stringify({ running, still, pausedText }));
      await pg.ev(`document.getElementById('lv-pause').click()`);
      await sleep(300);
      check('Play says Pause again', (await pg.ev(`document.getElementById('lv-pause').textContent`)) === 'Pause');
    } finally {
      pg.close();
    }
    const rm = await open(servers.main + '/');
    try {
      await rm.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
      await rm.ev(`location.reload()`);
      await waitFor(rm, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(500);
      const still = await frames(rm, 1000);
      const rmText = await rm.ev(`document.getElementById('lv-pause').textContent`);
      check('reduced motion starts paused with no frames', rmText === 'Play' && still === 0, rmText + ' ' + still);
    } finally {
      rm.close();
    }
  }

  {
    // a change of period keeps the picture and the dragged places
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(300);
      await pg.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change')); })()`);
      await waitFor(pg, `location.hash === '#latest/levels/month'`);
      await sleep(400);
      check(
        'the period change stays on Levels and re-draws it',
        (await pg.ev(`!document.getElementById('latest-levels').hidden`)) === true &&
          (await pg.ev(`document.querySelectorAll('.lv-tile').length`)) > 0,
        await pg.ev(`location.hash`)
      );
    } finally {
      pg.close();
    }
  }
}
