// Part 36: the levels first page at every size (task 76): no name or tile on
// another, all inside the picture, four in a row on a phone, sixty frames a
// second with the year, no console message.
// estimate: 40 seconds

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

// The box check the task asks for: no name overlaps another name or another
// tile, nothing stands outside the picture, and a phone has at most four tiles
// in a row.
const NAME_OVERLAP = `(() => {
  const names = [...document.querySelectorAll('.lv-name')];
  const bad = [];
  const rects = names.map((n) => n.getBoundingClientRect());
  const hits = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  for (let i = 0; i < rects.length; i++) {
    for (let j = i + 1; j < rects.length; j++) {
      if (hits(rects[i], rects[j])) bad.push(names[i].textContent + '~' + names[j].textContent);
    }
  }
  const pic = document.getElementById('lv-pic').getBoundingClientRect();
  const rows = {};
  for (const tile of document.querySelectorAll('.lv-tile')) {
    const box = tile.getBoundingClientRect();
    rects.forEach((r, i) => {
      if (names[i].parentNode !== tile && hits(box, r)) bad.push('tile ' + tile.dataset.node + ' on ' + names[i].textContent);
      if (r.bottom > pic.bottom + 1 || r.left < pic.left - 1 || r.right > pic.right + 1) bad.push('outside ' + names[i].textContent);
    });
    const y = Math.round(box.top);
    rows[y] = (rows[y] || 0) + 1;
  }
  if (innerWidth <= 480 && Math.max(...Object.values(rows)) > 4) bad.push('more than four in a row');
  return bad;
})()`;

export default async function ({ open, check, servers, ports }) {
  {
    // the box check at the seven widths for the three periods. One page per
    // period, resized, so the change of size is held too; the theme changes
    // colours only
    const overlaps = [];
    for (const period of ['week', 'month', 'year']) {
      const pg = await open(servers.main + '/#latest/levels/' + period, { w: 1440, h: 900 });
      try {
        await waitFor(pg, `document.querySelectorAll('.lv-name').length > 0`);
        await pg.ev(`document.getElementById('lv-pause').click()`);
        for (const w of [1440, 1000, 820, 600, 390, 360, 320]) {
          await pg.send('Emulation.setDeviceMetricsOverride', { width: w, height: 900, deviceScaleFactor: 1, mobile: false });
          await sleep(1100);
          const bad = await pg.ev(NAME_OVERLAP);
          if (bad.length) overlaps.push(w + '/' + period + ':' + bad.slice(0, 3).join(','));
        }
      } finally {
        pg.close();
      }
    }
    check('no name or tile overlaps another and all stand inside, at any width and period', overlaps.length === 0, overlaps.slice(0, 6).join(' '));
  }

  {
    // the frames per second with the year, reported and held above a floor
    const pg = await open(servers.main + '/#latest/levels/year', { w: 1440, h: 900 });
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(400);
      const f = await frames(pg, 2000);
      const fps = Math.round(f / 2);
      check('the year holds sixty frames a second', fps >= 50, fps + ' fps (' + f + ' frames)');
    } finally {
      pg.close();
    }
  }

  {
    // no console message on the levels page
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`);
      await sleep(600);
      check('the levels page logs nothing to the console', pg.log.length === 0, pg.log.slice(0, 3).join(' ;; '));
    } finally {
      pg.close();
    }
  }
}