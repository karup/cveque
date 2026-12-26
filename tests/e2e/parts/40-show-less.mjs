// Part 40: the way back from an opened list: "Show less" floats while the list is on screen and leads to its head.
// estimate: 12 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

// Where the one "Show less" of a box stands: on screen, and by how much its
// box goes past the window.
const seen = (box) => `(() => {
  const root = document.querySelector(${JSON.stringify(box)});
  const b = root && root.querySelector('.list-less button');
  if (!b) return null;
  const r = b.getBoundingClientRect();
  return { on: r.top >= 0 && r.bottom <= innerHeight, h: Math.round(r.height), text: b.textContent, rows: root.querySelectorAll('li, .lt-row').length };
})()`;

export default async function ({ open, check, servers }) {
  for (const [w, h] of [[390, 844], [1440, 900]]) {
    const at = ' at ' + w;
    const pg = await open(servers.main + '/?theme=light#environment', { w, h });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`);
      await pg.ev(`document.getElementById('empty-example').click()`);
      await waitFor(pg, `!!document.querySelector('#env-title .h-answer')`, 15000);
      if (w > 700) await pg.ev(`document.getElementById('form-lists').click()`);
      await waitFor(pg, `!!document.querySelector('#fix-list [data-focus-key="more-hand"]')`);
      const before = await pg.ev(`document.querySelectorAll('.fix-hand li').length`);
      await pg.ev(`document.querySelector('[data-focus-key="more-hand"]').click()`);
      await sleep(200);
      // in the middle of the open list, far from both of its ends
      await pg.ev(`document.querySelectorAll('.fix-hand li')[12].scrollIntoView({ block: 'center' })`);
      await sleep(150);
      const mid = await pg.ev(seen('.fix-hand'));
      check('an opened list has a floating "Show less"' + at, !!mid && mid.on && mid.h >= 44 && /^Show less/.test(mid.text) && mid.rows > before, before + ' -> ' + JSON.stringify(mid));
      await pg.ev(`document.querySelector('.fix-hand .list-less button').click()`);
      await sleep(200);
      const back = await pg.ev(`(() => {
        const s = document.querySelector('.fix-hand');
        const top = s.getBoundingClientRect().top;
        return { rows: s.querySelectorAll('li').length, headOn: top >= 0 && top < innerHeight, less: !!s.querySelector('.list-less'), focus: document.activeElement.dataset.focusKey };
      })()`);
      check('"Show less" closes the list, shows its head and keeps the cursor' + at, back.rows === before && back.headOn && !back.less && back.focus === 'more-hand', JSON.stringify(back));
      // one system's own list
      const key = await pg.ev(`(() => { const b = [...document.querySelectorAll('#fix-list [data-focus-key^="more-t"]')][0]; if (!b) return null; b.click(); return b.dataset.focusKey; })()`);
      await sleep(150);
      const one = await pg.ev(`(() => { const b = document.querySelector('#fix-list .list-less button'); if (!b) return null; b.click(); return document.querySelector('#fix-list .list-less') === null && document.activeElement.dataset.focusKey; })()`);
      check('the list of one system closes again' + at, !!key && one === key, key + ' -> ' + one);
    } finally {
      pg.close();
    }

    const first = await open(servers.main + '/?theme=light#latest', { w, h });
    try {
      await waitFor(first, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 9000);
      await first.ev(`document.querySelector('#latest-rows .lt-rest button').click()`);
      await sleep(200);
      await first.ev(`document.querySelectorAll('#latest-rows .lt-row')[18].scrollIntoView({ block: 'center' })`);
      await sleep(150);
      const mid = await first.ev(seen('#latest-rows'));
      check('the first page: the opened list has it too' + at, !!mid && mid.on && mid.rows > 8, JSON.stringify(mid));
      await first.ev(`document.querySelector('#latest-rows .list-less button').click()`);
      await sleep(200);
      const back = await first.ev(`(() => { const top = document.getElementById('latest-list-title').getBoundingClientRect().top; return { rows: document.querySelectorAll('#latest-rows .lt-row').length, headOn: top >= 0 && top < innerHeight }; })()`);
      check('the first page: it closes and shows the head' + at, back.rows === 8 && back.headOn, JSON.stringify(back));
    } finally {
      first.close();
    }
  }

  // the list on the card of the drawing scrolls in the card, and so does its button
  const card = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 900 });
  try {
    await waitFor(card, `!document.getElementById('env-empty').hidden`);
    await card.ev(`document.getElementById('empty-example').click()`);
    await waitFor(card, `!!document.querySelector('#map-first [data-focus-key="more-first"]')`, 15000);
    await card.ev(`document.querySelector('#map-first [data-focus-key="more-first"]').click()`);
    await sleep(200);
    const top = await card.ev(seen('#map-first'));
    await card.ev(`document.querySelector('#map-first .list-less button').click()`);
    await sleep(200);
    const back = await card.ev(`({ less: !!document.querySelector('#map-first .list-less'), top: document.getElementById('map-first').scrollTop, page: scrollY })`);
    check('the card: "Show less" is in sight and closes the list', !!top && top.on && !back.less && back.page === 0, JSON.stringify([top, back]));
  } finally {
    card.close();
  }
}
