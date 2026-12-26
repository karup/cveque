// Part 07: the environment layout E7, E8 and E9: no sideways scroll and nothing cut at four widths, the same row height at 1440, and the sign-in in front of a reachable P1 system.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E7: the work view with the example and one row open has no sideways
    // scroll and nothing cut at 360, 390, 768 and 1024
    for (const width of [360, 390, 768, 1024]) {
      const narrow = await open(servers.main + '/?theme=light#environment', { w: width, h: 900 });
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
  }

  {
    // E8: at 1440 every row of the example has the same height and the same
    // column positions (the counts, version and chevron line up)
    const wide = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 900 });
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
  }

  {
    // E9: a sign-in in front of a reachable P1 system lowers it and says so,
    // and undo brings it back
    const lower = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 900 });
    try {
      await waitFor(lower, `!document.getElementById('env-empty').hidden`);
      await lower.ev(`document.getElementById('empty-example').click()`);
      await waitFor(lower, `document.querySelectorAll('#fix-list .fix-cve').length > 0`);
      // the counts come after the systems: wait for the headline that names them
      await waitFor(lower, `!!document.querySelector('#env-title .h-answer')`, 15000);
      await sleep(400);
      await lower.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'GitLab'); r.querySelector('.sys-open').click(); })()`);
      await sleep(300);
      const offer = await lower.ev(`(() => { const b = [...document.querySelectorAll('.sys-help .btn')].find((x) => /Sign-in/.test(x.textContent)); return b ? b.textContent : null; })()`);
      check('a reachable P1 system offers a sign-in', !!offer, String(offer));
      const p1Before = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      await lower.ev(`(() => { const b = [...document.querySelectorAll('.sys-help .btn')].find((x) => /Sign-in/.test(x.textContent)); b.click(); })()`);
      await waitFor(lower, `/drop/.test(document.getElementById('env-effect-text').textContent)`);
      const effectText = await lower.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect says the CVEs drop', /drop/.test(effectText), effectText);
      const p1After = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      check('the P1 counter drops', p1After !== p1Before, p1Before + ' -> ' + p1After);
      await lower.ev(`document.getElementById('env-undo').click()`);
      await waitFor(lower, `document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent === ${JSON.stringify(p1Before)}`);
      const p1Undo = await lower.ev(`document.querySelector('[data-focus-key="filter-p1"] .counter-n').textContent`);
      check('undo brings the priority back', p1Undo === p1Before, p1After + ' -> ' + p1Undo);
    } finally {
      lower.close();
    }
  }
}
