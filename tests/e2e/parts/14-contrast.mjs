// Part 14: the contrast sweep E12: every visible button on every view, in light and in dark.
// estimate: 18 seconds (the runner runs the longest parts first)

import path from 'node:path';
import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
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
      const pg = await open(servers.main + '/?theme=' + theme, { w: 1440, h: 900 });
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
  }
}
