// Part 24: task 48, 48-8, 48-9 and the laptop window: the loading state, the 44 px targets, the compare colours, and the whole dock at 1366x768.
// estimate: 20 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 48-8: the loading state of the first page, on the slow mock. The state
    // is watched from the first document, because the answer lands inside the
    // time the page takes to open.
    const l8 = await open(servers.slow + '/?theme=light#compare', { w: 1440, h: 900 });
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
      await l8.send('Page.navigate', { url: servers.slow + '/?theme=light&boot=1#latest' });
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
  }

  {
    // --- task 48, points 9 to 11 ---------------------------------------------
    // 48-9: the targets at 44 px, and the compare picture on the new colours
    const g9 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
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
  }

  {
    // a laptop window: the drawing and its whole dock fit without scrolling,
    // and no chip of the dock hangs out of it
    const lap = await open(servers.main + '/?theme=light#environment', { w: 1366, h: 768 });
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
  }
}
