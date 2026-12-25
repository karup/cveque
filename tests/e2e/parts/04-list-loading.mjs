// Part 04: the one load of the visit on the slow mock, and the quick server where the line never shows.
// estimate: 18 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 13. the one load of the visit (task 55), on the slow mock. The page is
    // watched from the first document, because the load runs inside the time
    // the page takes to open: the sampler below records the bar, the words of
    // the date slot and the rect of the headline, and changes only.
    const lb = await open(servers.slow + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await lb.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__lbLog = [];
          const scanLb = () => {
            const bar = document.querySelector('.cpv-loadbar');
            const date = document.getElementById('data-from');
            const head = document.getElementById('latest-h1');
            if (!bar || !date || !head) return;
            const hr = head.getBoundingClientRect();
            const rec = {
              t: Math.round(performance.now()),
              visible: !bar.hidden,
              now: bar.getAttribute('aria-valuenow'),
              words: date.textContent,
              top: Math.round(hr.top),
              left: Math.round(hr.left),
            };
            const last = window.__lbLog[window.__lbLog.length - 1];
            if (!last || last.visible !== rec.visible || last.now !== rec.now ||
                last.words !== rec.words || last.top !== rec.top || last.left !== rec.left) {
              window.__lbLog.push(rec);
            }
          };
          new MutationObserver(scanLb).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'aria-valuenow'] });
          window.setInterval(scanLb, 50);`,
      });
      // a different query, so the answer opens a new document and the script runs
      await lb.send('Page.navigate', { url: servers.slow + '/?theme=light&boot=1#latest' });
      await sleep(4000);
      const lbLog = (await lb.ev(`window.__lbLog`)) || [];
      const shownLb = lbLog.filter((r) => r.visible);
      check('the line shows on the slow server', shownLb.length > 0, JSON.stringify(lbLog.slice(0, 8)));
      const values = shownLb.map((r) => Number(r.now));
      check(
        // the slow server hands every file over in one piece, so the line may
        // go from its start to its end; what it never does is go down
        'the value of the line never goes down',
        values.length > 0 && values.every((v, i) => i === 0 || v >= values[i - 1]),
        values.join(',')
      );
      check(
        'the words stand in the header while the line stands',
        shownLb.length > 0 && shownLb.every((r) => r.words === 'Loading the CVE table, once per visit'),
        JSON.stringify(shownLb.slice(0, 3).map((r) => r.words))
      );
      const rects = new Set(lbLog.map((r) => r.top + ',' + r.left));
      check('nothing moves while the line comes and goes', rects.size === 1, JSON.stringify(lbLog.map((r) => r.top + ',' + r.left)));
      check(
        'the line goes away',
        lbLog.length > 0 && lbLog[lbLog.length - 1].visible === false,
        JSON.stringify(lbLog.slice(-2))
      );
      check(
        'the date stands again',
        lbLog.length > 0 && (lbLog[lbLog.length - 1].words || '').startsWith('Data from'),
        lbLog.length ? String(lbLog[lbLog.length - 1].words) : ''
      );
    } finally {
      lb.close();
    }
  }

  {
    // 14. with a quick server the line never shows: the first visit and the
    // first list both run inside the 500 ms wait
    const fq = await open(servers.main + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await fq.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__fqLog = [];
          window.setInterval(() => {
            const bar = document.querySelector('.cpv-loadbar');
            if (bar && !bar.hidden) window.__fqLog.push(Math.round(performance.now()));
          }, 50);`,
      });
      await fq.send('Page.navigate', { url: servers.main + '/?theme=light&boot=2#latest' });
      await waitFor(fq, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 9000);
      await sleep(800);
      // and the first list of the visit, ranked on the quick server
      await fq.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(fq, `document.querySelectorAll('#table-body tr.row').length > 0`, 9000);
      await sleep(800);
      const fqLog = (await fq.ev(`window.__fqLog`)) || [];
      check('with a quick server the line never shows', fqLog.length === 0, JSON.stringify(fqLog));
    } finally {
      fq.close();
    }
  }
}
