// Part 25: the checks 48-10 and 48-11: forty systems, the cut names, the card and the dock, and the line under the switch of the drawing.
// estimate: 20 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 48-10: forty systems: the lines, the cut names, the card, the dock
    const g10 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await g10.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `(() => {
          const systems = [{ id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: [] }];
          for (let i = 1; i <= 39; i++) {
            const id = 's' + String(i).padStart(2, '0');
            systems.push({ id, kind: 'box', name: 'Reporting warehouse east ' + String(i).padStart(2, '0'), version: '1.0', products: null, uses: ['internet'] });
          }
          systems[0].uses = systems.slice(1).map((s) => s.id);
          localStorage.setItem('cveque-environment', JSON.stringify({ format: 'cveque-environment', version: 1, systems }));
        })()`,
      });
      await g10.send('Page.reload');
      await waitFor(g10, `document.querySelectorAll('#map-area .tile').length >= 40`, 12000);
      await sleep(800);
      const rows10 = await g10.ev(`(() => {
        const names = [...document.querySelectorAll('#map-area .tile-name')];
        // the tiles of one drawn line stand within a few px of the same top
        const perLine = new Map();
        for (const n of names) {
          const y = Math.round(n.closest('.tile').getBoundingClientRect().top);
          const key = [...perLine.keys()].find((k) => Math.abs(k - y) <= 8);
          const kk = key === undefined ? y : key;
          perLine.set(kk, (perLine.get(kk) || 0) + 1);
        }
        return { counts: [...perLine.values()], tiles: names.length };
      })()`);
      check(
        'a row of more than 12 tiles goes on in a second line',
        rows10.tiles >= 40 && rows10.counts.every((c) => c <= 12),
        JSON.stringify(rows10.counts)
      );
      const cut10 = await g10.ev(`(() => {
        const bad = [];
        for (const t of document.querySelectorAll('#map-area .tile')) {
          const full = (t.getAttribute('aria-label') || '').split(',')[0];
          const shown = t.querySelector('.tile-name').textContent;
          const want = full.length > 14 ? full.slice(0, 13) + '…' : full;
          if (shown !== want) bad.push({ full, shown });
          if (t.title !== full) bad.push({ full, title: t.title });
        }
        return bad.slice(0, 5);
      })()`);
      check('the names in the drawing are cut at 14 characters, the title whole', cut10.length === 0, JSON.stringify(cut10));
      const over10 = await g10.ev(`(() => {
        const rects = [...document.querySelectorAll('#map-area .tile-name')].map((n) => n.getBoundingClientRect());
        let over = 0;
        for (let i = 0; i < rects.length; i++) {
          for (let j = i + 1; j < rects.length; j++) {
            const a = rects[i];
            const b = rects[j];
            if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) over += 1;
          }
        }
        return over;
      })()`);
      check('no name lies over another with 40 systems', over10 === 0, String(over10));
      for (const mode of ['urgency']) {
        await g10.ev(`document.querySelector('[data-arrange=${mode}]').click()`);
        await sleep(1200);
        const overX = await g10.ev(`(() => {
          const rects = [...document.querySelectorAll('#map-area .tile-name')].map((n) => n.getBoundingClientRect());
          let over = 0;
          for (let i = 0; i < rects.length; i++) {
            for (let j = i + 1; j < rects.length; j++) {
              const a = rects[i];
              const b = rects[j];
              if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) over += 1;
            }
          }
          return over;
        })()`);
        check('no name lies over another in ' + mode + ' with 40 systems', overX === 0, String(overX));
      }
      await g10.ev(`document.querySelector('[data-arrange=layers]').click()`);
      await sleep(600);
      await g10.ev(`(() => {
        const t = [...document.querySelectorAll('#map-area .tile')].find((x) => (x.getAttribute('aria-label') || '').startsWith('Reporting warehouse east 07'));
        t.click();
      })()`);
      await sleep(600);
      const card10 = await g10.ev(`(() => { const h = document.querySelector('#map-card h2'); return h ? h.textContent : null; })()`);
      check('the card carries the whole name', card10 === 'Reporting warehouse east 07', String(card10));
      const dock10 = await g10.ev(`(() => {
        const n = document.querySelector('.dock-name');
        const cs = getComputedStyle(n);
        return { size: cs.fontSize, clamp: cs.webkitLineClamp };
      })()`);
      check('the dock names are 12 px in up to two lines', dock10.size === '12px' && dock10.clamp === '2', JSON.stringify(dock10));
    } finally {
      g10.close();
    }
  }

  {
    // 48-11: the line under the switch of the drawing says what is meant
    const g11 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(g11, `!document.getElementById('env-empty').hidden`);
      await g11.ev(`document.getElementById('empty-example').click()`);
      await waitFor(g11, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
      await sleep(600);
      const means = {};
      for (const mode of ['layers', 'urgency']) {
        await g11.ev(`document.querySelector('[data-arrange=${mode}]').click()`);
        await sleep(500);
        means[mode] = await g11.ev(`document.getElementById('map-mean').textContent`);
      }
      check(
        'the line under the switch says what the layers mean',
        means.layers === 'Red line: a way in from the internet to an urgent CVE. Dashed: a link the internet cannot reach.',
        means.layers
      );
      check('the line under the switch says what the urgency means', means.urgency === 'Bigger: more to fix first.', means.urgency);
    } finally {
      g11.close();
    }
  }
}
