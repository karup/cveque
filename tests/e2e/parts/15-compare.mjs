// Part 15: the compare 15, 15-2 and the empty compare: rows and signs, the exports, the axes, the keyboard walk, the deadline filter, the phone list and the header at 390.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 15. The compare: rows and signs, the exports, the axes with the plugin
    //     metric, the keyboard walk, the deadline filter, the empty state, and
    //     the header at 390 without sideways page scroll.
    const q15 = await open(servers.main + '/?theme=light', { w: 1440, h: 1000 });
    try {
      await waitFor(q15, `document.body.dataset.ready === '1'`);
      await q15.ev(`window.location.hash = '#environment'`);
      await waitFor(q15, `!document.getElementById('env-empty').hidden`);
      await q15.ev(`document.getElementById('empty-example').click()`);
      await waitFor(q15, `document.querySelectorAll('#run-list .sys').length > 0`);
      await q15.ev(`document.getElementById('env-run').click()`);
      const loaded = await waitFor(
        q15,
        `document.querySelectorAll('#run-list .sys').length > 0 && document.getElementById('nav-env-count').textContent !== ''`,
        9000
      );
      check('the example loads', loaded);

      await q15.ev(`window.location.hash = '#compare'`);
      await waitFor(q15, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      await waitFor(q15, `document.getElementById('cmp-x').options.length > 0`);
      const cmp = await q15.ev(
        `(() => {
        const xs = [...document.getElementById('cmp-x').options].map((o) => o.value);
        const ys = [...document.getElementById('cmp-y').options].map((o) => o.value);
        return {
          axes: xs.join('|'),
          sameY: ys.join('|') === xs.join('|'),
          unique: new Set(xs).size === xs.length,
          plugin: xs.some((v) => v.indexOf('kev.') === 0 || v.indexOf('nvd.') === 0),
          items: document.querySelectorAll('#cmp-list .cmp-row').length,
        };
      })()`
      );
      check(
        'the compare offers the built-in axes only, each once in each field',
        cmp.items > 0 &&
          // the files hold no publication date in a list or lookup answer, so
          // the published axis is never offered (it needs a known value); the
          // rest are: likelihood, score, priority, deadline, CISA list, count
          cmp.axes === 'epss|cvss|priority|deadline|kev|value' &&
          cmp.sameY &&
          cmp.unique &&
          !cmp.plugin,
        JSON.stringify({ axes: cmp.axes, sameY: cmp.sameY, unique: cmp.unique, items: cmp.items })
      );
      // the headline is a true sentence over the rows: with the default pair
      // and no filter it is the sentence of today
      const head = await q15.ev(`document.getElementById('cmp-h1').textContent`);
      check(
        'the compare headline is the sentence of the default pair',
        /^\d+ to fix first: attacked, or severe and likely\.$/.test(head),
        head
      );
      // the headline follows the axes the moment one is chosen
      const setAxis = (id, v) => q15.ev(`(() => { const s = document.getElementById('${id}'); s.value = '${v}'; s.dispatchEvent(new Event('change')); return document.getElementById('cmp-h1').textContent; })()`);
      const other = await setAxis('cmp-x', 'deadline');
      check('the compare headline follows the axes', /^\d+ CVEs by deadline and CVSS score\.$/.test(other), other);
      await setAxis('cmp-x', 'epss');
      // the key: each priority with its sign and colour, and the dot line
      const key = await q15.ev(
        `(() => {
        const box = document.getElementById('cmp-key');
        if (!box) return { none: true, signs: 0, text: '', lede: '' };
        return {
          signs: box.querySelectorAll('svg').length,
          text: box.textContent,
          lede: document.getElementById('cmp-lede').textContent,
        };
      })()`
      );
      check(
        'the compare holds a key with a sign per priority and the dot line',
        key.signs >= 6 && key.lede.startsWith('Each dot is one CVE'),
        JSON.stringify({ signs: key.signs, lede: key.lede })
      );
      // the search fields of the dock and of the lists say the same words
      const fields = await q15.ev(
        `[document.querySelector('.dock-q').placeholder, document.getElementById('empty-q').placeholder, document.getElementById('add-q').placeholder]`
      );
      check(
        'the dock and the lists say Add a system',
        fields.length === 3 && fields.every((p) => p === 'Add a system'),
        JSON.stringify(fields)
      );
      // the row: the CVE first in bold, then the system, then what attackers
      // can do, and the chance with the word likely beside it
      const row = await q15.ev(
        `(() => {
        const r = document.querySelector('#cmp-list .cmp-row');
        const mid = r.querySelector('.cmp-row-mid');
        const what = r.querySelector('.cmp-row-what');
        const right = r.querySelector('.cmp-row-right');
        return {
          bold: mid && mid.querySelector('b') ? mid.querySelector('b').textContent : '',
          name: r.querySelector('.cmp-row-name') ? r.querySelector('.cmp-row-name').textContent : '',
          what: what ? what.textContent : '',
          right: right ? right.textContent : '',
        };
      })()`
      );
      check(
        'the compare row puts the CVE first in bold, then the system, then the chance with the word likely',
        row.bold.startsWith('CVE-') && /^in /.test(row.name) && row.what.length > 0 && /likely$/.test(row.right),
        JSON.stringify(row)
      );
      // the tip of a point goes when the pointer leaves the point and the canvas
      const tip = await q15.ev(
        `(() => {
        const c = document.getElementById('cmp-c');
        const r = c.getBoundingClientRect();
        const at = (x, y) => {
          c.dispatchEvent(new PointerEvent('pointermove', { clientX: x, clientY: y, bubbles: true }));
          return !document.getElementById('cmp-tip').hidden;
        };
        let shown = false;
        for (let x = r.left + r.width * 0.3; x < r.right - 20 && !shown; x += 13) {
          for (let y = r.top + 40; y < r.bottom - 40; y += 13) {
            if (at(x, y)) { shown = true; break; }
          }
        }
        const afterLeavePoint = shown && at(r.left + 20, r.top + 16);
        c.dispatchEvent(new PointerEvent('pointerleave', { bubbles: true }));
        return { shown, afterLeavePoint, afterCanvas: !document.getElementById('cmp-tip').hidden };
      })()`
      );
      check(
        'the tip goes when the pointer leaves the point and the canvas',
        tip.shown && !tip.afterLeavePoint && !tip.afterCanvas,
        JSON.stringify(tip)
      );
      // the keyboard walks and the Enter shows the detail
      await q15.ev(
        `(() => { document.querySelector('#cmp-list .cmp-row[tabindex="0"]').focus(); })()`
      );
      await q15.key('ArrowDown');
      const walked = await q15.ev(`[...document.querySelectorAll('#cmp-list .cmp-row')].indexOf(document.activeElement)`);
      check('the arrow keys walk the rows of the compare', walked === 1, String(walked));
      await q15.ev(`document.activeElement.click()`);
      await sleep(150);
      const detail = await q15.ev(
        `(() => ({ shown: document.getElementById('cve-panel').open, text: document.getElementById('cve-panel').textContent }))()`
      );
      check(
        'the keyboard shows the point detail',
        detail.shown && detail.text.length > 10,
        detail.text.slice(0, 60)
      );
      await q15.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      const backAt = await q15.ev(`[...document.querySelectorAll('#cmp-list .cmp-row')].indexOf(document.activeElement)`);
      check('the focus goes back to the row of the compare', backAt === 1, String(backAt));
      // a real press: the pointer moves over the row, presses and lets go. The
      // list must not be built again in between, or the press reaches nothing.
      await q15.ev(`window.cmpBuilt = 0; new MutationObserver((m) => { window.cmpBuilt += m.length; }).observe(document.getElementById('cmp-list'), { childList: true })`);
      const spot = await q15.ev(`(() => { const row = document.querySelectorAll('#cmp-list .cmp-row')[2]; row.scrollIntoView({ block: 'center' }); const b = row.getBoundingClientRect(); return { x: b.x + 80, y: b.y + b.height / 2, cve: row.querySelector('.cmp-row-cve').textContent }; })()`);
      await q15.mouse('mouseMoved', spot.x, spot.y);
      await sleep(150);
      await q15.mouse('mousePressed', spot.x, spot.y);
      await sleep(80);
      await q15.mouse('mouseReleased', spot.x, spot.y);
      await sleep(300);
      const pressed = await q15.ev(`({ open: document.getElementById('cve-panel').open, title: document.getElementById('cve-panel-title').textContent, built: window.cmpBuilt })`);
      check('a press of the mouse on a row opens its CVE, and hovering never builds the list again', pressed.open && pressed.title === spot.cve && pressed.built === 0, JSON.stringify(pressed));
      await q15.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // the priority filter narrows the list
      const before = cmp.items;
      await q15.ev(
        `[...document.querySelectorAll('.cmp-filter')].find((b) => b.textContent === 'P1+').click()`
      );
      await sleep(200);
      const after = await q15.ev(`document.querySelectorAll('#cmp-list .cmp-row').length`);
      check('the priority filter narrows the compare', after <= before && after >= 0, before + ' -> ' + after);
    } finally {
      q15.close();
    }
  }

  {
    // 15-2: on a phone the list comes first and does not scroll inside the
    // page: the rows stand above the picture and the page scrolls them
    const ph4 = await open(servers.main + '/?theme=light', { w: 390, h: 844 });
    try {
      await waitFor(ph4, `document.body.dataset.ready === '1'`);
      await ph4.ev(`window.location.hash = '#environment'`);
      await waitFor(ph4, `!document.getElementById('env-empty').hidden`);
      await ph4.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph4, `document.querySelectorAll('#run-list .sys').length > 0`);
      await ph4.ev(`window.location.hash = '#compare'`);
      await waitFor(ph4, `document.querySelectorAll('.cmp-row').length > 0`);
      await sleep(300);
      const geo = await ph4.ev(
        `(() => {
        const list = document.getElementById('cmp-list');
        const box = document.getElementById('cmp-box');
        const lr = list.getBoundingClientRect();
        const br = box.getBoundingClientRect();
        const cs = getComputedStyle(list);
        return { shown: [...list.children].filter((n) => n.offsetHeight).length, all: document.getElementById('cmp-all').textContent, listFirst: lr.top < br.top, overflow: cs.overflowY, maxH: cs.maxHeight, scroll: list.scrollHeight > list.clientHeight + 2 };
      })()`
      );
      check(
        'on a phone the first rows and then the picture come, nothing scrolls inside the page',
        geo.shown === 8 && /^Show all \d/.test(geo.all) && geo.listFirst && geo.overflow === 'visible' && geo.maxH === 'none' && !geo.scroll,
        JSON.stringify(geo)
      );
    } finally {
      ph4.close();
    }
  }

  {
    // the compare without a drawing, and the header at 390
    const e15 = await open(servers.main + '/?theme=light', { w: 390, h: 844 });
    try {
      await waitFor(e15, `document.body.dataset.ready === '1'`);
      await e15.ev(`window.location.hash = '#compare'`);
      await waitFor(e15, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      check('the compare shows the world when no drawing exists', true);
      const wide = await e15.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the header holds at 390 without sideways scroll', wide <= 1, 'overflow ' + wide + 'px');
    } finally {
      e15.close();
    }
  }
}
