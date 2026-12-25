// Part 34: task 74: the six small repairs in "Your environment", checked in
// the browser with a real mouse press: the pressed counter narrows the open
// card and the Lists form (1), every sign stands out in a pressed counter in
// light and in dark (2), no counter label is cut on a phone (3), the screen
// says "Not rated yet" and the search text "unscored" still finds the rows
// (4). The lone-digit search of point 5 is part 33, part 3.
// estimate: 60 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // A real mouse press on the nth element of a selector, after scrolling it
  // into view, so a headless run presses what a person presses.
  const pressAt = async (pg, selector, index = 0) => {
    const box = await pg.ev(`(() => {
      const list = document.querySelectorAll(${JSON.stringify(selector)});
      const el = list[${index}];
      if (!el) return null;
      el.scrollIntoView({ block: 'nearest' });
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    if (!box) return false;
    await pg.mouse('mouseMoved', box.x, box.y);
    await pg.mouse('mousePressed', box.x, box.y);
    await pg.mouse('mouseReleased', box.x, box.y);
    return true;
  };

  // The example environment of the mock set, worked out. The example is
  // loaded with a real mouse press, as a person loads it.
  const loadExample = async (pg) => {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`);
    const pressedExample = await pressAt(pg, '#empty-example');
    if (!pressedExample) throw new Error('the example button could not be pressed');
    await waitFor(pg, `document.querySelectorAll('#run-list .sys').length > 0`, 15000);
    await waitFor(pg, `(window.__cpv.store.state.findings || []).length > 0`, 15000);
    await sleep(1200);
  };

  const num = (s) => Number(String(s).replace(/,/g, ''));

  {
    // --- point 1: a pressed counter narrows the open card and the Lists form --
    const pg = await open(servers.main + '/?theme=light&debug#environment', { w: 1360, h: 1000 });
    try {
      await loadExample(pg);
      // a system with P2 CVEs and none of P3: the press has something to show
      // and a counter the system lacks
      const pick = await pg.ev(`(() => {
        const st = window.__cpv.store.state;
        for (const sys of st.drawing.systems) {
          const rows = st.findings.filter((r) => r.system === sys.id);
          const have = new Set(rows.map((r) => r.priority));
          if (have.has('P2') && !have.has('P3')) return sys.id;
        }
        return null;
      })()`);
      check('the example holds a system with P2 CVEs and none of P3', !!pick, String(pick));
      if (pick) {
        await pg.ev(`window.__cpv.ctx.select(${JSON.stringify(pick)})`);
        const headed = await waitFor(pg, `(() => { const h = document.querySelector('#map-card .map-first-head h2'); return !!h && h.textContent === 'Its CVEs'; })()`, 8000);
        const counts = await pg.ev(`(() => {
          const st = window.__cpv.store.state;
          const sel = window.__cpv.ctx.selectedId();
          const rows = st.findings.filter((r) => r.system === sel);
          const hand = (st.unsure || []).filter((r) => r.system === sel);
          const head = document.querySelector('#map-card .map-first-head');
          return {
            listed: rows.length + hand.length,
            p2: rows.filter((r) => r.priority === 'P2').length,
            headCount: head && head.querySelector('.latest-count') ? head.querySelector('.latest-count').textContent : null,
            rows: document.querySelectorAll('#map-card .map-first-row').length,
          };
        })()`);
        check(
          'the open card lists the CVEs of the system before any press',
          headed && num(counts.headCount) === counts.listed && counts.rows > 0,
          JSON.stringify(counts)
        );
        // press the P2 counter with a real mouse press
        const pressedP2 = await pressAt(pg, '#env-counters .counter[data-focus-key="filter-p2"]');
        await sleep(700);
        const cardP2 = await pg.ev(`(() => {
          const head = document.querySelector('#map-card .map-first-head');
          const rows = [...document.querySelectorAll('#map-card .map-first-row')];
          return {
            title: head && head.querySelector('h2') ? head.querySelector('h2').textContent : null,
            count: head && head.querySelector('.latest-count') ? head.querySelector('.latest-count').textContent : null,
            rows: rows.length,
            allP2: rows.every((r) => { const s = r.querySelector('.visually-hidden'); return s && s.textContent === 'P2'; }),
          };
        })()`);
        check(
          'a real press on the P2 counter narrows the open card to the P2 CVEs',
          pressedP2 &&
            cardP2.title === 'Its CVEs, P2' &&
            num(cardP2.count) === counts.p2 &&
            cardP2.allP2 &&
            cardP2.rows > 0 &&
            cardP2.rows <= counts.p2,
          JSON.stringify(cardP2)
        );
        // press the P3 counter the system lacks: the card says so in words
        await pressAt(pg, '#env-counters .counter[data-focus-key="filter-p3"]');
        await sleep(700);
        const cardNone = await pg.ev(`(() => ({
          none: document.querySelector('#map-card .map-card-none') ? document.querySelector('#map-card .map-card-none').textContent : null,
          rows: document.querySelectorAll('#map-card .map-first-row').length,
        }))()`);
        check(
          'a system without any of the counter\'s CVEs says so in words',
          cardNone.none === 'None of its CVEs is P3.' && cardNone.rows === 0,
          JSON.stringify(cardNone)
        );
        // press P3 again: all the CVEs stand
        await pressAt(pg, '#env-counters .counter[data-focus-key="filter-p3"]');
        await sleep(700);
        const cardBack = await pg.ev(`(() => {
          const head = document.querySelector('#map-card .map-first-head h2');
          return { title: head ? head.textContent : null, rows: document.querySelectorAll('#map-card .map-first-row').length };
        })()`);
        check(
          'pressing the counter again shows all the CVEs of the system',
          cardBack.title === 'Its CVEs' && cardBack.rows === counts.rows,
          JSON.stringify(cardBack)
        );
      }
      // the Lists form narrows with the pressed counter, where it differs
      await pg.ev(`document.getElementById('form-lists').click()`);
      await waitFor(pg, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 8000);
      await sleep(500);
      const listsBefore = await pg.ev(`(() => ({
        groups: document.querySelectorAll('#fix-list .fix-group').length,
        rows: document.querySelectorAll('#fix-list .fix-cve-row').length,
      }))()`);
      await pressAt(pg, '#env-counters .counter[data-focus-key="filter-p2"]');
      await sleep(700);
      const listsP2 = await pg.ev(`(() => {
        const rows = [...document.querySelectorAll('#fix-list .fix-cve-row')];
        return {
          groups: document.querySelectorAll('#fix-list .fix-group').length,
          rows: rows.length,
          allP2: rows.every((r) => { const p = r.querySelector('.fix-cve-pr'); return p && p.textContent === 'P2'; }),
        };
      })()`);
      check(
        'the Lists form narrows to the pressed counter\'s CVEs',
        listsP2.rows > 0 && listsP2.allP2 && listsP2.groups < listsBefore.groups && listsP2.rows < listsBefore.rows,
        JSON.stringify(listsBefore) + ' -> ' + JSON.stringify(listsP2)
      );
      await pressAt(pg, '#env-counters .counter[data-focus-key="filter-p2"]');
      await sleep(700);
      const listsBack = await pg.ev(`document.querySelectorAll('#fix-list .fix-group').length`);
      check(
        'the Lists form shows all again when the counter is released',
        listsBack === listsBefore.groups,
        listsBefore.groups + ' -> ' + listsBack
      );
      const logA = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the card and the Lists form', logA.length === 0, logA.join(' | '));
    } finally {
      pg.close();
    }
  }

  {
    // --- point 3: no counter label is cut on a phone, at 320, 360 and 390 ---
    for (const width of [320, 360, 390]) {
      const pg = await open(servers.main + `/?theme=light&debug#environment`, { w: width, h: 844 });
      try {
        await loadExample(pg);
        await waitFor(pg, `document.querySelectorAll('#env-counters .counter').length > 0`, 8000);
        const fit = await pg.ev(`(() => {
          const wrap = document.getElementById('env-counters');
          const out = [];
          for (const b of wrap.querySelectorAll('.counter')) {
            const label = b.querySelector('.counter-label');
            out.push({
              key: b.dataset.focusKey,
              wide: b.classList.contains('counter-wide'),
              cut: label ? label.scrollWidth > label.clientWidth + 1 : null,
              lw: label ? label.scrollWidth : null,
              cw: label ? label.clientWidth : null,
            });
          }
          return { cols: getComputedStyle(wrap).gridTemplateColumns, counters: out };
        })()`);
        const cut = fit.counters.filter((c) => c.cut);
        const detail = cut.length
          ? JSON.stringify(cut)
          : JSON.stringify(fit.counters.map((c) => c.key + ' ' + c.lw + '/' + c.cw + (c.wide ? ' wide' : '')));
        check(`no counter label is cut at ${width} px`, cut.length === 0, detail);
        if (width >= 360) {
          // two columns: the long "check by hand" label does not fit one and
          // takes the whole row (the mock's numbers stand, the measure is the
          // label's own box, so it holds at any width and any number)
          const hand = fit.counters.find((c) => c.key === 'filter-hand');
          check(
            `the long label takes the whole row at ${width} px`,
            !!hand && hand.wide === true && hand.cut === false,
            JSON.stringify(hand)
          );
        }
      } finally {
        pg.close();
      }
    }
  }

  {
    // --- point 4: "Not rated yet" on the screen, "unscored" still finds ----
    const pg = await open(servers.main + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('start-screen').hidden`, 8000);
      await pg.ev(`(() => { const t = document.getElementById('cve-text'); t.value = 'CVE-2021-44228\\nCVE-2038-0001'; })()`);
      await pg.ev(`document.getElementById('rank-btn').click()`);
      await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length > 0`, 20000);
      await sleep(1000);
      const rows = await pg.ev(`(() => [...document.querySelectorAll('#table-body tr.row')].map((r) => ({
        id: r.querySelector('.c-id') && r.querySelector('.c-id').firstChild ? r.querySelector('.c-id').firstChild.textContent : null,
        pr: r.querySelector('.c-pr') ? r.querySelector('.c-pr').textContent.trim() : null,
      })))()`);
      const unscored = rows.find((r) => r.id === 'CVE-2038-0001');
      check(
        'a row the data has not rated says "Not rated yet" in Your list',
        !!unscored && unscored.pr === 'Not rated yet',
        JSON.stringify(rows)
      );
      check(
        'no row in Your list says "Unscored"',
        rows.every((r) => r.pr !== 'Unscored'),
        JSON.stringify(rows.map((r) => r.pr))
      );
      // the search text "unscored" still finds the rows, though the screen
      // never says the word
      await pg.ev(`(() => { const i = document.querySelector('#filter'); i.value = 'unscored'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const found = await waitFor(
        pg,
        `(() => {
          const rows = [...document.querySelectorAll('#table-body tr.row')];
          return rows.length === 1 && rows[0].querySelector('.c-id').firstChild.textContent === 'CVE-2038-0001';
        })()`,
        8000
      );
      check('the search text "unscored" still finds the not-rated rows', found);
      await pg.ev(`(() => { const i = document.querySelector('#filter'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(500);
      // the group filter announces the screen words
      await pg.ev(`(() => { const b = document.querySelector('#groups button[data-group="Unscored"]'); if (b) b.click(); })()`);
      await sleep(500);
      const status = await pg.ev(`document.getElementById('status').textContent`);
      check('the group filter announces "Not rated yet"', /Not rated yet group filter on\./.test(status), status);
      const logB = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the Your list repairs', logB.length === 0, logB.join(' | '));
    } finally {
      pg.close();
    }
  }

  {
    // --- point 2: every sign stands out in a pressed counter, light and dark --
    // The signs keep their colour when a counter is pressed, and the hollow
    // sign of "not rated yet" takes the colour of the text (task 74), so none
    // stands ink on ink. The mock set rates every CVE, so its example holds
    // every counter but "not rated yet"; the unit test holds the hollow sign's
    // own rule, and the real data was checked by hand in the browser.
    const SIGNS = `(() => {
      const lum = (rgb) => {
        const m = rgb.match(/([\\d.]+),\\s*([\\d.]+),\\s*([\\d.]+)/);
        if (!m) return null;
        const f = (v) => { v = v / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
        return 0.2126 * f(+m[1]) + 0.7152 * f(+m[2]) + 0.0722 * f(+m[3]);
      };
      const ratio = (a, b) => {
        const la = lum(a); const lb = lum(b);
        if (la === null || lb === null) return null;
        const [h, l] = la >= lb ? [la, lb] : [lb, la];
        return Math.round(((h + 0.05) / (l + 0.05)) * 100) / 100;
      };
      const out = [];
      for (const b of document.querySelectorAll('#env-counters .counter')) {
        if (b.getAttribute('aria-pressed') !== 'true') continue;
        const bg = getComputedStyle(b).backgroundColor;
        const signs = [];
        for (const svg of b.querySelectorAll('svg.g')) {
          for (const shape of svg.children) {
            const cs = getComputedStyle(shape);
            const ink = cs.stroke && cs.stroke !== 'none' ? cs.stroke : cs.fill && cs.fill !== 'none' ? cs.fill : null;
            if (ink) signs.push({ ink, ratio: ratio(ink, bg) });
          }
        }
        out.push({ key: b.dataset.focusKey, bg, signs });
      }
      return out;
    })()`;
    for (const theme of ['light', 'dark']) {
      const pg = await open(servers.main + `/?theme=${theme}&debug#environment`, { w: 1360, h: 1000 });
      try {
        await loadExample(pg);
        await waitFor(pg, `document.querySelectorAll('#env-counters .counter').length > 0`, 8000);
        const keys = await pg.ev(`[...document.querySelectorAll('#env-counters .counter')].map((b) => b.dataset.focusKey)`);
        let worst = null;
        let bad = [];
        for (const key of keys) {
          await pressAt(pg, `#env-counters .counter[data-focus-key="${key}"]`);
          await sleep(450);
          const pressed = await pg.ev(SIGNS);
          for (const counter of pressed) {
            for (const sign of counter.signs) {
              if (sign.ratio === null || sign.ratio < 2) bad.push(counter.key + ' ' + JSON.stringify(sign));
              if (worst === null || sign.ratio < worst.ratio) worst = { key: counter.key, ...sign };
            }
          }
          await pressAt(pg, `#env-counters .counter[data-focus-key="${key}"]`);
          await sleep(250);
        }
        check(
          `every sign in a pressed counter stands out from its background (${theme})`,
          bad.length === 0 && keys.length > 0,
          bad.length ? bad.join(' | ') : JSON.stringify(worst)
        );
      } finally {
        pg.close();
      }
    }
  }
}