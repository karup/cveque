// Part 21: the checks 48-1 to 48-5: the titles, the period as a link, the plot click, the key, and the flat cards of every view.
// estimate: 24 seconds (the runner runs the longest parts first)

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { sleep, waitFor, REPO } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // --- the page says what it is, the period is a
    // link, the plot answers a click, and the key names its two lines --------
    const frac48 = (v) => v - Math.floor(v);
    const rnd48 = (i) => frac48(Math.sin(i * 127.1) * 43758.5453);
    const seed48 = (str) => {
      let h = 0;
      const s = String(str);
      for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
      return h;
    };
    const t48 = await open(servers.main + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(t48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // 48-1: every view has its own title, and the description fits the
      // whole product, not only the list
      for (const [hash, want] of [
        ['#latest', 'CVEQue'],
        ['#environment', 'Your environment - CVEQue'],
        ['#compare', 'Compare - CVEQue'],
        ['#list', 'Your list - CVEQue'],
      ]) {
        await t48.ev(`window.location.hash = ${JSON.stringify(hash)}`);
        await sleep(250);
        const got = await t48.ev(`document.title`);
        check('the view has its own title at ' + hash, got === want, got);
      }
      // the fix queue is gone: an old #queue bookmark opens Your
      // environment, with its title
      await t48.ev(`window.location.hash = '#queue'`);
      await sleep(250);
      const queued = await t48.ev(`({ view: document.body.dataset.view, title: document.title })`);
      check(
        'an old #queue bookmark opens Your environment',
        queued.view === 'environment' && queued.title === 'Your environment - CVEQue',
        JSON.stringify(queued)
      );
      const desc = await t48.ev(`document.querySelector('meta[name=description]').content`);
      check(
        'the description in index.html fits the whole product',
        /systems/i.test(desc) && /compare/i.test(desc) && /rank/i.test(desc) && !/queue/i.test(desc),
        desc
      );
      await t48.ev(`window.location.hash = '#latest'`);
      await waitFor(t48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // 48-1b: the line under the line below the headline, 15 px in ink-2
      const what = await t48.ev(`(() => {
        const n = document.getElementById('latest-what');
        if (!n) return null;
        const cs = getComputedStyle(n);
        const lede = document.getElementById('latest-lede').getBoundingClientRect();
        const r = n.getBoundingClientRect();
        return { text: n.textContent, size: cs.fontSize, color: cs.color, below: r.top >= lede.bottom - 1 };
      })()`);
      check(
        'the first page says what CVEQue ranks',
        !!what &&
          what.text === 'CVEQue ranks CVEs by known attacks (CISA), likelihood (EPSS) and severity (CVSS).' &&
          what.size === '15px' &&
          what.color === 'rgb(86, 90, 98)' &&
          what.below,
        JSON.stringify(what)
      );
      // 48-2: "this week" is a choice that looks like a link, with an arrow
      const when = await t48.ev(`(() => {
        const s = document.getElementById('latest-when');
        const cs = getComputedStyle(s);
        const after = getComputedStyle(s.parentElement, '::after');
        return { cursor: cs.cursor, underline: cs.textDecorationLine, bw: after.borderBottomWidth, rw: after.borderRightWidth };
      })()`);
      check(
        'the period is a link-like choice with a small arrow',
        when.cursor === 'pointer' && when.underline.includes('underline') && parseFloat(when.bw) > 0 && parseFloat(when.rw) > 0,
        JSON.stringify(when)
      );
      // the last 24 hours: chosen with the select, kept in the address
      const dayBefore = await t48.ev('location.hash');
      await t48.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'day'; s.dispatchEvent(new Event('change')); })()`);
      const mockDay = JSON.parse(readFileSync(path.join(REPO, 'mock', 'overview-day.json'), 'utf8'));
      await waitFor(t48, `document.querySelector('.lt-total').textContent === '${mockDay.total}'`, 15000);
      const day48 = await t48.ev(`(() => ({
        head: document.getElementById('latest-h1').textContent,
        chosen: document.getElementById('latest-when').selectedOptions[0].textContent,
        lede: document.getElementById('latest-lede').textContent,
        hash: location.hash,
      }))()`);
      check(
        'the headline can count the last 24 hours',
        day48.hash.endsWith('/day') && day48.chosen === 'in 24 hours' && day48.head.includes('Fix these ' + mockDay.first_total + ' first.') && day48.lede.includes('since 18 Dec'),
        JSON.stringify(day48)
      );
      await t48.ev(`location.hash = '${dayBefore || '#latest'}'`);
      await waitFor(t48, `document.getElementById('latest-when').value === 'week'`, 15000);
      const phone48 = await open(servers.main + '/?theme=light#latest', { w: 390, h: 844 });
      try {
        await waitFor(phone48, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        const whenH = await phone48.ev(`document.getElementById('latest-when').getBoundingClientRect().height`);
        check('the period choice is 44 px high on the phone', whenH >= 44, String(whenH));
      } finally {
        phone48.close();
      }
      // 48-3: the plot answers a click: the dot of the ninth row, which the
      // list does not hold yet, opens that row
      const mockWeek = JSON.parse(readFileSync(path.join(REPO, 'mock', 'overview-week.json'), 'utf8'));
      const ninth = mockWeek.first[8];
      // the dot chart is the Ranked tab now, not the default, so open it first
      await t48.ev(`window.location.hash = '#latest/rank/week'`);
      await waitFor(t48, `(document.querySelector('.latest-plot').hidden === false)`);
      await sleep(250);
      const box48 = await t48.ev(`(() => { const r = document.getElementById('latest-plot-box').getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`);
      const sd48 = seed48(ninth.cve);
      const px48 = box48.x + 6 + Math.cbrt(ninth.epss) * (box48.w - 22) + (rnd48(sd48) - 0.5) * 8;
      const py48 = box48.y + 34 + (1 - (ninth.cvss * 10) / 100) * (box48.h - 100) + (rnd48(sd48 + 977) - 0.5) * 8;
      await t48.mouse('mouseMoved', px48, py48);
      await sleep(250);
      const cursor48 = await t48.ev(`document.getElementById('latest-c').style.cursor`);
      await t48.mouse('mousePressed', px48, py48);
      await t48.mouse('mouseReleased', px48, py48);
      await sleep(400);
      const openRow = await t48.ev(`(() => {
        const p = document.getElementById('cve-panel');
        return p.open ? { cve: document.getElementById('cve-panel-title').textContent } : null;
      })()`);
      check('the pointer becomes a hand over a hit', cursor48 === 'pointer', String(cursor48));
      check(
        'a click on the plot opens that CVE, also when it is past the first 8 of the list',
        !!openRow && openRow.cve === ninth.cve,
        JSON.stringify(openRow)
      );
      await t48.ev(`document.querySelector('.cp-close').click()`);
      // 48-3b: "Show mine" with an empty field says what to type, and opens
      // the common stacks
      await t48.ev(`(() => { const i = document.getElementById('latest-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); document.querySelector('#latest-form button[type=submit]').click(); })()`);
      await sleep(250);
      const note48 = await t48.ev(`(() => { const n = document.getElementById('latest-note'); return { hidden: n.hidden, text: n.textContent }; })()`);
      check(
        'Show mine with an empty field says what to type',
        !note48.hidden && note48.text === 'Choose a stack, type a product, paste CVE IDs or drop a file.',
        JSON.stringify(note48)
      );
      const stacks48 = await t48.ev(`(() => {
        const box = document.getElementById('latest-listbox');
        const opts = [...box.querySelectorAll('[role=option]')];
        const head = box.querySelector('.combo-group');
        return { hidden: box.hidden, count: opts.length, head: head ? head.textContent : null };
      })()`);
      check(
        'Show mine with an empty field opens the common stacks',
        stacks48.hidden === false && stacks48.count === 7 && stacks48.head === 'Common stacks',
        JSON.stringify(stacks48)
      );
      // 48-4: the key names the two dashed lines once, and "not rated yet"
      // wears the dashed ring of the picture
      const key48 = await t48.ev(`(() => {
        const items = [...document.querySelectorAll('#latest-key span')];
        const texts = items.map((n) => n.textContent);
        const uns = items.find((n) => n.textContent.includes('not rated yet'));
        const mark = uns ? uns.querySelector('i') : null;
        const cs = mark ? getComputedStyle(mark) : null;
        return {
          severe: texts.some((t) => t.includes('severe from 6.0')),
          likely: texts.some((t) => t.includes('likely from 20%')),
          style: cs ? cs.borderTopStyle + '/' + cs.borderTopWidth : null,
          fill: cs ? cs.backgroundColor : null,
        };
      })()`);
      check('the key names the two dashed lines once', key48.severe && key48.likely, JSON.stringify(key48));
      check(
        'not rated yet gets the dashed ring in the key',
        key48.style.split('/')[0] === 'dashed' && parseFloat(key48.style.split('/')[1]) >= 1 && key48.fill === 'rgba(0, 0, 0, 0)',
        JSON.stringify(key48)
      );
      const log48 = t48.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the first page', log48.length === 0, log48.join(' | '));
    } finally {
      t48.close();
    }
  }

  {
    // 48-5: one headline style in every view, and white flat cards at 14 px
    const cards5 = (page, sels) =>
      page.ev(
        `(() => {
        const out = [];
        for (const sel of ${JSON.stringify(sels)}) {
          const n = document.querySelector(sel);
          if (!n) { out.push({ sel, missing: true }); continue; }
          const cs = getComputedStyle(n);
          out.push({ sel, r: cs.borderRadius, s: cs.boxShadow, b: cs.backgroundColor });
        }
        return out;
      })()`
      );
    const flatCheck = (label, list) => {
      const bad = list.filter((c) => c.missing || c.r !== '14px' || c.s !== 'none' || c.b !== 'rgb(255, 255, 255)');
      check(label, bad.length === 0, JSON.stringify(list));
    };
    const h5 = await open(servers.main + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(h5, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const head5 = await h5.ev(`(() => {
        const h = document.getElementById('latest-h1');
        const em = h.querySelector('em');
        return { size: getComputedStyle(h).fontSize, quiet: getComputedStyle(h).color, answer: em ? getComputedStyle(em).color : null };
      })()`);
      check(
        'the first page headline is the two-tone 52 px',
        head5.size === '52px' && head5.quiet === 'rgb(86, 90, 98)' && head5.answer === 'rgb(180, 18, 58)',
        JSON.stringify(head5)
      );
      await h5.ev(`window.location.hash = '#latest/saas'`);
      await sleep(700);
      flatCheck('the places of a layout are white flat cards', await cards5(h5, ['.lt-cell:not(.none)']));
      await h5.ev(`window.location.hash = '#latest/deps'`);
      await sleep(700);
      flatCheck('the app box of the flow is a white flat card', await cards5(h5, ['.lt-fa']));
      // the example, for the views that need systems
      await h5.ev(`window.location.hash = '#environment'`);
      await waitFor(h5, `!document.getElementById('env-empty').hidden`);
      await h5.ev(`document.getElementById('empty-example').click()`);
      await waitFor(h5, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      // the counts of the systems come after the systems: wait for the headline that names them
      await waitFor(h5, `!!document.querySelector('#env-title .h-answer')`, 15000);
      await sleep(600);
      const envHead = await h5.ev(`(() => {
        const h = document.getElementById('env-title');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return {
          size: getComputedStyle(h).fontSize,
          quiet: q ? getComputedStyle(q).color : null,
          answer: a ? getComputedStyle(a).color : null,
          open: document.body.classList.contains('map-open'),
        };
      })()`);
      check(
        'the environment headline is 32 px while the drawing needs the room',
        envHead.open && envHead.size === '32px',
        JSON.stringify(envHead)
      );
      check(
        'the environment headline is two-tone',
        envHead.quiet === 'rgb(86, 90, 98)' && envHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(envHead)
      );
      flatCheck('the map card is a white flat card', await cards5(h5, ['.map-card']));
      await h5.ev(`document.getElementById('form-lists').click()`);
      await sleep(500);
      const listsHead = await h5.ev(`getComputedStyle(document.getElementById('env-title')).fontSize`);
      check('the environment headline is 52 px in Lists', listsHead === '52px', listsHead);
      // the compare
      await h5.ev(`window.location.hash = '#compare'`);
      await waitFor(h5, `document.querySelectorAll('#cmp-list li').length > 0`);
      await sleep(400);
      const cHead = await h5.ev(`(() => {
        const h = document.getElementById('cmp-h1');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return { size: getComputedStyle(h).fontSize, quiet: q ? getComputedStyle(q).color : null, answer: a ? getComputedStyle(a).color : null };
      })()`);
      check(
        'the compare headline is the two-tone 52 px',
        cHead.size === '52px' && cHead.quiet === 'rgb(86, 90, 98)' && cHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(cHead)
      );
      flatCheck('the compare cards are white flat cards', await cards5(h5, ['.compare-box', '.compare-list']));
      // Your list: the sample, then the headline and the panel
      await h5.ev(`window.location.hash = '#list'`);
      await sleep(400);
      await h5.ev(`document.getElementById('sample-btn').click()`);
      await waitFor(h5, `document.querySelectorAll('#table-body tr.row').length > 0`);
      await sleep(400);
      const lHead = await h5.ev(`(() => {
        const h = document.getElementById('headline');
        const q = h.querySelector('.h-quiet');
        const a = h.querySelector('.h-answer');
        return { size: getComputedStyle(h).fontSize, quiet: q ? getComputedStyle(q).color : null, answer: a ? getComputedStyle(a).color : null };
      })()`);
      check(
        'Your list uses the same two-tone 52 px headline',
        lHead.size === '52px' && lHead.quiet === 'rgb(86, 90, 98)' && lHead.answer === 'rgb(180, 18, 58)',
        JSON.stringify(lHead)
      );
      flatCheck('the panels of Your list are white flat cards', await cards5(h5, ['#results-screen .panel']));
    } finally {
      h5.close();
    }
  }
}
