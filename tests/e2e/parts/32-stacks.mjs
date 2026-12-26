// Part 32: "Show mine" offers common stacks: the hero keeps its place, the seven stacks join and leave by mouse and by keyboard, a typed list joins in one step, and the phone shows the sentence.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // --- "Show mine" offers common stacks -----------------------------------
  // The hero keeps its place when the hint opens (part 1), the seven stacks
  // join and leave by mouse and by keyboard (part 2), a typed list of
  // products joins in one step and names its parts without a hit (part 3),
  // and the phone shows the sentence and the way to the CVEs on the first
  // screen (part 4).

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

  // A real mouse press on "Show mine", wherever the page has scrolled to.
  const pressSubmit = async (pg) => {
    const btn = await pg.ev(`(() => {
      const b = document.querySelector('#latest-form button[type=submit]');
      b.scrollIntoView({ block: 'center' });
      const r = b.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    await pg.mouse('mouseMoved', btn.x, btn.y);
    await pg.mouse('mousePressed', btn.x, btn.y);
    await pg.mouse('mouseReleased', btn.x, btn.y);
  };

  // Part 2: each of the seven stacks joins by a real mouse press from the
  // empty environment, in one step with one Undo, and the sentence says what
  // to do next.
  const STACK_NAMES = [
    'WordPress site',
    'Python web app',
    'JavaScript web app',
    'Java web app',
    '.NET on Windows',
    'Containers',
    'Office',
  ];
  const STACK_COUNTS = [5, 6, 6, 6, 5, 5, 5];

  {
    // Part 1: at every width, "Show mine" with a real mouse press on the empty
    // field leaves the widths of the headline, the field and the tabs as they
    // were, and nothing scrolls sideways.
    const pg71a = await open(servers.main + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await waitFor(pg71a, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const widths = `(() => {
        const w = (s) => Math.round(document.querySelector(s).getBoundingClientRect().width);
        const note = document.getElementById('latest-note');
        return {
          h1: w('#latest-h1'), form: w('#latest-form'), lens: w('#latest-lens'),
          note: note.hidden ? '' : note.textContent,
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
        };
      })()`;
      for (const width of [360, 390, 600, 820, 1000, 1440]) {
        await pg71a.send('Emulation.setDeviceMetricsOverride', {
          width,
          height: 900,
          deviceScaleFactor: 1,
          mobile: width < 600,
        });
        await sleep(350);
        await pg71a.ev(`(() => { const i = document.getElementById('latest-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await sleep(300);
        const before = await pg71a.ev(widths);
        await pressSubmit(pg71a);
        await sleep(400);
        const after = await pg71a.ev(widths);
        check(
          'Show mine with a real mouse press keeps the hero at ' + width + ' px',
          before.h1 === after.h1 &&
            before.form === after.form &&
            before.lens === after.lens &&
            after.scrollX <= 0 &&
            after.note === 'Choose a stack, type a product, paste CVE IDs or drop a file.',
          JSON.stringify({ before, after })
        );
      }
    } finally {
      pg71a.close();
    }
  }

  {
    const pg71b = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      let opened71 = false;
      for (let i = 0; i < STACK_NAMES.length; i++) {
        const name = STACK_NAMES[i];
        await waitFor(pg71b, `!document.getElementById('env-empty').hidden`);
        await pg71b.ev(`document.getElementById('empty-q').focus()`);
        const seen = await waitFor(pg71b, `(() => {
          const box = document.getElementById('empty-listbox');
          return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
        })()`);
        if (!opened71) {
          opened71 = true;
          check('the empty field opens the common stacks', seen);
        }
        if (!seen) {
          check('the stack option stands: ' + name, false, 'the list did not open');
          continue;
        }
        const idx = await pg71b.ev(
          `[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((o) => o.textContent.startsWith(${JSON.stringify(name)}))`
        );
        const pressed = idx >= 0 && (await pressAt(pg71b, '#empty-listbox [role=option]', idx));
        const joined = pressed && (await waitFor(pg71b, `!document.getElementById('env-work').hidden`));
        const state = await pg71b.ev(`(() => ({
          rows: document.querySelectorAll('#run-list .sys').length,
          effect: document.getElementById('env-effect-text').textContent,
          undo: !document.getElementById('env-undo').hidden,
        }))()`);
        check(
          'the stack joins by mouse in one step: ' + name,
          joined &&
            state.rows === STACK_COUNTS[i] &&
            state.effect.includes(
              name + ' added, ' + STACK_COUNTS[i] + ' systems. Remove what you do not have and give the versions.'
            ) &&
            state.undo,
          JSON.stringify(state)
        );
        await pg71b.ev(`document.getElementById('env-undo').click()`);
        check(
          'one Undo takes the stack back: ' + name,
          await waitFor(pg71b, `!document.getElementById('env-empty').hidden`)
        );
      }
    } finally {
      pg71b.close();
    }
  }

  for (const [place, field, box] of [
    ['#environment', 'empty-q', 'empty-listbox'],
    ['#latest', 'latest-q', 'latest-listbox'],
  ]) {
    // Somebody clicks the field before the data is there, on the slow server:
    // the common stacks open when it comes.
    const early = await open('about:blank', { w: 1360, h: 1000 });
    try {
      await early.send('Page.navigate', { url: servers.slow + '/?theme=light&debug' + place });
      // the page runs (its debug hook is there) and the data is still on its way
      await waitFor(early, `(() => { if (!window.__cpv || !window.__cpv.store.state.loading) return false; const q = document.getElementById('${field}'); if (!q || !q.offsetParent) return false; q.focus(); return document.activeElement === q; })()`);
      const before = await early.ev(`document.getElementById('${box}').querySelectorAll('[role=option]').length`);
      const after = await waitFor(early, `!document.getElementById('${box}').hidden && document.getElementById('${box}').querySelectorAll('[role=option]').length === 7`, 15000);
      check('a field clicked before the data still opens the stacks, ' + place, before === 0 && after, before + ' -> ' + after);
    } finally {
      early.close();
    }
  }

  {
    // Part 2 by keyboard: Escape closes, the arrow reopens, the heading is no
    // option, and Enter joins the stack under the cursor.
    const pg71c = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71c, `!document.getElementById('env-empty').hidden`);
      await pg71c.ev(`document.getElementById('empty-q').focus()`);
      await waitFor(pg71c, `(() => {
        const box = document.getElementById('empty-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      const head = await pg71c.ev(`(() => {
        const h = document.getElementById('empty-listbox').querySelector('.combo-group');
        return h ? h.getAttribute('role') + '/' + h.textContent : null;
      })()`);
      check('the group heading is not an option', head === 'presentation/Common stacks', String(head));
      await pg71c.key('Escape');
      await sleep(200);
      check('Escape closes the list', await pg71c.ev(`document.getElementById('empty-listbox').hidden`));
      await pg71c.key('ArrowDown');
      await waitFor(pg71c, `!document.getElementById('empty-listbox').hidden`);
      await pg71c.key('ArrowDown');
      await sleep(150);
      await pg71c.key('Enter');
      const joined = await waitFor(pg71c, `!document.getElementById('env-work').hidden`);
      const kb = await pg71c.ev(`(() => ({
        rows: document.querySelectorAll('#run-list .sys').length,
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'the arrow keys and Enter join a stack by keyboard',
        joined && kb.rows === 6 && kb.effect.includes('Python web app added, 6 systems.'),
        JSON.stringify(kb)
      );
      await pg71c.ev(`document.getElementById('env-undo').click()`);
      check('the keyboard join is one Undo', await waitFor(pg71c, `!document.getElementById('env-empty').hidden`));
    } finally {
      pg71c.close();
    }
  }

  {
    // Part 3: a typed list of products joins in one step, names the parts
    // without a hit, and says today's note when no part finds anything.
    const pg71e = await open(servers.main + '/?theme=light#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx, postgres'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offer = await waitFor(
        pg71e,
        `(() => {
          const box = document.getElementById('latest-listbox');
          return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => /PostgreSQL/.test(o.textContent));
        })()`,
        8000
      );
      check('while typing a list the field offers for the last part', offer);
      await pressSubmit(pg71e);
      const env = await waitFor(pg71e, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const many = await pg71e.ev(`(() => ({
        rows: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        effect: document.getElementById('env-effect-text').textContent,
        undo: !document.getElementById('env-undo').hidden,
      }))()`);
      check(
        'two products join in one step',
        env &&
          many.rows.length === 2 &&
          many.rows.some((r) => /nginx/.test(r)) &&
          many.rows.some((r) => /PostgreSQL/.test(r)) &&
          many.effect.includes('nginx, PostgreSQL added') &&
          many.undo,
        JSON.stringify(many)
      );
      await pg71e.ev(`document.getElementById('env-undo').click()`);
      check('one Undo takes both products back', await waitFor(pg71e, `!document.getElementById('env-empty').hidden`));
      // a part without a hit is named in the sentence
      await pg71e.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx, zzzznope'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(600);
      await pressSubmit(pg71e);
      await waitFor(pg71e, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const miss = await pg71e.ev(`(() => ({
        rows: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'a part without a hit is named in the sentence',
        miss.rows.length === 1 && /nginx/.test(miss.rows[0]) && miss.effect.includes('Not found: zzzznope.'),
        JSON.stringify(miss)
      );
      await pg71e.ev(`document.getElementById('env-undo').click()`);
      await waitFor(pg71e, `!document.getElementById('env-empty').hidden`);
      // no hit at all: today's note, with all the parts in it
      await pg71e.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71e, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71e.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'zzzz, yyyy'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(600);
      await pressSubmit(pg71e);
      await sleep(500);
      const none = await pg71e.ev(`(() => {
        const n = document.getElementById('latest-note');
        return { hidden: n.hidden, text: n.textContent, view: document.body.dataset.view };
      })()`);
      check(
        'no hit at all says the note of today with all the parts',
        none.view === 'latest' && none.hidden === false && none.text === 'Nothing found for zzzz, yyyy.',
        JSON.stringify(none)
      );
    } finally {
      pg71e.close();
    }
  }

  {
    // Part 2 over a drawing that already has nginx: the stack leaves it alone
    // and adds the rest once.
    const pg71f = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg71f, `!document.getElementById('env-empty').hidden`);
      await pg71f.ev(`document.getElementById('empty-q').focus()`);
      await pg71f.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(pg71f, `(() => { const o = document.querySelector('#empty-listbox [role=option]'); return !!o && o.textContent.startsWith('nginx'); })()`);
      await pressAt(pg71f, '#empty-listbox [role=option]', 0);
      await waitFor(pg71f, `!document.getElementById('env-work').hidden`);
      // the stack from the first page, over the drawing that has nginx
      await pg71f.ev(`window.location.hash = '#latest'`);
      await waitFor(pg71f, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg71f.ev(`document.getElementById('latest-q').focus()`);
      const opened = await waitFor(pg71f, `(() => {
        const box = document.getElementById('latest-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      check('the first page opens the stacks over a drawing with systems', opened);
      const idx = await pg71f.ev(
        `[...document.querySelectorAll('#latest-listbox [role=option]')].findIndex((o) => o.textContent.startsWith('JavaScript web app'))`
      );
      await pressAt(pg71f, '#latest-listbox [role=option]', idx);
      const joined = await waitFor(pg71f, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const drawn = await pg71f.ev(`(() => ({
        names: [...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent),
        nginx: [...document.querySelectorAll('#run-list .sys')].filter((r) => {
          const n = r.querySelector('.sys-name');
          return !!n && n.textContent === 'nginx';
        }).length,
        effect: document.getElementById('env-effect-text').textContent,
      }))()`);
      check(
        'a stack leaves nginx alone and adds the rest once',
        joined && drawn.nginx === 1 && drawn.names.length === 6 && drawn.effect.includes('JavaScript web app added, 6 systems.'),
        JSON.stringify(drawn)
      );
      await pg71f.ev(`document.getElementById('env-undo').click()`);
      await sleep(400);
      const back = await pg71f.ev(`[...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent)`);
      check('the Undo of the stack keeps the nginx that was there', back.length === 1 && /nginx/.test(back[0]), JSON.stringify(back));
    } finally {
      pg71f.close();
    }
  }

  {
    // Part 4: at 390 px the list is not cut by the edge and scrolls in itself,
    // and the first screen of the environment shows the sentence and the way
    // to the CVEs.
    const pg71p = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await waitFor(pg71p, `!document.getElementById('env-empty').hidden`);
      await pg71p.ev(`document.getElementById('empty-q').focus()`);
      await waitFor(pg71p, `(() => {
        const box = document.getElementById('empty-listbox');
        return !box.hidden && box.querySelectorAll('[role=option]').length === 7;
      })()`);
      const fits = await pg71p.ev(`(() => {
        const box = document.getElementById('empty-listbox');
        const r = box.getBoundingClientRect();
        return { left: Math.round(r.left), right: Math.round(r.right), width: window.innerWidth, overflow: getComputedStyle(box).overflowY };
      })()`);
      check(
        'the phone list is not cut by the edge and scrolls in itself',
        fits.left >= 0 && fits.right <= fits.width + 1 && fits.overflow === 'auto',
        JSON.stringify(fits)
      );
      const idx = await pg71p.ev(
        `[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((o) => o.textContent.startsWith('Containers'))`
      );
      await pressAt(pg71p, '#empty-listbox [role=option]', idx);
      const joined = await waitFor(pg71p, `!document.getElementById('env-work').hidden`);
      await sleep(500);
      const first = await pg71p.ev(`(() => {
        const r = (s) => { const b = document.querySelector(s).getBoundingClientRect(); return { top: Math.round(b.top), bottom: Math.round(b.bottom) }; };
        return {
          title: r('#env-title'),
          effect: r('#env-effect-text'),
          counters: r('#env-counters'),
          h: window.innerHeight,
          effectText: document.getElementById('env-effect-text').textContent,
        };
      })()`);
      check(
        'the first screen of the phone shows the sentence and the way to the CVEs',
        joined && first.effect.top >= 0 && first.effect.bottom <= first.h && first.counters.top < first.h,
        JSON.stringify(first)
      );
    } finally {
      pg71p.close();
    }
  }
}
