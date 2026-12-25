// Part 37: task 72, "I don't have PHP". The list of the products a person does
// not have: the button in the CVE panel, the rows that go away with the line
// that says how many and offers them back, the numbers that count the shown
// rows, the reload, "Show again", the Undo, the environment with its links and
// version, "I run this" and the search taking a product off the list, the
// compare, the phone, the keyboard and Your list, which keeps every row.
// estimate: 45 seconds

import { sleep, waitFor } from '../helpers.mjs';

// A real mouse press on the element a selector names: into view first, so a
// row deep in a list is under the pointer.
async function press(pg, selector) {
  const box = await pg.ev(
    `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return null;
      n.scrollIntoView({ block: 'center' });
      const r = n.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`
  );
  if (!box || typeof box !== 'object') return false;
  await pg.mouse('mouseMoved', box.x, box.y);
  await pg.mouse('mousePressed', box.x, box.y);
  await pg.mouse('mouseReleased', box.x, box.y);
  return true;
}

// A real key press on the element a selector names: the focus first, then
// Enter, the way a keyboard sends it.
async function pressKey(pg, selector) {
  const focused = await pg.ev(
    `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return false;
      n.scrollIntoView({ block: 'center' });
      n.focus(); return document.activeElement === n; })()`
  );
  if (focused !== true) return false;
  await pg.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' });
  await pg.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  return true;
}

// The buttons of the open panel, as their text.
function footButtons(pg) {
  return pg.ev(`[...document.querySelectorAll('#cve-panel .cp-foot button')].map((b) => b.textContent)`);
}

// The index of the panel button whose text holds a word, or -1.
async function footIndexOf(pg, word) {
  const texts = await footButtons(pg);
  return texts.findIndex((t) => String(t).includes(word));
}

const LIST_KEY = `localStorage.getItem('cveque-not-mine')`;

export default async function ({ open, check, servers }) {
  {
    // hide from the first page: the rows, the numbers, the line, the toast,
    // the focus, the reload, "Show again" and the Undo
    const pg = await open(servers.main + '/#latest/levels/year');
    try {
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`, 15000);
      await press(pg, '#latest-rows .lt-rest button'); // show all 538
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 500`, 15000);
      const before = await pg.ev(`({
        red: document.querySelector('#latest-h1 em').textContent,
        count: document.getElementById('latest-count').textContent,
        line: document.querySelector('.latest-list .nm-line') ? !document.querySelector('.latest-list .nm-line').hidden : null,
      })`);
      check('the year list starts whole and the line is not there', before.red === 'Fix these 538 first.' && before.count === '538' && before.line === false, JSON.stringify(before));
      const row = '#latest-rows .lt-row[data-cve="CVE-2026-109618"]';
      // the next row of the list once both PHP rows are out: the one after
      // them, since the row beside the opener is a PHP row too
      const nextKey = await pg.ev(`(() => { const rows = [...document.querySelectorAll('#latest-rows .lt-row')]; const i = rows.findIndex((r) => r.dataset.cve === 'CVE-2026-109618'); const b = rows[i + 2] && rows[i + 2].querySelector('[data-focus-key]'); return b ? b.dataset.focusKey : null; })()`);
      await press(pg, row + ' .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const hideAt = await footIndexOf(pg, "I don't have PHP");
      check('the panel of a PHP row says "I don\'t have PHP"', hideAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${hideAt + 1})`);
      await sleep(400);
      const after = await pg.ev(`({
        open: document.getElementById('cve-panel').open,
        row: !!document.querySelector(${JSON.stringify(row)}),
        red: document.querySelector('#latest-h1 em').textContent,
        count: document.getElementById('latest-count').textContent,
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
        toast: document.getElementById('cpv-toast').textContent,
        toastUndo: !!document.querySelector('#cpv-toast button'),
        focus: document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : null,
        store: ${LIST_KEY},
      })`);
      check(
        'the press hides the two PHP rows and says so',
        after.open === false &&
          after.row === false &&
          after.red === 'Fix these 536 first.' &&
          after.count === '536' &&
          after.lineHidden === false &&
          after.lineText === '2 CVEs hidden: PHP. 2 of them attacked.',
        JSON.stringify(after)
      );
      check(
        'the toast counts the hidden CVEs, the attacked among them, and offers Undo',
        after.toast.includes('PHP is hidden, 2 CVEs, 2 of them attacked.') && after.toastUndo === true,
        after.toast
      );
      check('the focus goes to the next row of the list', after.focus === nextKey && !!nextKey, JSON.stringify([after.focus, nextKey]));
      check('the list is saved under its own key', after.store === JSON.stringify([{ product: 'php:php', name: 'PHP' }]), String(after.store));
      // a reload keeps it: the rows stay out and the line stands
      await pg.ev(`location.reload()`);
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`, 15000);
      await press(pg, '#latest-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 500`, 15000);
      const reload = await pg.ev(`({
        row: !!document.querySelector(${JSON.stringify(row)}),
        red: document.querySelector('#latest-h1 em').textContent,
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
      })`);
      check('the reload keeps the list: the rows stay out and the line stands', reload.row === false && reload.red === 'Fix these 536 first.' && reload.lineText === '2 CVEs hidden: PHP. 2 of them attacked.', JSON.stringify(reload));
      // "Show again" opens the small list with one "Show" per product
      await press(pg, '.latest-list .nm-line > .link');
      await sleep(200);
      const pop = await pg.ev(`({
        open: !document.querySelector('.latest-list .nm-pop').hidden,
        rows: document.querySelectorAll('.latest-list .nm-pop .nm-pop-row').length,
        show: document.querySelector('.latest-list .nm-pop .nm-pop-row button').textContent,
        all: document.querySelector('.latest-list .nm-pop > button:last-child').textContent,
      })`);
      check('Show again opens one "Show" per product and "Show all"', pop.open === true && pop.rows === 1 && pop.show === 'Show' && pop.all === 'Show all', JSON.stringify(pop));
      await press(pg, '.latest-list .nm-pop .nm-pop-row button');
      await sleep(400);
      const shown = await pg.ev(`({
        row: !!document.querySelector(${JSON.stringify(row)}),
        red: document.querySelector('#latest-h1 em').textContent,
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
      })`);
      check('the "Show" of the small list brings the rows back', shown.row === true && shown.red === 'Fix these 538 first.' && shown.lineHidden === true, JSON.stringify(shown));
      // and the Undo of the toast brings back everything too
      await press(pg, '#latest-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 500`, 15000);
      await press(pg, row + ' .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const again = await footIndexOf(pg, "I don't have PHP");
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${again + 1})`);
      await sleep(400);
      check('the hide stands before the Undo', (await pg.ev(`!!document.querySelector(${JSON.stringify(row)})`)) === false);
      await press(pg, '#cpv-toast button');
      await sleep(400);
      const undone = await pg.ev(`({
        row: !!document.querySelector(${JSON.stringify(row)}),
        red: document.querySelector('#latest-h1 em').textContent,
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
      })`);
      check('the Undo brings the rows back', undone.row === true && undone.red === 'Fix these 538 first.' && undone.lineHidden === true, JSON.stringify(undone));
      // a second product hides beside the first: the line counts the CVEs of
      // both, and the toast of the second one says what it hid
      const fpm = '#latest-rows .lt-row[data-cve="CVE-2026-129289"]';
      await press(pg, row + ' .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const phpAgain = await footIndexOf(pg, "I don't have PHP");
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${phpAgain + 1})`);
      await sleep(300);
      await press(pg, fpm + ' .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const fpmAt = await footIndexOf(pg, "I don't have PHP-FPM");
      check('the row without a product hides by its name', fpmAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${fpmAt + 1})`);
      await sleep(400);
      const two = await pg.ev(`({
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
        toast: document.getElementById('cpv-toast').textContent,
      })`);
      check(
        'the line counts the CVEs of both products and the toast of the second says what it hid',
        two.lineText === '3 CVEs hidden: PHP, PHP-FPM. 2 of them attacked.' && two.toast.includes('PHP-FPM is hidden, 1 CVE. Undo'),
        JSON.stringify(two)
      );
      // the small list: "Show" takes one product off and the focus goes to the
      // next "Show"
      await press(pg, '.latest-list .nm-line > .link');
      await sleep(200);
      await press(pg, '.latest-list .nm-pop .nm-pop-row button');
      await sleep(400);
      const one = await pg.ev(`({
        row: !!document.querySelector(${JSON.stringify(row)}),
        fpm: !!document.querySelector(${JSON.stringify(fpm)}),
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
        at: document.activeElement ? document.activeElement.getAttribute('aria-label') : null,
      })`);
      check(
        'the first "Show" brings the PHP rows back and the focus goes to the next "Show"',
        one.row === true && one.fpm === false && one.lineText === '1 CVE hidden: PHP-FPM.' && one.at === 'Show PHP-FPM',
        JSON.stringify(one)
      );
      // the last "Show" leaves the list empty: the focus goes to the heading
      await press(pg, '.latest-list .nm-pop .nm-pop-row button');
      await sleep(400);
      const last = await pg.ev(`({
        fpm: !!document.querySelector(${JSON.stringify(fpm)}),
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
        at: document.activeElement ? document.activeElement.id : null,
      })`);
      check(
        'the last "Show" brings the row back and the focus to the heading',
        last.fpm === true && last.lineHidden === true && last.at === 'latest-list-title',
        JSON.stringify(last)
      );
      // Escape closes the small list and puts the focus on "Show again"; a
      // press outside closes it too
      await press(pg, row + ' .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const escAt = await footIndexOf(pg, "I don't have PHP");
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${escAt + 1})`);
      await sleep(300);
      await press(pg, '.latest-list .nm-line > .link');
      await sleep(150);
      await pg.ev(`document.querySelector('.latest-list .nm-pop .nm-pop-row button').focus()`);
      await pg.key('Escape');
      await sleep(150);
      const esc = await pg.ev(`({
        open: !document.querySelector('.latest-list .nm-pop').hidden,
        at: document.activeElement ? document.activeElement.textContent : null,
      })`);
      check('Escape closes the small list and focuses "Show again"', esc.open === false && esc.at === 'Show again', JSON.stringify(esc));
      await press(pg, '.latest-list .nm-line > .link');
      await sleep(150);
      await pg.mouse('mouseMoved', 20, 500);
      await pg.mouse('mousePressed', 20, 500);
      await pg.mouse('mouseReleased', 20, 500);
      await sleep(150);
      check('a press outside closes the small list', (await pg.ev(`!document.querySelector('.latest-list .nm-pop').hidden`)) === false);
      // a click a screen reader sends, with no pointer and no key before it,
      // opens the small list and leaves it open
      await pg.ev(`document.querySelector('.latest-list .nm-line > .link').click()`);
      check('a click without a pointer opens the small list and it stays open', (await pg.ev(`!document.querySelector('.latest-list .nm-pop').hidden`)) === true);
      await pg.ev(`document.querySelector('.latest-list .nm-line > .link').click()`);
      // another document of this browser takes the list away and puts it back,
      // as another tab does (the pages of this runner share no storage, so a
      // blank frame of the same site stands for the tab): this page follows
      const kept = await pg.ev(LIST_KEY);
      await pg.ev(`(() => { const f = document.createElement('iframe'); f.id = 'other-tab'; f.hidden = true; document.body.append(f); f.contentWindow.localStorage.removeItem('cveque-not-mine'); })()`);
      const gone = await waitFor(pg, `document.querySelector('.latest-list .nm-line').hidden && document.getElementById('latest-count').textContent === '538'`, 5000);
      await pg.ev(`document.getElementById('other-tab').contentWindow.localStorage.setItem('cveque-not-mine', ${JSON.stringify(String(kept))})`);
      const back = await waitFor(pg, `!document.querySelector('.latest-list .nm-line').hidden && document.getElementById('latest-count').textContent === '536'`, 5000);
      await pg.ev(`document.getElementById('other-tab').remove()`);
      check('a change in another tab shows here without a reload', typeof kept === 'string' && gone === true && back === true, JSON.stringify({ kept, gone, back }));
      // the line when none of the hidden CVEs is in this list: the week holds
      // no PHP row, and the line says so
      await pg.ev(`window.location.hash = '#latest/levels/week'`);
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      await sleep(300);
      const none = await pg.ev(`({
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
        count: document.getElementById('latest-count').textContent,
      })`);
      check(
        'the line says none of their CVEs is in this list when the period holds none',
        none.lineHidden === false && none.lineText === 'Hidden: PHP. None of its CVEs is in this list.' && none.count === '37',
        JSON.stringify(none)
      );
    } finally {
      pg.close();
    }
  }

  {
    // the environment: a CVE of one's own system leaves the drawing with its
    // links and version on the Undo, by the keyboard
    const pg = await open(servers.main + '/?debug#environment');
    try {
      await press(pg, '#empty-example');
      await waitFor(pg, `document.querySelectorAll('#run-list .sys').length > 10`, 15000);
      const found = await waitFor(pg, `window.__cpv && window.__cpv.store.state.findings.length > 0`, 20000);
      check('the example is looked up', found === true);
      const pick = await pg.ev(`({
        system: window.__cpv.store.state.findings[0].system,
        cve: window.__cpv.store.state.findings[0].cve,
        drawing: JSON.stringify(window.__cpv.store.state.drawing),
        sys: document.querySelectorAll('#run-list .sys').length,
      })`);
      // the lists stand in the "Lists" form: the fix list is hidden in the drawing
      await press(pg, '#form-lists');
      await waitFor(pg, `!!document.querySelector('#fix-list [data-focus-key]') && !!document.querySelector('#fix-list [data-focus-key]').offsetParent`, 15000);
      await pressKey(pg, `#fix-list [data-focus-key="cve-${pick.system}-${pick.cve}"]`);
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const texts = await footButtons(pg);
      const own = texts.findIndex((t) => String(t).startsWith("I don't have "));
      check('the panel of a CVE of one\'s own system offers the hide', own >= 0, texts.join(' | '));
      await pressKey(pg, `#cve-panel .cp-foot button:nth-of-type(${own + 1})`);
      await sleep(600);
      const gone = await pg.ev(`({
        open: document.getElementById('cve-panel').open,
        system: window.__cpv.store.state.drawing.systems.some((s) => s.id === ${JSON.stringify(pick.system)}),
        sys: document.querySelectorAll('#run-list .sys').length,
        row: !!document.querySelector('#fix-list [data-focus-key="cve-${pick.system}-${pick.cve}"]'),
        toast: document.getElementById('cpv-toast').textContent,
        store: ${LIST_KEY},
      })`);
      check(
        'the system leaves the drawing and its product goes on the list',
        gone.open === false && gone.system === false && gone.sys === pick.sys - 1 && gone.row === false && gone.store !== null,
        JSON.stringify(gone)
      );
      check('the toast says what left', / is hidden, \d+ CVEs?/.test(gone.toast) && /Undo/.test(gone.toast), gone.toast);
      // a change in between: another system joins, and the Undo must still
      // bring THIS system back and leave the later change alone
      await pg.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'redis'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(pg, `document.querySelectorAll('#add-listbox [role=option]').length > 0`, 10000);
      await pg.key('Enter');
      await sleep(600);
      await press(pg, '#cpv-toast button');
      await sleep(600);
      const back = await pg.ev(`(() => {
        const d = window.__cpv.store.state.drawing;
        const s = d.systems.find((x) => x.id === ${JSON.stringify(pick.system)});
        return {
          sys: document.querySelectorAll('#run-list .sys').length,
          store: ${LIST_KEY},
          has: !!s,
          version: s ? s.version : null,
          redis: d.systems.some((x) => x.kind === 'redis' || x.name === 'Redis'),
        };
      })()`);
      const beforeVersion = JSON.parse(pick.drawing).systems.find((s) => s.id === pick.system).version;
      check(
        'the Undo brings THIS system back after a change in between, and leaves the later change alone',
        back.has === true && back.version === beforeVersion && back.redis === true && back.store === null && back.sys === pick.sys + 1,
        JSON.stringify([back.has, back.version, beforeVersion, back.redis, back.sys, pick.sys])
      );
    } finally {
      pg.close();
    }
  }

  {
    // the line in the environment, "I run this" taking a product off, the
    // search taking it off, and the compare
    const pg = await open(servers.main + '/#latest/levels/week');
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      // the first row of the week is the Zyxel, whose name does not fit the
      // button: the button says "I don't have this"
      await press(pg, '#latest-rows .lt-row[data-cve="CVE-2022-0342"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const longAt = await footIndexOf(pg, "I don't have this");
      check('a name too long for the button falls back to "I don\'t have this"', longAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, '.cp-close');
      await sleep(200);
      await pg.ev(`window.location.hash = '#environment'`);
      await waitFor(pg, `!document.getElementById('env-world').hidden`, 15000);
      const whole = await pg.ev(`({
        count: document.getElementById('env-world-count').textContent,
        lineHidden: document.querySelector('#env-world .nm-line').hidden,
      })`);
      check(
        'the world list of the empty page starts whole and the line is not there',
        whole.count === '37' && whole.lineHidden === true,
        JSON.stringify(whole)
      );
      // the empty page follows the list: a hide from a row of that list takes
      // the row out and lowers the count, and "Show all" brings it back
      await press(pg, '#env-world-rows .lt-row[data-cve="CVE-2022-0342"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const envHide = await footIndexOf(pg, "I don't have this");
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${envHide + 1})`);
      await sleep(500);
      const gone = await pg.ev(`({
        row: !!document.querySelector('#env-world-rows [data-cve="CVE-2022-0342"]'),
        count: document.getElementById('env-world-count').textContent,
        lineText: document.querySelector('#env-world .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('#env-world .nm-line').hidden,
      })`);
      check(
        'a hide from a row of the world list takes the row out and lowers the count',
        gone.row === false && gone.count === '36' && gone.lineHidden === false && gone.lineText === '1 CVE hidden. It is attacked.',
        JSON.stringify(gone)
      );
      await press(pg, '#env-world .nm-line > .link');
      await sleep(200);
      await press(pg, '#env-world .nm-pop > button:last-child');
      await sleep(500);
      const shown = await pg.ev(`({
        row: !!document.querySelector('#env-world-rows [data-cve="CVE-2022-0342"]'),
        count: document.getElementById('env-world-count').textContent,
        lineHidden: document.querySelector('#env-world .nm-line').hidden,
      })`);
      check(
        'Show all of the small list brings the row back and the count with it',
        shown.row === true && shown.count === '37' && shown.lineHidden === true,
        JSON.stringify(shown)
      );
      // the product is on the list again for the blank drawing and the search
      await press(pg, '#env-world-rows .lt-row[data-cve="CVE-2022-0342"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const envAgain = await footIndexOf(pg, "I don't have this");
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${envAgain + 1})`);
      await sleep(400);
      check('the product is on the list again', (await pg.ev(`${LIST_KEY}`)) !== null);
      // "Worldwide this week" of an empty drawing leaves the hidden products
      // out, with the same short line
      await press(pg, '#empty-blank');
      await waitFor(pg, `!!document.querySelector('.map-first .nm-line')`, 15000);
      await sleep(300);
      const world = await pg.ev(`({
        zyxel: !!document.querySelector('[data-focus-key="could--CVE-2022-0342"]'),
        lineText: document.querySelector('.map-first .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('.map-first .nm-line').hidden,
      })`);
      check(
        'the world list of an empty drawing leaves the hidden products out with the short line',
        world.zyxel === false && world.lineHidden === false && world.lineText === '1 CVE hidden. It is attacked.',
        JSON.stringify(world)
      );
      // "Show again" brings the row back, and "I run this" on it takes the
      // product off the list
      await press(pg, '.map-first .nm-line > .link');
      await sleep(200);
      await press(pg, '.map-first .nm-pop .nm-pop-row button');
      await sleep(400);
      await waitFor(pg, `!!document.querySelector('[data-focus-key="could--CVE-2022-0342"]')`, 15000);
      await press(pg, '[data-focus-key="could--CVE-2022-0342"]');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const runAt = await footIndexOf(pg, 'I run this');
      check('the world row still offers "I run this" beside the hide', runAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${runAt + 1})`);
      await sleep(600);
      const runOff = await pg.ev(`({
        store: ${LIST_KEY},
        sys: document.querySelectorAll('#run-list .sys').length,
      })`);
      check('"I run this" takes the product off the list', runOff.store === null && runOff.sys > 0, JSON.stringify(runOff));
      // and the search of the add field does the same, by the keyboard: PHP is
      // on the list again from the year, and the search takes it off
      await pg.ev(`window.location.hash = '#latest/levels/year'`);
      await waitFor(pg, `document.querySelectorAll('.lv-tile').length > 0`, 15000);
      await press(pg, '#latest-rows .lt-rest button');
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 500`, 15000);
      await press(pg, '#latest-rows .lt-row[data-cve="CVE-2026-109618"] .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const phpAt = await footIndexOf(pg, "I don't have PHP");
      check('the button holds the product name while it fits', phpAt >= 0, (await footButtons(pg)).join(' | '));
      await press(pg, `#cve-panel .cp-foot button:nth-of-type(${phpAt + 1})`);
      await sleep(300);
      const storeBefore = await pg.ev(`${LIST_KEY}`);
      check('the product is on the list again', storeBefore !== null, String(storeBefore));
      await pg.ev(`window.location.hash = '#environment'`);
      await press(pg, '#form-lists');
      await waitFor(pg, `!!document.getElementById('add-q') && !!document.getElementById('add-q').offsetParent`, 15000);
      await pg.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'php'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(pg, `document.querySelectorAll('#add-listbox [role=option]').length > 0`, 10000);
      await pg.key('Enter');
      await sleep(600);
      check(
        'the search taking a product off the list',
        storeBefore !== null && (await pg.ev(`${LIST_KEY}`)) === null,
        String(storeBefore) + ' -> ' + String(await pg.ev(`${LIST_KEY}`))
      );
    } finally {
      pg.close();
    }

    // the compare: the world rows count the shown ones and the short line
    const cmp = await open(servers.main + '/#compare');
    try {
      await waitFor(cmp, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`, 15000);
      const before = await cmp.ev(`({
        rows: document.querySelectorAll('#cmp-list .cmp-row').length,
        lineHidden: document.querySelector('.compare-side .nm-line').hidden,
      })`);
      await press(cmp, '#cmp-list .cmp-row');
      await waitFor(cmp, `document.getElementById('cve-panel').open === true`);
      const hideAt = await footIndexOf(cmp, "I don't have");
      check('the compare row opens the panel with the hide', hideAt >= 0, (await footButtons(cmp)).join(' | '));
      await press(cmp, `#cve-panel .cp-foot button:nth-of-type(${hideAt + 1})`);
      await sleep(500);
      const after = await cmp.ev(`({
        rows: document.querySelectorAll('#cmp-list .cmp-row').length,
        lineText: document.querySelector('.compare-side .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('.compare-side .nm-line').hidden,
      })`);
      check(
        'the compare counts the shown world rows and the short line stands',
        after.rows === before.rows - 1 && after.lineHidden === false && after.lineText === '1 CVE hidden. It is attacked.',
        JSON.stringify([before, after])
      );
      await press(cmp, '.compare-side .nm-line > .link');
      await sleep(200);
      await press(cmp, '.compare-side .nm-pop .nm-pop-row button');
      await sleep(500);
      const shown = await cmp.ev(`({
        rows: document.querySelectorAll('#cmp-list .cmp-row').length,
        lineHidden: document.querySelector('.compare-side .nm-line').hidden,
      })`);
      check('the compare brings the rows back', shown.rows === before.rows && shown.lineHidden === true, JSON.stringify(shown));
    } finally {
      cmp.close();
    }
  }

  {
    // the keyboard and Your list, which keeps every row; then the phone
    const pg = await open(servers.main + '/');
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      const firstCve = await pg.ev(`document.querySelector('#latest-rows .lt-row').dataset.cve`);
      const nextKey = await pg.ev(`(() => { const n = document.querySelector('#latest-rows .lt-row').nextElementSibling; const b = n && n.querySelector('[data-focus-key]'); return b ? b.dataset.focusKey : null; })()`);
      const before = await pg.ev(`document.getElementById('latest-count').textContent`);
      await pressKey(pg, '#latest-rows .lt-row .lt-open');
      await waitFor(pg, `document.getElementById('cve-panel').open === true`);
      const hideAt = await footIndexOf(pg, "I don't have");
      await pressKey(pg, `#cve-panel .cp-foot button:nth-of-type(${hideAt + 1})`);
      await sleep(400);
      const after = await pg.ev(`({
        row: !!document.querySelector('#latest-rows .lt-row[data-cve="' + ${JSON.stringify(firstCve)} + '"]'),
        count: document.getElementById('latest-count').textContent,
        focus: document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : null,
      })`);
      check(
        'the keyboard hides a row and the focus goes on',
        after.row === false && after.count !== before && after.focus === nextKey,
        JSON.stringify([before, after, nextKey])
      );
      // Your list keeps the row of the hidden product
      await pg.ev(`window.location.hash = '#list'`);
      await sleep(300);
      await pg.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ${JSON.stringify(firstCve)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await press(pg, '#rank-btn');
      await waitFor(pg, `document.querySelectorAll('#table-body tr.row').length > 0`, 15000);
      const list = await pg.ev(`({
        rows: document.querySelectorAll('#table-body tr.row').length,
        title: document.getElementById('list-title').textContent,
      })`);
      check('Your list keeps the row of a hidden product', list.rows === 1 && list.title === 'All 1 CVE', JSON.stringify(list));
    } finally {
      pg.close();
    }

    const phone = await open(servers.main + '/#latest/levels/week', { w: 390, h: 844 });
    try {
      await waitFor(phone, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      const cve = await phone.ev(`document.querySelector('#latest-rows .lt-row').dataset.cve`);
      const before = await phone.ev(`document.getElementById('latest-count').textContent`);
      await press(phone, '#latest-rows .lt-row .lt-open');
      await waitFor(phone, `document.getElementById('cve-panel').open === true`);
      const hideAt = await footIndexOf(phone, "I don't have");
      check('the panel on the phone offers the hide', hideAt >= 0, (await footButtons(phone)).join(' | '));
      await press(phone, `#cve-panel .cp-foot button:nth-of-type(${hideAt + 1})`);
      await sleep(400);
      const after = await phone.ev(`({
        row: !!document.querySelector('#latest-rows .lt-row[data-cve="' + ${JSON.stringify(cve)} + '"]'),
        count: document.getElementById('latest-count').textContent,
        lineText: document.querySelector('.latest-list .nm-line .nm-text').textContent,
        lineHidden: document.querySelector('.latest-list .nm-line').hidden,
        scroll: document.documentElement.scrollWidth - window.innerWidth,
      })`);
      check(
        'the phone hides the row, counts the shown ones and the line stands',
        after.row === false && after.count !== before && after.lineHidden === false && after.scroll <= 0,
        JSON.stringify([before, after])
      );
    } finally {
      phone.close();
    }
  }
}
