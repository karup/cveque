// Part 20: the first system opens its card, the keyboard in the drawing, the sentences of the effect line, Save beside Open, and the words of the screen reader.
// estimate: 26 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 20. the first system opens its card, the keyboard in the
    // drawing, the sentences of the effect line, Save beside Open, the words
    // of the screen reader, and the three leftovers of the repairs.
    const t46 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t46, `!document.getElementById('env-empty').hidden`);
      // 20-1: the first system: the card of the added system opens at once
      // with the focus in its Version field
      await t46.ev(`document.getElementById('empty-q').focus()`);
      await t46.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'tomcat'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      // the typed list leads with the exact product (the stacks
      // stand after it), and Enter takes the highlighted first option
      await waitFor(t46, `(() => {
        const box = document.getElementById('empty-listbox');
        const o = box.querySelector('[role=option]');
        return !box.hidden && !!o && o.textContent.startsWith('Tomcat');
      })()`);
      await t46.key('Enter');
      await waitFor(t46, `!document.getElementById('env-work').hidden`);
      await sleep(400);
      const first = await t46.ev(`(() => {
        const card = document.getElementById('map-card');
        const a = document.activeElement;
        return {
          cardOpen: !card.hidden,
          focusInCard: card.contains(a),
          focusIsVersion: !!(a && a.tagName === 'INPUT' && (a.getAttribute('aria-label') || '').startsWith('Version of ')),
          placeholder: (() => { const i = card.querySelector('.sys-ver input'); return i ? i.placeholder : null; })(),
        };
      })()`);
      check('the card of the added system opens at once', first.cardOpen, JSON.stringify(first));
      check('the focus lands in its Version field', first.focusInCard && first.focusIsVersion, JSON.stringify(first));
      check('the field carries no example of another product', first.placeholder !== 'e.g. 1.25.3', String(first.placeholder));
      const clause = await waitFor(
        t46,
        `(() => { const t = document.getElementById('env-effect-text').textContent; return /added\\. Give its version to see which of [\\d,]+ CVEs apply\\./.test(t); })()`,
        8000
      );
      check('the line says which CVEs await the version', clause, await t46.ev(`document.getElementById('env-effect-text').textContent`));
      // 20-2: closing the card returns the focus to the tile
      await t46.ev(`document.querySelector('.map-card-close').click()`);
      await sleep(300);
      const backTile = await t46.ev(`document.activeElement.classList.contains('tile')`);
      check('closing the card returns the focus to the tile', backTile);
      // the dock is one Tab stop: a toolbar the arrow keys walk
      const dockTab = await t46.ev(`(() => {
        const chips = [...document.querySelectorAll('.dock-chip')];
        return {
          n: chips.length,
          zero: chips.filter((c) => c.tabIndex === 0).length,
          neg: chips.filter((c) => c.tabIndex === -1).length,
          arrows: [...document.querySelectorAll('.dock-arrow')].every((a) => a.tabIndex === -1),
          role: document.querySelector('.dock-items').getAttribute('role'),
        };
      })()`);
      check(
        'the dock is one Tab stop, a toolbar',
        dockTab.n > 1 && dockTab.zero === 1 && dockTab.neg === dockTab.n - 1 && dockTab.arrows && dockTab.role === 'toolbar',
        JSON.stringify(dockTab)
      );
      await t46.ev(`document.querySelector('.dock-chip').focus()`);
      await t46.key('ArrowRight');
      await sleep(150);
      const walked = await t46.ev(`(() => { const chips = [...document.querySelectorAll('.dock-chip')]; return chips.indexOf(document.activeElement); })()`);
      check('the arrow keys walk the dock', walked === 1, String(walked));
      await t46.key('End');
      await sleep(150);
      const atEnd = await t46.ev(`(() => { const chips = [...document.querySelectorAll('.dock-chip')]; return chips.length > 1 && chips.indexOf(document.activeElement) === chips.length - 1; })()`);
      check('End goes to the last chip of the dock', atEnd);
      await t46.key('Home');
      await sleep(150);
      const atHome = await t46.ev(`document.activeElement === document.querySelector('.dock-chip')`);
      check('Home goes to the first chip of the dock', atHome);
      // removing a system leaves the focus on the Undo, never on the body
      await t46.ev(`document.querySelector('#map-area .tile').click()`);
      await sleep(300);
      await t46.ev(`document.querySelector('.map-card-remove').click()`);
      await sleep(500);
      const afterRemove = await t46.ev(`(() => ({ tag: document.activeElement.tagName, key: document.activeElement.id || (document.activeElement.dataset && document.activeElement.dataset.focusKey) || '' }))()`);
      // the Undo button: its id is env-undo, its focus key undo
      check('removing a system leaves the focus on the Undo', afterRemove.key === 'undo' || afterRemove.key === 'env-undo', JSON.stringify(afterRemove));
    } finally {
      t46.close();
    }
  }

  {
    // 20-4: the effect line says what an action did, from the dock and from
    // the first page
    const s46 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(s46, `!document.getElementById('env-empty').hidden`);
      // a system the library cannot look up: the add moves no CVE
      await s46.ev(`(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'cloudflare'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(s46, `!document.getElementById('empty-listbox').hidden`);
      await s46.key('ArrowDown');
      await s46.key('Enter');
      await waitFor(s46, `!document.getElementById('env-work').hidden`);
      await sleep(600);
      const addLine0 = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('an add that moves no CVE says so', /Cloudflare added\. No CVE moved\./.test(addLine0), addLine0);
      const title0 = await s46.ev(`document.getElementById('env-title').textContent`);
      check('no version is asked for what is never looked up', !/version/i.test(title0), title0);
      // a firewall added beside it moves no CVE either
      await s46.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => /Firewall/i.test(x.textContent)); b.click(); })()`);
      await sleep(800);
      const addLine = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('an added firewall without a product keeps the CVEs of the world for it', /attacked now\..*Firewall added\./.test(addLine) && !/No CVE moved/.test(addLine), addLine);
      // "Could be yours" carries the label too. The year's exploit
      // entries are not edge rows (one is a server, one a language), so the
      // firewall's could list, which holds the year's edge rows, labels no row,
      // and every attacked row carries no label. The rows stand in the card of
      // the firewall, so its box is pressed first (the card of the system added
      // before it stays open on its own).
      await s46.ev(`(() => { const t = [...document.querySelectorAll('#map-area .tile')].find((n) => /Firewall/.test(n.textContent)); if (t) t.click(); })()`);
      const couldSel = '#map-card .map-first-row';
      const couldUp = await waitFor(s46, `document.querySelectorAll(${JSON.stringify(couldSel)}).length > 0`, 9000);
      for (let i = 0; i < 2; i++) {
        await s46.ev(`(() => { const b = document.querySelector('#map-card [data-focus-key^="more-could-"]'); if (b) b.click(); })()`);
        await sleep(250);
      }
      const could69 = await s46.ev(`(() => {
        const rows = [...document.querySelectorAll('#map-card .map-first-row')];
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        return {
          n: rows.length,
          tagged: rows.filter((r) => !!r.querySelector('.tag-exploit')).length,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        '"Could be yours" labels no attacked row',
        couldUp && could69.n > 0 && could69.attackedN >= 2 && !could69.attackedTagged && could69.tagged === 0,
        JSON.stringify(could69)
      );
      // the undo of a change that moved nothing says only Undone
      await s46.ev(`document.getElementById('env-undo').click()`);
      await sleep(500);
      const undoneLine = await s46.ev(`document.getElementById('env-effect-text').textContent`);
      check('the undo that moved nothing says only Undone', / Undone\.$/.test(undoneLine), undoneLine);
      // from the first page the add says "added to your systems"
      await s46.ev(`window.location.hash = '#latest'`);
      await waitFor(s46, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await s46.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'tomcat'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(s46, `!document.getElementById('latest-listbox').hidden`);
      await s46.ev(`document.getElementById('latest-opt-0').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true }))`);
      await waitFor(s46, `document.body.dataset.view === 'environment'`);
      const firstPage = await waitFor(
        s46,
        `(() => { const t = document.getElementById('env-effect-text').textContent; return /Tomcat added to your systems\\./.test(t); })()`,
        8000
      );
      check('the add from the first page says added to your systems', firstPage, await s46.ev(`document.getElementById('env-effect-text').textContent`));
    } finally {
      s46.close();
    }
  }

  {
    // 20-5 and 20-6: Save beside Open with its confirmation for four seconds,
    // the same for Copy as text, and the Export menu on the arrow keys
    const v46 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(v46, `!document.getElementById('env-empty').hidden`);
      await v46.ev(`document.getElementById('empty-example').click()`);
      await waitFor(v46, `document.querySelectorAll('#run-list .sys').length > 0`);
      // the counts come after the systems: wait for the headline that names them
      await waitFor(v46, `!!document.querySelector('#env-title .h-answer')`, 15000);
      const hasSave = await v46.ev(`(() => {
        const acts = document.querySelector('.env-head-acts');
        const save = acts && acts.querySelector('[data-env-action="save"]');
        const openBtn = acts && acts.querySelector('[data-env-action="open"]');
        return !!(save && openBtn) && save.textContent === 'Save';
      })()`);
      check('Save stands beside Open a file', hasSave);
      await v46.ev(`document.querySelector('.env-head-acts [data-env-action="save"]').click()`);
      await sleep(300);
      const toast1 = await v46.ev(`(() => { const t = document.getElementById('cpv-toast'); return t ? { hidden: t.hidden, text: t.textContent } : null; })()`);
      // the environment's Save saves the environment, not the view
      check('the save shows its confirmation where one looks', !!toast1 && !toast1.hidden && /environment was saved/.test(toast1.text), JSON.stringify(toast1));
      await v46.ev(`(() => { navigator.clipboard.writeText = (t) => { window.__clip = t; return Promise.resolve(); }; })()`);
      await v46.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      await v46.ev(`document.getElementById('export-text').click()`);
      await sleep(400);
      const toast2 = await v46.ev(`(() => { const t = document.getElementById('cpv-toast'); return t ? { hidden: t.hidden, text: t.textContent } : null; })()`);
      check('copy as text shows its confirmation', !!toast2 && !toast2.hidden && /Copied as text/.test(toast2.text), JSON.stringify(toast2));
      await sleep(4200);
      const toastGone = await v46.ev(`document.getElementById('cpv-toast').hidden`);
      check('the confirmation goes away after four seconds', toastGone === true, String(toastGone));
      await v46.ev(`document.getElementById('export-btn').click()`);
      await sleep(200);
      const menuFocus = await v46.ev(`document.activeElement.id`);
      await v46.key('ArrowDown');
      await sleep(150);
      const menuNext = await v46.ev(`document.activeElement.id`);
      check('the Export menu answers to the arrow keys', menuFocus === 'export-csv' && menuNext === 'export-text', menuFocus + ' -> ' + menuNext);
      await v46.key('Escape');
      await sleep(200);
      const menuBack = await v46.ev(`(() => ({ hidden: document.getElementById('export-pop').hidden, focus: document.activeElement.id }))()`);
      check('Escape closes the menu and returns the focus', menuBack.hidden && menuBack.focus === 'export-btn', JSON.stringify(menuBack));
    } finally {
      v46.close();
    }
  }
}
