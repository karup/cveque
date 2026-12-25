// Part 26: task 54: the search of the drawing finds every product, by Enter, by drag, and on the phone.
// estimate: 20 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // --- task 54: the search of the drawing finds every product -------------
    // 54-1: a product of the data only (moodle): Enter waits for the answer
    // and adds its first chip with its products, the stored drawing holds
    // them, the line counts its CVE, and the field is empty and holds the
    // focus after the add
    const t54 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t54, `!document.getElementById('env-empty').hidden`);
      await t54.ev(`document.getElementById('empty-example').click()`);
      await waitFor(t54, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
      await sleep(500);
      const tiles54 = `document.querySelectorAll('#map-area .tile').length`;
      const before54 = await t54.ev(tiles54);
      // type moodle and press Enter at once: the data has not answered and no
      // built-in thing stands, so the add waits for the answer of that text
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await t54.key('Enter');
      const added54 = await waitFor(t54, `document.querySelectorAll('#map-area .tile').length > ${before54}`, 9000);
      check('Enter in the dock waits for the data and adds its first chip', added54);
      const saved54 = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        const sys = d.systems.find((s) => s.products && s.products.includes('moodle:moodle'));
        return sys ? { kind: sys.kind, name: sys.name, products: sys.products } : null;
      })()`);
      check(
        'the stored drawing holds the data product with its products',
        !!saved54 && saved54.kind === 'box' && JSON.stringify(saved54.products) === '["moodle:moodle"]',
        JSON.stringify(saved54)
      );
      const effect54 = await waitFor(
        t54,
        `/Moodle added\\. Give its version to see (which of [\\d,]+ CVEs apply|if its 1 CVE applies)\\./.test(document.getElementById('env-effect-text').textContent)`,
        9000
      );
      check('the added data product has its CVEs counted', effect54, await t54.ev(`document.getElementById('env-effect-text').textContent`));
      const field54 = await t54.ev(`(() => { const i = document.querySelector('.dock-q'); return { value: i.value, focus: document.activeElement === i }; })()`);
      check('after the add the dock field is empty and holds the focus', field54.value === '' && field54.focus === true, JSON.stringify(field54));

      // 54-2: the built-in things answer at once, and Enter adds the first
      // chip, the built-in nginx (the example already holds one, so the count
      // is the proof)
      const beforeN = await t54.ev(tiles54);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const atOnce = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'nginx'; })()`,
        3000
      );
      check('the built-in things answer at once, nginx first', atOnce);
      await t54.key('Enter');
      const nginxAdded = await waitFor(
        t54,
        `(() => { const tiles = [...document.querySelectorAll('#map-area .tile-name')]; return document.querySelectorAll('#map-area .tile').length === ${beforeN + 1} && tiles.some((n) => n.textContent === 'nginx'); })()`,
        9000
      );
      check('Enter adds the built-in nginx', nginxAdded);

      // 54-3: a word nobody has: the last chip stands alone, and Enter adds a
      // system without a product
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'zzqqxxword'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const lastChip = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length === 1 && /without a product/.test(chips[0].textContent); })()`,
        3000
      );
      check('a word nobody has shows only the way in without a product', lastChip);
      await t54.key('Enter');
      const freeAdded = await waitFor(
        t54,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.name === 'zzqqxxword' && s.kind === 'box' && !s.products); })()`,
        9000
      );
      check('a word nobody has adds a system without a product', freeAdded);

      // 54-4: type moodle and at once nginx: only the chips of the newest
      // text stand, an answer of an older text never shows
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(40);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(t54, `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => /nginx/i.test(c.textContent)); })()`, 3000);
      await sleep(700); // longer than any moodle answer could take
      const chips54 = await t54.ev(`[...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent).map((c) => c.textContent)`);
      check(
        'only the chips of the newest text stand after a quick change',
        chips54.length > 0 && !chips54.some((t) => /moodle/i.test(t)) && chips54.some((t) => /nginx/i.test(t)),
        chips54.slice(0, 4).join('|')
      );

      // 54-5: with a system selected, the new one is linked to it, as now
      const host54 = await t54.ev(`(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind !== 'internet'); return s ? s.id : null; })()`);
      await t54.ev(`document.querySelector('.tile[data-id="${host54}"]').click()`);
      await sleep(500);
      check('a tile click opens its card', (await t54.ev(`!document.getElementById('map-card').hidden`)) === true);
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await t54.key('Enter');
      await sleep(900);
      const link54 = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        const host = d.systems.find((x) => x.id === ${JSON.stringify(host54)});
        const added = host ? d.systems.find((s) => s.products && s.products.includes('moodle:moodle') && host.uses.includes(s.id)) : null;
        return { host: host ? host.id : null, uses: host ? host.uses : null, added: added ? added.id : null };
      })()`);
      check('with a system selected the new one is linked to it', !!link54.added, JSON.stringify(link54));

      // 54-6: the data chip of moodle: the label, the count of CVEs in the
      // title and the name a reader gets, the last chip last, and the status
      // line says how many were found (once per answer, not on every key).
      // The label is the one name the search writes for a product known by
      // its id (task 73): the product begins with the vendor's name, so the
      // chip says "Moodle", never the raw id twice.
      await t54.ev(`(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const moodleChip = await waitFor(
        t54,
        `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => (c.querySelector('.dock-name') || {}).textContent === 'Moodle'); })()`,
        9000
      );
      check('moodle in the dock gives the data chip', moodleChip);
      const order54 = await t54.ev(`(() => {
        const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent);
        const moodle = chips.find((c) => (c.querySelector('.dock-name') || {}).textContent === 'Moodle');
        const line = document.querySelector('.map-dock [role=status]');
        return {
          first: chips[0].querySelector('.dock-name').textContent,
          last: chips[chips.length - 1].querySelector('.dock-name').textContent,
          aria: moodle ? moodle.getAttribute('aria-label') : null,
          title: moodle ? moodle.title : null,
          status: line ? line.textContent : null,
        };
      })()`);
      check(
        'the data chip shows the label and the count of CVEs, the last chip is the way in',
        order54.first === 'Moodle' && /without a product/.test(order54.last) && order54.aria === 'Add Moodle, 638 CVEs' && order54.title === 'Add Moodle, 638 CVEs',
        JSON.stringify(order54)
      );
      check('the status line says how many were found, once per answer', order54.status === '1 found', String(order54.status));

      // 54-7: a drag of the data chip onto the picture adds it with its
      // products (the drawing already holds the Moodles of 54-1 and 54-5)
      const beforeDrag = await t54.ev(tiles54);
      const chipPos = await t54.ev(`(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => (x.querySelector('.dock-name') || {}).textContent === 'Moodle'); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
      await sleep(200);
      const area54 = await t54.ev(`(() => { const r = document.getElementById('map-area').getBoundingClientRect(); return { x: r.x + r.width * 0.2, y: r.y + r.height * 0.8 }; })()`);
      await t54.mouse('mousePressed', chipPos.x, chipPos.y);
      await t54.mouse('mouseMoved', area54.x, area54.y);
      await t54.mouse('mouseReleased', area54.x, area54.y);
      await sleep(800);
      const dragAdded = (await t54.ev(tiles54)) === beforeDrag + 1;
      const savedDrag = await t54.ev(`(() => {
        const d = JSON.parse(localStorage.getItem('cveque-environment'));
        return d.systems.filter((s) => s.products && s.products.includes('moodle:moodle')).length;
      })()`);
      check('a drag of the data chip onto the picture adds it with its products', dragAdded && savedDrag === 3, 'moodle systems ' + savedDrag);
    } finally {
      t54.close();
    }
  }

  {
    // 54-8: a phone width of 390 px: the page stands without sideways scroll,
    // and the add field of the lists works the same with its listbox up
    const ph54 = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await waitFor(ph54, `!document.getElementById('env-empty').hidden`);
      await ph54.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph54, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(500);
      const wide54 = await ph54.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone has no sideways scroll', wide54 <= 1, 'overflow ' + wide54 + 'px');
      await ph54.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'moodle'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(ph54, `(() => { const opts = [...document.querySelectorAll('#add-listbox [role=option]')]; return opts.some((o) => /Moodle/.test(o.textContent)); })()`, 8000);
      const wide54b = await ph54.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone holds with the add listbox up', wide54b <= 1, 'overflow ' + wide54b + 'px');
    } finally {
      ph54.close();
    }
  }
}
