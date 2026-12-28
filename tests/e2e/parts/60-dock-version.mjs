// Part 60: the bar under the drawing keeps the version. A chip that reads
// "nginx 1.25.3" adds the system with its version, by Enter, by a press on the
// chip and by a real drag, as the fields do; with a system selected the new one
// is linked to it. A version the data refuses is left empty and the sentence
// says it with the words of the fields, and a text without a version works as
// today. Undo takes the whole system away in one step. The mock set is the
// data, and no check touches the network.
// estimate: 90 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
  const pg = await open(servers.main + '/?theme=light&debug#environment', { w: 1440, h: 1000 });
  try {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
    await pg.ev(`document.getElementById('empty-example').click()`);
    await waitFor(pg, `document.querySelectorAll('#map-area .tile').length > 0`, 9000);
    await sleep(500);

    // --- the helpers of the part ------------------------------------------

    // the ids of the stored drawing, before an add
    const idsOf = () =>
      pg.ev(`JSON.parse(localStorage.getItem('cveque-environment')).systems.map((s) => s.id)`);

    // type a text into the field of the bar under the drawing
    const typeIn = (text) =>
      pg.ev(
        `(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = ${JSON.stringify(
          text
        )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );

    // the system an add brought: the one whose id was not there before
    const waitAdded = async (before, timeout = 9000) => {
      const list = JSON.stringify(before);
      const found = await waitFor(
        pg,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const before = new Set(${list}); return d.systems.some((x) => !before.has(x.id)); })()`,
        timeout
      );
      if (!found) return null;
      return pg.ev(
        `(() => {
          const d = JSON.parse(localStorage.getItem('cveque-environment'));
          const before = new Set(${list});
          const s = d.systems.find((x) => !before.has(x.id));
          return s ? { id: s.id, kind: s.kind, name: s.name, version: s.version, products: s.products, uses: s.uses } : null;
        })()`
      );
    };

    // the undo button, and one press on it
    const undo = async () => {
      await waitFor(pg, `!document.getElementById('env-undo').hidden`, 9000);
      await pg.ev(`document.getElementById('env-undo').click()`);
    };

    // the line under the headline
    const effectText = () => pg.ev(`document.getElementById('env-effect-text').textContent`);

    // the lookup of one system ends, and every lookup stands still
    const waitSettled = (id, timeout = 30000) =>
      waitFor(
        pg,
        `(() => { const st = window.__cpv.store.state; const info = st.systemInfo.get(${JSON.stringify(
          id
        )}); if (!info) return false; return [...st.systemInfo.values()].every((i) => !['waiting', 'checking'].includes(i.state)); })()`,
        timeout
      );

    // a point of the picture no tile and no button covers: the drag lands on
    // empty space, and a press there lets the selection go
    const quietSpot = () =>
      pg.ev(`(() => {
        const area = document.getElementById('map-area').getBoundingClientRect();
        for (const fy of [0.85, 0.15, 0.5, 0.72, 0.3]) {
          for (const fx of [0.08, 0.92, 0.3, 0.7, 0.5]) {
            const x = area.x + area.width * fx;
            const y = area.y + area.height * fy;
            const el = document.elementFromPoint(x, y);
            if (!el) continue;
            if (el.closest('.tile') || el.closest('button')) continue;
            return { x, y };
          }
        }
        return null;
      })()`);

    // --- 60-1: Enter in the bar, with nothing selected (dropOnEmpty) -------
    await typeIn('nginx 1.25.3');
    const first1 = await waitFor(
      pg,
      `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'nginx 1.25.3'; })()`,
      9000
    );
    check('the first chip of the bar reads "nginx 1.25.3"', first1);
    const before1 = await idsOf();
    await pg.key('Enter');
    const added1 = await waitAdded(before1);
    check(
      'Enter in the bar adds nginx with its version 1.25.3',
      !!added1 && added1.kind === 'nginx' && added1.version === '1.25.3' && added1.products === null,
      JSON.stringify(added1)
    );
    // the screen: the line says nginx was added, and after the lookup it never
    // asks for a version that is there
    await waitFor(pg, `/nginx added/.test(document.getElementById('env-effect-text').textContent)`, 9000);
    const settled1 = await waitSettled(added1 && added1.id);
    check('the lookup of the added nginx ends', settled1);
    const effect1 = await effectText();
    check(
      'the line after the add says nginx was added and never asks for its version',
      /nginx added/.test(effect1) && !/Give its version to see/.test(effect1),
      effect1
    );
    // Undo takes the whole system away in one step
    await undo();
    const gone1 = await waitFor(
      pg,
      `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return !d.systems.some((x) => x.id === ${JSON.stringify(
        added1 ? added1.id : ''
      )}); })()`,
      9000
    );
    check('Undo takes the whole system away in one step', gone1);

    // --- 60-2: a press on the chip with a system selected (dropOnTile) -----
    const host = await pg.ev(
      `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'wordpress'); return s ? s.id : null; })()`
    );
    await pg.ev(`document.querySelector('.tile[data-id="${host}"]').click()`);
    await sleep(500);
    check('a tile click opens its card', (await pg.ev(`!document.getElementById('map-card').hidden`)) === true);
    await typeIn('nginx 1.25.3');
    const chip2 = await waitFor(
      pg,
      `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => c.querySelector('.dock-name').textContent === 'nginx 1.25.3'); })()`,
      9000
    );
    check('the chip "nginx 1.25.3" stands in the bar', chip2);
    const before2 = await idsOf();
    await pg.ev(
      `[...document.querySelectorAll('.dock-chip')].find((c) => c.querySelector('.dock-name').textContent === 'nginx 1.25.3').click()`
    );
    const added2 = await waitAdded(before2);
    check(
      'a press on the chip adds nginx with its version 1.25.3',
      !!added2 && added2.kind === 'nginx' && added2.version === '1.25.3',
      JSON.stringify(added2)
    );
    const linked2 = await pg.ev(`(() => {
      const d = JSON.parse(localStorage.getItem('cveque-environment'));
      const host = d.systems.find((x) => x.id === ${JSON.stringify(host)});
      const added = host ? d.systems.find((s) => s.id === ${JSON.stringify(added2 ? added2.id : '')}) : null;
      return { uses: host ? host.uses : null, linked: !!(added && host && host.uses.includes(added.id)) };
    })()`);
    check('with a system selected the new one is linked to it', linked2.linked, JSON.stringify(linked2));
    const effect2 = await effectText();
    check('the line after the press says nginx was added', /nginx added/.test(effect2), effect2);
    await undo();

    // --- 60-3: a real drag onto the empty picture (dropOnEmpty) ------------
    await typeIn('nginx 1.25.3');
    const chip3 = await waitFor(
      pg,
      `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.some((c) => c.querySelector('.dock-name').textContent === 'nginx 1.25.3'); })()`,
      9000
    );
    check('the chip "nginx 1.25.3" stands in the bar for the drag', chip3);
    const chipPos = await pg.ev(
      `(() => { const b = [...document.querySelectorAll('.dock-chip')].find((x) => (x.querySelector('.dock-name') || {}).textContent === 'nginx 1.25.3'); b.scrollIntoView({ block: 'center', inline: 'center' }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`
    );
    await sleep(200);
    const spot3 = await quietSpot();
    check('the picture holds a point no tile covers', !!spot3, JSON.stringify(spot3));
    const before3 = await idsOf();
    await pg.mouse('mousePressed', chipPos.x, chipPos.y);
    await pg.mouse('mouseMoved', spot3.x, spot3.y);
    await pg.mouse('mouseReleased', spot3.x, spot3.y);
    await sleep(800);
    const added3 = await waitAdded(before3);
    check(
      'a drag of the chip onto the picture adds nginx with its version 1.25.3',
      !!added3 && added3.kind === 'nginx' && added3.version === '1.25.3',
      JSON.stringify(added3)
    );
    const effect3 = await effectText();
    check('the line after the drag says nginx was added', /nginx added/.test(effect3), effect3);
    await undo();

    // --- 60-4: a version the data refuses (Exchange 1.2.3) -----------------
    // the selection lets go first, so the add stands on the internet as every
    // add of the bar does
    const spot4 = await quietSpot();
    if (spot4) {
      await pg.mouse('mousePressed', spot4.x, spot4.y);
      await pg.mouse('mouseReleased', spot4.x, spot4.y);
      await sleep(300);
    }
    await typeIn('exchange 1.2.3');
    const first4 = await waitFor(
      pg,
      `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'Exchange 1.2.3'; })()`,
      9000
    );
    check('the first chip of the bar reads "Exchange 1.2.3"', first4);
    const before4 = await idsOf();
    await pg.key('Enter');
    const added4 = await waitAdded(before4);
    check(
      'the refused version is left empty in the stored drawing',
      !!added4 && added4.kind === 'exchange' && added4.name === 'Exchange' && added4.version === null,
      JSON.stringify(added4)
    );
    const said4 = await waitFor(
      pg,
      `/Exchange added, but its version 1\\.2\\.3 does not look like the ones in the data/.test(document.getElementById('env-effect-text').textContent)`,
      9000
    );
    check(
      'the sentence says the refused version with the words of the fields',
      said4,
      await effectText()
    );
    await undo();

    // --- 60-5: a text without a version, as today --------------------------
    await typeIn('nginx');
    const first5 = await waitFor(
      pg,
      `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'nginx'; })()`,
      9000
    );
    check('the first chip of the bar reads "nginx"', first5);
    const before5 = await idsOf();
    await pg.key('Enter');
    const added5 = await waitAdded(before5);
    check(
      'a text without a version adds nginx without one, as today',
      !!added5 && added5.kind === 'nginx' && added5.version === null,
      JSON.stringify(added5)
    );
    const asked5 = await waitFor(
      pg,
      `/nginx added\\. Give its version to see (which of [\\d,]+ CVEs apply|if its 1 CVE applies)\\./.test(document.getElementById('env-effect-text').textContent)`,
      30000
    );
    check('the line asks for the version of the system without one, as today', asked5, await effectText());
    await undo();
  } finally {
    pg.close();
  }
}