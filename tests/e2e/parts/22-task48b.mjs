// Part 22: task 48, 48-6 and 48-7: the repairs wording in the lists, and the compare without systems shows the CVEs of the world.
// estimate: 18 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 48-6: the repairs wording in the environment's lists: two systems the
    // mock answers with a generated lookup: one update repairs every CVE
    // ("repairs all"), the other only some. The bar length, the hidden slider
    // and the phone handle were the queue's own and went with it (task 65).
    const seed6 = async (pg) => {
      await pg.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `localStorage.setItem('cveque-environment', JSON.stringify({
          format: 'cveque-environment',
          version: 1,
          systems: [
            { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['edge', 'shop'] },
            { id: 'edge', kind: 'nginx', name: 'Nginx edge', version: '0.0.1', products: ['f5:nginx'], uses: [] },
            { id: 'shop', kind: 'box', name: 'WordPress shop', version: '0.0.1', products: ['wordpress:wordpress'], uses: [] },
          ],
        }))`,
      });
      await pg.send('Page.reload');
    };
    const e6 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 900 });
    try {
      await seed6(e6);
      await waitFor(e6, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 15000);
      await e6.ev(`document.getElementById('form-lists').click()`);
      await sleep(400);
      const texts6 = await e6.ev(`[...document.querySelectorAll('.fix-head-update')].map((n) => n.textContent)`);
      check(
        'the environment says "repairs all", never "all" alone',
        texts6.length > 0 &&
          texts6.some((t) => /repairs all \d+/.test(t)) &&
          !texts6.some((t) => / all \d/.test(t.replaceAll('repairs all', ''))),
        JSON.stringify(texts6)
      );
      // task 64: beside each advised update, the CVEs that version has itself
      const own64 = await e6.ev(`[...document.querySelectorAll('.fix-head-own')].filter((n) => n.offsetParent).map((n) => n.textContent)`);
      check(
        'each advised update says what its version has itself',
        own64.length === texts6.length &&
          own64.every((t) =>
            /^(It has no known CVEs\.|It has \d+ known CVEs? of its own(, \d+ of them urgent)?\.|No later version is in the data yet: .+)$/.test(t)
          ),
        JSON.stringify(own64)
      );
      // a joined product is one hit, with its other names under it
      await e6.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'magento'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const alsoOk = await waitFor(e6, `[...document.querySelectorAll('#add-listbox .opt-also')].some((n) => n.offsetParent && /^also .*Magento/.test(n.textContent))`, 8000);
      check(
        'a joined product shows its other names',
        alsoOk,
        await e6.ev(`JSON.stringify([...document.querySelectorAll('#add-listbox [role=option]')].map((n) => n.innerText))`)
      );
    } finally {
      e6.close();
    }
  }

  {
    // 48-7, changed by the owner (2026-12-23): without systems a view shows the
    // CVEs of the world, never an empty panel. The compare draws them and
    // offers the two ways to start.
    const e7 = await open(servers.main + '/?theme=light#compare', { w: 1440, h: 900 });
    try {
      await waitFor(e7, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`, 9000);
      const w7 = await e7.ev(`(() => ({
        rows: document.querySelectorAll('#cmp-list .cmp-row').length,
        lede: document.getElementById('cmp-lede').textContent,
        start: !document.getElementById('cmp-start').hidden,
        filters: [...document.querySelectorAll('.cmp-filter')].filter((b) => !b.hidden).map((b) => b.textContent),
        axes: [...document.querySelectorAll('#cmp-x option')].map((o) => o.value),
        inWord: document.querySelector('.cmp-row-name').textContent.startsWith('in '),
      }))()`);
      check('the compare without systems shows the CVEs of the world', w7.rows === 37 && w7.lede.includes('worldwide this week'), JSON.stringify(w7));
      check('it offers the ways to start and only what the world has', w7.start && w7.filters.join() === 'All,P1+,P1' && !w7.axes.includes('deadline') && !w7.axes.includes('value') && !w7.inWord, JSON.stringify(w7));
      // task 70: the world rows carry the label too, but the week's one exploit
      // entry is a P1+, so the compare world labels no row
      const cmp69 = await e7.ev(`(() => {
        const rows = [...document.querySelectorAll('#cmp-list .cmp-row')];
        return {
          n: rows.length,
          taggedIds: rows.filter((r) => r.querySelector('.tag-exploit')).map((r) => r.querySelector('.cmp-row-cve').textContent),
        };
      })()`);
      check('the compare world rows label no row, its one exploit being a P1+', cmp69.n > 0 && cmp69.taggedIds.length === 0, JSON.stringify(cmp69));
      // a click on a row says what the CVE is, in the panel
      await e7.ev(`document.querySelector('#cmp-list .cmp-row').click()`);
      const said7 = await waitFor(e7, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && w.textContent.length > 40; })()`);
      check('a click on a row of the compare says what the CVE is', said7);
      await e7.ev(`document.querySelector('.cp-close').click()`);
      await e7.ev(`document.getElementById('export-btn').click()`);
      check('the export of the world holds its CVEs', (await e7.ev(`document.getElementById('export-csv').textContent`)) === 'CSV of 37 CVEs');
      await e7.key('Escape');
      await e7.ev(`document.getElementById('cmp-example').click()`);
      const mine7 = await waitFor(e7, `document.getElementById('cmp-lede').textContent.startsWith('Each dot is one CVE') && document.getElementById('cmp-start').hidden && document.querySelectorAll('#cmp-list .cmp-row').length > 40`, 9000);
      check('with systems the compare shows only theirs', mine7 && (await e7.ev(`document.getElementById('cmp-start').hidden`)));
      // task 69: the own rows carry the label too: the Confluence P2 of the
      // example has it
      const ownFound = await waitFor(e7, `[...document.querySelectorAll('#cmp-list .cmp-row')].some((x) => /CVE-2023-22522/.test(x.textContent))`, 9000);
      const own69 = ownFound
        ? await e7.ev(`(() => { const r = [...document.querySelectorAll('#cmp-list .cmp-row')].find((x) => /CVE-2023-22522/.test(x.textContent)); return { tag: !!r.querySelector('.tag-exploit') }; })()`)
        : null;
      check('the compare own row labels the Confluence P2', !!own69 && own69.tag, JSON.stringify(own69));
    } finally {
      e7.close();
    }
  }
}
