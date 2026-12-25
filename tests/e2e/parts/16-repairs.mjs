// Part 16: the measured corrections 16 and the add box 17: the same outer margin in every view, the compare gaps, the dock search, and the groups of the add box.
// estimate: 22 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 16. the measured corrections: the same outer margin in every view, the
    //     compare logo-name gap at least 8, the dock search shows the products
    //     with the tag, and the lookup results say what attackers can do
    const m16 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m16, `document.body.dataset.ready === '1'`);
      await m16.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m16, `document.querySelectorAll('#run-list .sys').length > 0`);
      await m16.ev(`document.getElementById('env-run').click()`);
      await waitFor(m16, `document.getElementById('nav-env-count').textContent !== ''`);
      const edges = {};
      for (const view of ['latest', 'environment', 'compare', 'list']) {
        await m16.ev(`window.location.hash = '#${view}'`);
        await sleep(300);
        edges[view] = await m16.ev(
          `(() => { const hs = [...document.querySelectorAll('#main h1')].filter((h) => h.getBoundingClientRect().width > 0); return hs.length ? Math.round(hs[0].getBoundingClientRect().left) : null; })()`
        );
      }
      const same = Object.values(edges).every((v) => v === edges.latest);
      check('every view starts at the same outer margin', same, JSON.stringify(edges));

      await m16.ev(`window.location.hash = '#compare'`);
      await waitFor(m16, `document.querySelectorAll('.cmp-row').length > 0`);
      const gap = await m16.ev(
        `(() => { const row = document.querySelector('.cmp-row'); const i = row.querySelector('.icon'); const n = row.querySelector('.cmp-row-name'); return Math.round(n.getBoundingClientRect().left - i.getBoundingClientRect().right); })()`
      );
      check('the compare name stands 8 px from the logo', gap >= 8, 'gap ' + gap);
      const can = await m16.ev(
        `(() => { const w = document.querySelector('.cmp-row-what'); return w ? w.textContent : ''; })()`
      );
      check('the compare says what attackers can do', /Attackers can/.test(can), can.slice(0, 40));

      await m16.ev(`window.location.hash = '#environment'`);
      await sleep(300);
      await m16.ev(`(() => { const i = document.querySelector('.dock-q'); i.value = 'waf'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(400);
      const dock = await m16.ev(
        `[...document.querySelectorAll('.dock-chip')].map((c) => (c.querySelector('.dock-name') || c).textContent)`
      );
      check(
        'the dock shows the products with the tag after the entity',
        dock.length > 1 && /FortiWeb/.test(dock.join('|')),
        dock.slice(0, 4).join('|')
      );
    } finally {
      m16.close();
    }
  }

  {
    // 17. PART 2: the add box groups the "Common systems", then the "More
    //     products" with the count of CVEs, then "Add … without a product"; it
    //     says why an entry was found when it is not the name; a product
    //     without a CPE is "not looked up"; and the reader can put their own
    //     tags on a system
    const m17 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m17, `document.body.dataset.ready === '1'`);
      await m17.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m17, `document.querySelectorAll('#run-list .sys').length > 0`);

      const typeAdd = async (word, expect) => {
        await m17.ev(
          `(() => { const i = document.getElementById('add-q'); i.focus(); i.value = ${JSON.stringify(word)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        // wait until the list actually holds the new word's first result, so a
        // stale list from the previous word is never read
        await waitFor(
          m17,
          `(() => { const opts = [...document.querySelectorAll('#add-listbox [role=option]')]; return opts.some((o) => o.textContent.includes(${JSON.stringify(expect)})); })()`
        );
        await sleep(120);
        return m17.ev(`(() => {
          const box = document.getElementById('add-listbox');
          const heads = [...box.querySelectorAll('.combo-group')].map((h) => h.textContent);
          const opts = [...box.querySelectorAll('[role=option]')].map((o) => ({
            label: o.childNodes[0] ? o.childNodes[0].textContent : '',
            detail: o.querySelector('.detail') ? o.querySelector('.detail').textContent : '',
          }));
          return { heads, opts };
        })()`);
      };

      // "oracle" is our entity (Oracle E-Business Suite) and an NVD product
      const oracle = await typeAdd('oracle', 'Oracle E-Business Suite');
      check(
        'the add box groups the common systems first, then the more products',
        oracle.heads[0] === 'Common systems' && oracle.heads.includes('More products'),
        JSON.stringify(oracle.heads)
      );
      const nvd = oracle.opts.find((o) => /CVEs?$/.test(o.detail));
      check(
        'More products carries the number of CVEs at the right',
        // the real set counts over a thousand, so the number carries a comma
        !!nvd && /^[\d,]+ CVEs?$/.test(nvd.detail),
        nvd ? nvd.label + ' / ' + nvd.detail : 'no NVD option'
      );
      // an NVD slug is not shown raw: the name as people write it, the vendor
      // in brackets, the count at the right. The real set holds HTTP Server
      // (Apache) with 351 CVEs. The wait asks for that exact option, so the
      // list is read only once it stands, not mid-load.
      const http = await typeAdd('http', 'HTTP Server (Apache)');
      const nvdHttp = http.opts.find((o) => o.label === 'HTTP Server (Apache)');
      check(
        'the add box writes an NVD name as people write it',
        !!nvdHttp && nvdHttp.label === 'HTTP Server (Apache)' && nvdHttp.detail === '351 CVEs',
        nvdHttp ? nvdHttp.label + ' / ' + nvdHttp.detail : 'none'
      );
      check(
        'the box offers to add the word without a product',
        oracle.opts.some((o) => /without a product/.test(o.label)),
        oracle.opts.map((o) => o.label).slice(-1)[0]
      );

      // "packet-filter" is an alias of Firewall: the box says why it was found
      const why = await typeAdd('packet-filter', 'Firewall');
      check(
        'the box says why an entry was found when it is not the name',
        why.opts.some((o) => /Firewall/.test(o.label) && o.detail === 'packet-filter'),
        JSON.stringify(why.opts.find((o) => /Firewall/.test(o.label)) || null)
      );

      // a product the library has no NVD name for is "not looked up"
      await typeAdd('cloudflare', 'Cloudflare');
      await m17.ev(
        `(() => { const o = [...document.querySelectorAll('#add-listbox [role=option]')].find((o) => o.textContent.includes('Cloudflare')); o.click(); })()`
      );
      await waitFor(m17, `(() => { const rows = [...document.querySelectorAll('#run-list .sys')]; return rows.some((r) => /Cloudflare/.test(r.textContent)); })()`);
      await sleep(400);
      const cloud = await m17.ev(
        `(() => { const row = [...document.querySelectorAll('#run-list .sys')].find((r) => /Cloudflare/.test(r.textContent)); const st = row && row.querySelector('.sys-state'); return st ? st.textContent : ''; })()`
      );
      check('a product without a CPE is not looked up', /Not looked up/.test(cloud), cloud.slice(0, 60));

      // the reader's own tags on a system, shown on the row and filterable
      await m17.ev(`document.querySelector('#run-list .sys-open').click()`);
      await waitFor(m17, `document.querySelector('.sys-detail .tag-input') !== null`);
      await m17.ev(
        `(() => { const i = document.querySelector('.sys-detail .tag-input'); i.value = 'e2etag'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`
      );
      await waitFor(m17, `document.querySelector('#run-list .sys-tags-row .tag-chip') !== null`);
      const tagged = await m17.ev(
        `[...document.querySelectorAll('#run-list .sys-tags-row .tag-chip')].map((c) => c.textContent)`
      );
      check('a tag put on a system shows on its row', tagged.includes('e2etag'), tagged.join('|'));
      await m17.ev(
        `(() => { const i = document.getElementById('run-q'); i.value = 'e2etag'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(250);
      const filtered = await m17.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('the list filters by the tag', filtered === 1, 'rows ' + filtered);
      await m17.ev(
        `(() => { const i = document.getElementById('run-q'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(200);
    } finally {
      m17.close();
    }
  }
}
