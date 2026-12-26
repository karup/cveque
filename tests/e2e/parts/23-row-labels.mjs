// Part 23: the CVEs of the environment by name, and the labels in the three row places of the environment.
// estimate: 22 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // The CVEs of the environment by name: the world's while it is empty, the
    // own ones beside the drawing, each opening to what it is; the empty
    // drawing; and a click on the empty part that lets the selection go.
    const n67 = await open(servers.main + '/?theme=light&debug#environment', { w: 1440, h: 900 });
    try {
      await waitFor(n67, `document.querySelectorAll('#env-world-rows .lt-row').length > 0`, 9000);
      const w67 = await n67.ev(`(() => ({ n: document.querySelectorAll('#env-world-rows .lt-row').length, count: document.getElementById('env-world-count').textContent, ranks: [...document.querySelectorAll('#env-world-rows .lt-rank')].map((r) => r.textContent).join(), over: document.documentElement.scrollWidth - window.innerWidth }))()`);
      check('the environment without systems shows the CVEs of the world, numbered', w67.n === 6 && w67.count === '37' && w67.ranks === '1,2,3,4,5,6' && w67.over <= 0, JSON.stringify(w67));
      await n67.ev(`document.getElementById('empty-blank').click()`);
      await waitFor(n67, `document.querySelectorAll('.map-first-row').length > 0`);
      const b67 = await n67.ev(`(() => ({ tiles: document.querySelectorAll('#map-area .tile').length, title: document.getElementById('env-title').textContent, first: document.getElementById('map-first-title').textContent, zero: document.getElementById('env-effect').textContent.includes('0 CVE') }))()`);
      check('an empty drawing holds the internet alone and the CVEs of the world', b67.tiles === 1 && b67.title === 'Add what you run.' && b67.first === 'Worldwide this week' && !b67.zero, JSON.stringify(b67));
      await n67.ev(`document.querySelector('[data-env-action="again"]').click()`);
      await n67.ev(`document.getElementById('env-again-yes').click()`);
      await waitFor(n67, `!document.getElementById('env-empty').hidden`);
      check('Start again leads back to the question', true);
      await n67.ev(`document.getElementById('empty-example').click()`);
      // the counts of the systems come after the systems: wait for the headline that names them
      await waitFor(n67, `!!document.querySelector('#env-title .h-answer')`, 15000);
      await waitFor(n67, `document.querySelectorAll('.map-first-row').length > 10`, 9000);
      await sleep(600);
      const f67 = await n67.ev(`(() => {
        const head = document.getElementById('env-title').textContent.match(/\\d+/g).map(Number);
        const sum = window.__cpv.store.state.summary;
        return {
          count: Number(document.querySelector('#map-first .latest-count').textContent),
          headline: head.reduce((a, b) => a + b, 0),
          once: sum.p1plus + sum.p1,
        };
      })()`);
      check(
        'the headline counts the CVEs once and the list beside the drawing keeps the rows',
        f67.count > 0 && f67.headline === f67.once && f67.count >= f67.once,
        JSON.stringify(f67)
      );
      await n67.ev(`document.querySelector('.map-first-row').click()`);
      const open67 = await waitFor(n67, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && w.textContent.length > 40 && !w.textContent.startsWith('Loading'); })()`);
      const a67 = await n67.ev(`(() => { const a = document.getElementById('cve-panel'); const f = a.querySelector('.cp-foot').getBoundingClientRect(); return { text: a.textContent, foot: f.height, nvd: a.querySelector('.cp-foot a').href }; })()`);
      check('a CVE beside the drawing opens to what it is, why and what to do', open67 && a67.foot > 40 && /Why here:/.test(a67.text) && /What to do:/.test(a67.text) && a67.nvd.startsWith('https://nvd.nist.gov/vuln/detail/CVE-'), a67.text.slice(0, 90));
      await n67.ev(`document.querySelector('.cp-foot button').click()`);
      await sleep(500);
      check('its button opens the system', (await n67.ev(`!document.getElementById('map-card').hidden && document.getElementById('map-first').hidden`)) === true);
      await n67.ev(`document.querySelector('#map-card .map-first-row').click()`);
      const card67 = await waitFor(n67, `(() => { const w = document.querySelector('#cve-panel .cp-what'); return document.getElementById('cve-panel').open && !!w && !w.textContent.startsWith('Loading'); })()`);
      check('a CVE on the card opens to what it is', card67);
      await n67.key('Escape');
      await sleep(300);
      check('Esc shuts the panel and leaves the card behind it', (await n67.ev(`!document.getElementById('cve-panel').open && !document.getElementById('map-card').hidden`)) === true);
      // the pointer on the empty part of the drawing, clear of every tile
      const spot = await n67.ev(`(() => { const a = document.getElementById('map-area').getBoundingClientRect(); for (let y = a.top + 20; y < a.bottom - 120; y += 15) for (let x = a.left + 20; x < a.right - 340; x += 15) { const e = document.elementFromPoint(x, y); if (e && !e.closest('button')) return { x, y }; } return null; })()`);
      await n67.mouse('mousePressed', spot.x, spot.y);
      await n67.mouse('mouseReleased', spot.x, spot.y);
      await sleep(400);
      check('a click on the empty part lets the selection go', (await n67.ev(`document.getElementById('map-card').hidden && !document.getElementById('map-first').hidden`)) === true);
      await n67.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await sleep(300);
      const p67 = await n67.ev(`({ title: document.getElementById('map-first-title').textContent, count: document.querySelector('#map-first .latest-count').textContent, chip: document.querySelector('.counter[aria-pressed=true] .counter-n').textContent, once: String(window.__cpv.store.state.summary.p2) })`);
      check(
        'a pressed counter counts the CVEs once and its list keeps the rows',
        p67.title === 'P2' && p67.chip.replace(/,/g, '') === p67.once && Number(p67.count.replace(/,/g, '')) >= Number(p67.once),
        JSON.stringify(p67)
      );
    } finally {
      n67.close();
    }
  }

  {
    // the environment's three row places carry the label, over the
    // example: the list beside the drawing, the card's CVE rows and the Lists
    // form. The Confluence P2 (CVE-2023-22522) carries it; an attacked row
    // carries none, the attacked word stands alone.
    const x69 = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(x69, `!document.getElementById('env-empty').hidden`);
      await x69.ev(`document.getElementById('empty-example').click()`);
      await waitFor(x69, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      // the counts of the systems come after the systems: wait for the headline that names them
      await waitFor(x69, `!!document.querySelector('#env-title .h-answer')`, 15000);
      await sleep(600); // the lookups land
      const rowSeen = (sel, cve) =>
        x69.ev(`[...document.querySelectorAll(${JSON.stringify(sel)})].some((r) => /${cve}/.test(r.textContent))`);
      const expandUntil = async (sel, cve, moreSel, rounds) => {
        for (let i = 0; i < rounds; i++) {
          if (await rowSeen(sel, cve)) return true;
          await x69.ev(`(() => { const b = document.querySelector(${JSON.stringify(moreSel)}); if (b) b.click(); })()`);
          await sleep(250);
        }
        return rowSeen(sel, cve);
      };

      // 1. the list beside the drawing: it holds the urgent CVEs while there
      // are any. The example carries a linux system, so the year's P1 exploit
      // (CVE-2026-43284, Linux Kernel) stands here and carries the
      // label; the attacked (P1+) rows carry none. The P2 counter brings the
      // Confluence P2 with its label
      await waitFor(x69, `document.querySelectorAll('.map-first-row').length > 0`, 9000);
      const urgent69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('.map-first-row')];
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        const tagged = rows.filter((r) => !!r.querySelector('.tag-exploit'));
        return {
          n: rows.length,
          taggedN: tagged.length,
          linuxP1: tagged.some((r) => r.textContent.includes('CVE-2026-43284')),
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the urgent list beside the drawing labels the Linux P1 exploit and no attacked row',
        urgent69.n > 0 && urgent69.taggedN === 1 && urgent69.linuxP1 && urgent69.attackedN > 0 && !urgent69.attackedTagged,
        JSON.stringify(urgent69)
      );
      await x69.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await waitFor(x69, `(document.getElementById('map-first-title') || { textContent: '' }).textContent === 'P2'`, 6000);
      await x69.ev(`(() => { const b = document.querySelector('#map-first [data-focus-key="more-first"]'); if (b) b.click(); })()`);
      await sleep(250);
      const p2Up = await waitFor(x69, `[...document.querySelectorAll('.map-first-row')].some((r) => /CVE-2023-22522/.test(r.textContent))`, 15000);
      const map69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('.map-first-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        return { hit: !!hit, tagged: hit ? !!hit.querySelector('.tag-exploit') : null };
      })()`);
      check(
        'the P2 list beside the drawing labels the Confluence P2',
        p2Up && map69.hit && map69.tagged,
        JSON.stringify(map69)
      );
      // let the filter go again: the steps below read the whole lists
      await x69.ev(`[...document.querySelectorAll('.counter')].find((b) => /P2/.test(b.textContent)).click()`);
      await sleep(300);

      // 2. the card's CVE rows: the Confluence tile opens the card
      await x69.ev(`document.querySelector('.tile[data-id="t3"]').click()`);
      await waitFor(x69, `!document.getElementById('map-card').hidden`, 6000);
      const cardUp = await expandUntil('#map-card .map-first-row', 'CVE-2023-22522', '#map-card [data-focus-key="more-own-t3"]', 3);
      const card69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('#map-card .map-first-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        const attacked = rows.filter((r) => { const h = r.querySelector('.visually-hidden'); return h && h.textContent === 'P1+'; });
        return {
          hit: !!hit,
          tagged: hit ? !!hit.querySelector('.tag-exploit') : null,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the card CVE rows label the Confluence P2 and no attacked row',
        cardUp && card69.hit && card69.tagged && !card69.attackedTagged,
        JSON.stringify(card69)
      );

      // 3. the Lists form
      await x69.ev(`document.getElementById('form-lists').click()`);
      await waitFor(x69, `document.querySelectorAll('#fix-list .fix-group').length > 0`, 9000);
      let listsUp = await rowSeen('#fix-list .fix-cve-row', 'CVE-2023-22522');
      for (let i = 0; i < 8 && !listsUp; i++) {
        await x69.ev(`(() => {
          const moreGroups = document.querySelector('#fix-list [data-focus-key="more-groups"]');
          if (moreGroups) { moreGroups.click(); return; }
          const group = [...document.querySelectorAll('#fix-list .fix-group')].find((s) => /Confluence/.test((s.querySelector('.fix-head-name') || { textContent: '' }).textContent));
          const more = group && group.querySelector('.fix-more');
          if (more) more.click();
        })()`);
        await sleep(250);
        listsUp = await rowSeen('#fix-list .fix-cve-row', 'CVE-2023-22522');
      }
      const lists69 = await x69.ev(`(() => {
        const rows = [...document.querySelectorAll('#fix-list .fix-cve-row')];
        const hit = rows.find((r) => /CVE-2023-22522/.test(r.textContent));
        const attacked = rows.filter((r) => { const p = r.querySelector('.fix-cve-pr'); return p && p.textContent === 'P1+'; });
        return {
          hit: !!hit,
          tagged: hit ? !!hit.querySelector('.tag-exploit') : null,
          attackedN: attacked.length,
          attackedTagged: attacked.some((r) => !!r.querySelector('.tag-exploit')),
        };
      })()`);
      check(
        'the Lists form labels the Confluence P2 and no attacked row',
        listsUp && lists69.hit && lists69.tagged && lists69.attackedN > 0 && !lists69.attackedTagged,
        JSON.stringify(lists69)
      );
    } finally {
      x69.close();
    }
  }
}
