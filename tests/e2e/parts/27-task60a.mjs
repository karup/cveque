// Part 27: task 60, 60-1 and 60-2: a CVE to check by hand keeps its priority, on the environment page and on the headline of one system.
// estimate: 20 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // --- task 60: a CVE to check by hand keeps its priority ---------------
  // 60-1: two systems on the mock data. microsoft:windows_server_2008 at
  // 6.1.7601 has every CVE a maybe (4 of them update doubts, 3 attacked)
  // and google:chrome at 118.0.5993.88 has 8 affected (4 KEV) with 7
  // platform maybes (5 of them KEV). The page must show the real priority
  // of the hand rows, never call them gone, and never be quiet when they
  // are attacked.
  const seed60 = async (pg, systems) => {
    await pg.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `localStorage.setItem('cveque-environment', JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: ${JSON.stringify(systems)},
      }))`,
    });
    await pg.send('Page.reload');
  };
  const draw60 = [
    { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['win2008', 'chrome'] },
    { id: 'win2008', kind: 'box', name: 'Windows Server 2008', version: '6.1.7601', products: ['microsoft:windows_server_2008'], uses: [] },
    { id: 'chrome', kind: 'box', name: 'Chrome', version: '118.0.5993.88', products: ['google:chrome'], uses: [] },
  ];
  const draw60b = [
    { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['win2008'] },
    { id: 'win2008', kind: 'box', name: 'Windows Server 2008', version: '6.1.7601', products: ['microsoft:windows_server_2008'], uses: [] },
  ];

  {
    const env60 = await open(servers.main + '/?debug&theme=light#environment', { w: 1440, h: 1000 });
    try {
      await seed60(env60, draw60);
      await waitFor(env60, `document.querySelectorAll('.tile').length > 1 && document.querySelectorAll('#fix-list .fix-cve').length > 0`, 15000);
      await sleep(600);
      const page60 = await env60.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        headlineRed: (document.querySelector('#env-title .h-answer') || {}).textContent || '',
        line: document.getElementById('env-effect-text').textContent,
        counters: [...document.querySelectorAll('.counter')].map((b) => ({
          key: b.dataset.focusKey,
          text: b.textContent,
          label: b.getAttribute('aria-label'),
        })),
        tiles: [...document.querySelectorAll('.tile')].map((t) => ({
          id: t.dataset.id,
          hand1x: t.classList.contains('hand1x'),
          label: t.getAttribute('aria-label'),
        })),
        handRows: [...document.querySelectorAll('.fix-hand .fix-cve')].map((r) => r.textContent),
        handMore: (document.querySelector('.fix-hand .fix-more') || {}).textContent || '',
        sum: window.__cpv ? { p1plus: window.__cpv.store.state.summary.p1plus, hand: window.__cpv.store.state.summary.hand } : null,
      }))()`);
      // the certain P1+ still leads the headline
      check('the certain P1+ leads the headline', /^Fix \d/.test(page60.headline), page60.headline);
      check(
        'the line counts the CVEs and names the attacked ones to check',
        page60.line === '8 CVEs in your systems. 4 are due within 3 days by CISA’s rule. 9 attacked ones need a check by hand.',
        page60.line
      );
      check(
        'the store counts the hand by priority and the systems',
        !!page60.sum && page60.sum.p1plus === 4 && page60.sum.hand.p1plus === 9 && page60.sum.hand.systems === 2,
        JSON.stringify(page60.sum)
      );
      // the counters: the hand chip with the P1+ sign and its name
      const handChip = page60.counters.find((c) => c.key === 'filter-hand');
      check(
        'the check-by-hand chip counts them and the attacked behind a P1+ sign',
        !!handChip && handChip.text.includes('12') && handChip.text.includes('check by hand') && handChip.text.includes('9'),
        JSON.stringify(handChip)
      );
      check(
        'the chip has a name for the screen reader',
        !!handChip && handChip.label === '12 to check by hand, 9 of them attacked',
        handChip ? String(handChip.label) : 'no chip'
      );
      // the tiles carry the "?" in the P1+ colour and the true name
      const win60 = page60.tiles.find((t) => t.id === 'win2008');
      const chrome60 = page60.tiles.find((t) => t.id === 'chrome');
      check(
        'a tile with a P1+ to check carries the "?" badge in the P1+ colour',
        !!win60 && win60.hand1x === true && !!chrome60 && chrome60.hand1x === true,
        JSON.stringify(page60.tiles)
      );
      check(
        'the tile names the attacked CVEs to check by hand',
        !!win60 && /4 attacked CVEs to check by hand/.test(win60.label || ''),
        win60 ? win60.label : 'no tile'
      );
      // the hand list: the rows with the real priority, the system name and
      // the words of the reasons, ten at a time
      check('the hand list shows ten rows first', page60.handRows.length === 10, 'rows ' + page60.handRows.length);
      check('the hand list shows ten rows and then "Show 2 more"', page60.handMore === 'Show 2 more', page60.handMore);
      const updateRow = page60.handRows.find((t) => t.includes('CVE-2019-0708'));
      check(
        'the update reason says the exact update or patch level',
        !!updateRow && updateRow.includes('Depends on the exact update or patch level') && updateRow.includes('Windows Server 2008') && updateRow.includes('P1+'),
        String(updateRow)
      );
      check(
        'no hand row says "A later update may fix it"',
        !page60.handRows.some((t) => t.includes('A later update may fix it')),
        ''
      );
      // the environment export keeps its columns and carries the hand rows
      const csv60 = await env60.ev(`(() => {
        const d = window.__cpvExport.data();
        const lines = d.csv.split('\\r\\n').filter(Boolean);
        const header = lines[0].split(',');
        return { count: d.count, rows: lines.length - 1, hasCertain: header.includes('Certain'), hand: lines.filter((l) => l.includes('CVE-2019-0708')).length };
      })()`);
      check(
        'the environment CSV keeps its columns and carries the hand rows',
        csv60.hasCertain && csv60.count === csv60.rows && csv60.hand === 1,
        JSON.stringify(csv60)
      );
      await env60.ev(`document.querySelector('[data-focus-key="more-hand"]').click()`);
      await sleep(400);
      const handAfter = await env60.ev(`document.querySelectorAll('.fix-hand .fix-cve').length`);
      check('the hand list opens with "Show 2 more"', handAfter === 12, 'rows ' + handAfter);
    } finally {
      env60.close();
    }
  }

  {
    // 60-2: a system whose CVEs are all maybes with an attacked one among
    // them: the headline is the ones to check by hand, in the colour the
    // "Fix ..." part has, and the line says the attacked ones.
    const env60b = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await seed60(env60b, draw60b);
      await waitFor(env60b, `document.querySelectorAll('.fix-hand .fix-cve').length > 0`, 15000);
      await sleep(600);
      const head60b = await env60b.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        red: (document.querySelector('#env-title .h-answer') || {}).textContent || '',
        line: document.getElementById('env-effect-text').textContent,
        chip: [...document.querySelectorAll('.counter')].map((b) => ({ text: b.textContent, label: b.getAttribute('aria-label') })).find((c) => (c.text || '').includes('check by hand')),
      }))()`);
      check(
        'the headline is the P1+ to check by hand',
        head60b.headline === 'Check 4 attacked CVEs by hand',
        head60b.headline
      );
      check('the headline carries the colour of the "Fix ..." part', head60b.red === 'Check 4 attacked CVEs by hand', head60b.red);
      check(
        'the line says the CVEs to check and the attacked among them',
        head60b.line === '5 CVEs to check. 4 of them are attacked.',
        head60b.line
      );
      check(
        'the hand chip counts them with the attacked behind',
        !!head60b.chip && head60b.chip.text.includes('5') && head60b.chip.text.includes('4') && head60b.chip.label === '5 to check by hand, 4 of them attacked',
        JSON.stringify(head60b.chip)
      );
    } finally {
      env60b.close();
    }
  }
}
