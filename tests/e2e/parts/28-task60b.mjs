// Part 28: task 60, 60-5 to 60-7: the compare draws the CVEs to check too, hollow, and the phone holds with the hand parts.
// estimate: 22 seconds (the runner runs the longest parts first)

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
    // 60-5: the compare draws the CVEs to check too, hollow, with "check by
    // hand" in the text, and the key holds one more entry.
    const c60 = await open(servers.main + '/?theme=light#compare', { w: 1440, h: 1000 });
    try {
      await seed60(c60, draw60);
      await waitFor(c60, `document.querySelectorAll('.cmp-row').length > 0`, 15000);
      await sleep(600);
      const c60state = await c60.ev(`(() => ({
        headline: document.getElementById('cmp-h1').textContent,
        key: [...document.querySelectorAll('.cmp-key-item')].map((k) => k.textContent),
        handText: [...document.querySelectorAll('.cmp-row-what')].filter((n) => /Check by hand/.test(n.textContent)).length,
        handRows: [...document.querySelectorAll('.cmp-row')].filter((r) => /Check by hand/.test(r.textContent)).length,
      }))()`);
      check(
        'the compare headline counts the certain ones',
        c60state.headline === '5 to fix first: attacked, or severe and likely.',
        c60state.headline
      );
      check('the key has one more entry, "check by hand"', c60state.key.includes('check by hand'), JSON.stringify(c60state.key));
      check(
        'the rows to check are in the list with "check by hand" in their text',
        c60state.handRows === 12 && c60state.handText === 12,
        'rows ' + c60state.handRows + ' text ' + c60state.handText
      );
    } finally {
      c60.close();
    }
  }

  {
    // 60-6: the compare with nothing certain at all names the hand rows.
    const c60b = await open(servers.main + '/?theme=light#compare', { w: 1440, h: 1000 });
    try {
      await seed60(c60b, draw60b);
      await waitFor(c60b, `document.querySelectorAll('.cmp-row').length > 0`, 15000);
      await sleep(600);
      const head60c = await c60b.ev(`document.getElementById('cmp-h1').textContent`);
      check('with nothing certain the hand rows are the story', head60c === '5 to check by hand first.', head60c);
    } finally {
      c60b.close();
    }
  }

  {
    // 60-7: the phone holds with the hand parts: no sideways scroll.
    const ph60 = await open(servers.main + '/?theme=light#environment', { w: 390, h: 844 });
    try {
      await seed60(ph60, draw60b);
      await waitFor(ph60, `document.querySelectorAll('.fix-hand .fix-cve').length > 0`, 15000);
      await sleep(500);
      const wide60 = await ph60.ev(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
      check('the phone has no sideways scroll with the hand list', wide60 <= 1, 'overflow ' + wide60 + 'px');
    } finally {
      ph60.close();
    }
  }
}
