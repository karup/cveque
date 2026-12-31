// Part 13: the question over a saved drawing, the phone header icon, and the logo at the same x in every view.
// estimate: 18 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // the question when the environment already holds a drawing
    const a14 = await open(servers.main + '/?theme=light', { w: 1440, h: 1000 });
    try {
      await a14.ev(`window.location.hash = '#environment'`);
      await waitFor(a14, `!document.getElementById('env-empty').hidden`);
      await a14.ev(`document.getElementById('empty-example').click()`);
      await waitFor(a14, `document.querySelectorAll('#run-list .sys').length > 0`);
      await a14.ev(`window.location.hash = '#latest/saas/year'`);
      await waitFor(a14, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await a14.ev(
        `[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`
      );
      await waitFor(a14, `!!document.querySelector('.layout-ask')`);
      const askButtons = await a14.ev(`[...document.querySelectorAll('.layout-ask button')].map((b) => b.textContent)`);
      check(
        'a saved drawing is asked for first',
        askButtons.join('|') === 'Add to mine|Replace|Cancel',
        askButtons.join('|')
      );
      await a14.ev(`[...document.querySelectorAll('.layout-ask button')].find((b) => b.textContent === 'Cancel').click()`);
      await waitFor(a14, `!document.querySelector('.layout-ask')`);
      check('Cancel leaves the drawing be', (await a14.ev(`document.body.dataset.view`)) === 'latest');
      await a14.ev(
        `[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`
      );
      await waitFor(a14, `!!document.querySelector('.layout-ask')`);
      await a14.ev(`[...document.querySelectorAll('.layout-ask button')].find((b) => b.textContent === 'Replace').click()`);
      await waitFor(a14, `document.body.dataset.view === 'environment'`);
      const replaced = await waitFor(
        a14,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => r.textContent.includes('Web filter (WAF)') && r.textContent.includes('Load balancer'))`
      );
      check('Replace sets the drawing of the layout', replaced);
      await a14.ev(`document.getElementById('env-undo').click()`);
      await sleep(400);
      const undone = await waitFor(
        a14,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => /Jenkins/.test(r.textContent))`
      );
      check('Replace can be undone', undone);
    } finally {
      a14.close();
    }
  }

  {
    // the phone header carries the name with the sign in it, once, and no saved theme
    const p14 = await open(servers.main + '/', { w: 390, h: 844 });
    try {
      await waitFor(p14, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const brand = await p14.ev(
        `(() => {
        const vis = (sel) => Math.round(document.querySelector(sel).getBoundingClientRect().width);
        return {
          light: vis('.brand-icon-light'),
          dark: vis('.brand-icon-dark'),
          logo: vis('.brand-logo-light') + vis('.brand-logo-dark'),
          shown: [...document.querySelectorAll('.brand img')].filter((i) => i.getBoundingClientRect().width > 0).map((i) => i.alt).join('+'),
        };
      })()`
      );
      check(
        'the phone header carries the name once and not the sign beside it',
        brand.logo > 90 && brand.light + brand.dark === 0 && brand.shown === 'CVEQue',
        JSON.stringify(brand)
      );
    } finally {
      p14.close();
    }
  }

  {
    // E13b: the logo sits at the same x in every view, at 390 and at 1440
    // (point 4). The header padding is shared, so the brand never moves when
    // the view changes.
    const brandPage = await open(servers.main + '/?theme=light');
    try {
      await waitFor(brandPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const views = ['latest', 'environment', 'compare', 'list'];
      for (const [w, h] of [[390, 844], [1440, 900]]) {
        await brandPage.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
        await sleep(250);
        const xs = [];
        for (const v of views) {
          await brandPage.ev(`window.location.hash = '#${v}'`);
          await sleep(350);
          const x = await brandPage.ev(`Math.round(document.querySelector('.brand').getBoundingClientRect().left)`);
          xs.push({ view: v, x });
        }
        const allSame = xs.every((p) => p.x === xs[0].x);
        check(
          'the logo sits at the same x in all views at ' + w + 'px',
          allSame,
          xs.map((p) => p.view + '=' + p.x).join(' ')
        );
      }
    } finally {
      brandPage.close();
    }
  }
}
