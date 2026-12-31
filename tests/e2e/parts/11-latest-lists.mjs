// Part 11: the first page lists E14 and the layouts beside them: the period words, the legend signs, the picture list, the Dependencies list and the layout without a start.
// estimate: 20 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E14: the findings of the real data: the words of the period and the
    // old rows, the signs of the legend, the picture list, the starting
    // drawings, the icon on the phone, the padding of the foot button
    const w14 = await open(servers.main + '/?theme=light');
    try {
      await waitFor(w14, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const lede = await w14.ev(`document.getElementById('latest-lede').textContent`);
      check(
        'the line under the headline names the period',
        /^Updated \d+ [A-Z][a-z]+( \d{4})?\. /.test(lede) && lede.includes('since 15 Dec') && lede.includes('Attacked ones first'),
        lede
      );
      const oldDo = await w14.ev(
        `(() => { const r = [...document.querySelectorAll('#latest-rows .lt-row')].find((x) => x.dataset.cve === 'CVE-2022-0342'); return r ? r.querySelector('.lt-do').textContent : ''; })()`
      );
      check(
        'an old CVE that CISA listed inside the period says so, beside what attackers can do',
        oldDo.includes('attacked since 16 Dec') && oldDo.includes('Attackers can'),
        oldDo
      );
    } finally {
      w14.close();
    }
  }

  {
    // the signs of the legend under a layout, the picture list and the foot
    const s14 = await open(servers.main + '/?theme=light#latest/saas/year', { w: 1440, h: 1000 });
    try {
      await waitFor(s14, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      await sleep(300);
      const signs = await s14.ev(
        `(() => {
        const page = getComputedStyle(document.body).backgroundColor;
        return [...document.querySelectorAll('#latest-layout .layout-foot .lg i')].map((i) => {
          const r = i.getBoundingClientRect();
          return { w: Math.round(r.width), h: Math.round(r.height), bg: getComputedStyle(i).backgroundColor, page };
        });
      })()`
      );
      check(
        'the signs of the legend have their place and their colour',
        signs.length === 2 && signs.every((s) => s.w >= 6 && s.h >= 6 && s.bg !== s.page),
        JSON.stringify(signs)
      );
      const pic = await s14.ev(
        `(() => ({
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        all: document.getElementById('latest-all').textContent,
        allHidden: document.getElementById('latest-all').hidden,
        rows: document.querySelectorAll('#latest-rows .lt-row').length,
        rest: [...document.querySelectorAll('#latest-rows button')].map((b) => b.textContent),
      }))()`
      );
      check(
        'the list beside the layout names the picture and the rest',
        pic.title === 'Fix first' &&
          pic.count.includes(' of ') &&
          !pic.allHidden &&
          parseInt(pic.all.slice('Show all '.length), 10) > parseInt(pic.count, 10),
        JSON.stringify(pic)
      );
      check(
        'the picture list paginates like the others',
        pic.rows === 8 && pic.rest.some((t) => /^Show all \d/.test(t)),
        JSON.stringify(pic)
      );
      const footBtn = await s14.ev(
        `(() => { const b = document.querySelector('#latest-layout .layout-foot button'); if (!b) return null; const cs = getComputedStyle(b); return { padL: cs.paddingLeft, padR: cs.paddingRight, w: b.offsetWidth, sw: b.scrollWidth }; })()`
      );
      check(
        'the foot button has its padding on both sides',
        !!footBtn && footBtn.padL === footBtn.padR && footBtn.w >= footBtn.sw,
        JSON.stringify(footBtn)
      );
      await s14.ev(`document.getElementById('latest-all').click()`);
      await waitFor(s14, `location.hash === '#latest/rank/year'`);
      check(
        'Show all leads to the ranked view',
        (await s14.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first'
      );
    } finally {
      s14.close();
    }
  }

  {
    // the Dependencies list holds every library, and the flow counts in words
    const d14 = await open(servers.main + '/?theme=light#latest/deps/year', { w: 1440, h: 1000 });
    try {
      await waitFor(d14, `document.querySelectorAll('#latest-layout .lt-fi').length > 0`);
      await sleep(300);
      const dep = await d14.ev(
        `(() => ({
        title: document.getElementById('latest-list-title').textContent,
        count: document.getElementById('latest-count').textContent,
        rows: document.querySelectorAll('#latest-rows .lt-row').length,
        foot: document.querySelector('#latest-layout .layout-foot').textContent,
        fp: document.querySelector('#latest-layout .lt-fp') ? document.querySelector('#latest-layout .lt-fp').title : '',
      }))()`
      );
      check(
        'the Dependencies list holds every library',
        dep.title === 'Fix first' && dep.rows === 8 && parseInt(dep.count, 10) >= 8,
        JSON.stringify({ t: dep.title, c: dep.count, r: dep.rows })
      );
      check(
        'the Dependencies foot counts without a hidden sentence',
        dep.foot.includes('are in libraries') && !dep.foot.includes('cannot place'),
        dep.foot.slice(0, 60)
      );
      check('a package carries its whole name for the hover', dep.fp.length > 0, dep.fp);
    } finally {
      d14.close();
    }
  }

  {
    // the old "#latest/way/..." opens Levels now (the "Way in" tab is gone);
    // the first page is not a layout that joins the environment, so it has no
    // layout foot and no run button
    const o14 = await open(servers.main + '/?theme=light#latest/way/year', { w: 1440, h: 1000 });
    try {
      await waitFor(o14, `!document.getElementById('latest-levels').hidden`);
      await sleep(200);
      check(
        'the old Way in address opens Levels, which has no run button',
        (await o14.ev(`location.hash`)) === '#latest/way/year' &&
          (await o14.ev(`document.querySelectorAll('#latest-layout .layout-foot').length`)) === 0 &&
          (await o14.ev(`document.querySelectorAll('#latest-layout .layout-foot button').length`)) === 0
      );
    } finally {
      o14.close();
    }
  }
}
