// Part 10: the first page at the sizes and in the failed states: the ranked year, the fit at 1440x900, the phones at 390 and 360, the API down and no snapshot, and the saved urgent number.
// estimate: 28 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // task 70: the label is proven on the year, where P1 rows can carry it. The
    // ranked week above holds P1+ only, and its one exploit is a P1+, so the
    // label stands on no week row; the year holds P1 too. The year opens on its
    // own page so the week checks above keep their hash and Back. The year holds
    // 538 rows: the first 379 are P1+ (attacked), the rest P1. Its one P1+
    // exploit (CVE-2026-109618, first) carries no label, the attacked word
    // stands alone; its one P1 exploit (CVE-2026-43284) carries the label; no
    // attacked row carries it, and no other row does.
    const yrPage = await open(servers.main + '/#latest/rank/year', { w: 1440, h: 900 });
    try {
      const yrUp = await waitFor(yrPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
      const yrHead = await yrPage.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const first = rows[0] || null;
        return {
          shown: rows.length,
          first: first ? first.dataset.cve : null,
          firstP1x: first ? !!first.querySelector('.lt-tag-p1x') : null,
          firstTag: first ? !!first.querySelector('.tag-exploit') : null,
          allP1x: rows.every((r) => !!r.querySelector('.lt-tag-p1x')),
          showAll: [...document.querySelectorAll('#latest-rows button')].some((b) => /Show all 538/.test(b.textContent)),
        };
      })()`);
      check(
        'the ranked year opens on the year, its first P1+ exploit row carries no label',
        yrUp && yrHead.shown === 8 && yrHead.first === 'CVE-2026-109618' && yrHead.firstP1x && !yrHead.firstTag && yrHead.allP1x && yrHead.showAll,
        JSON.stringify(yrHead)
      );
      await yrPage.ev(`(() => { const b = [...document.querySelectorAll('#latest-rows button')].find((b) => /Show all 538/.test(b.textContent)); if (b) b.click(); })()`);
      const yrAll = await waitFor(yrPage, `document.querySelectorAll('#latest-rows .lt-row').length === 538`, 15000);
      const yrTags = await yrPage.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const p1 = rows.find((r) => r.dataset.cve === 'CVE-2026-43284');
        return {
          n: rows.length,
          p1Tagged: p1 ? !!p1.querySelector('.tag-exploit') : null,
          attackedTagged: rows.some((r) => !!r.querySelector('.lt-tag-p1x') && !!r.querySelector('.tag-exploit')),
          taggedTotal: rows.filter((r) => !!r.querySelector('.tag-exploit')).length,
        };
      })()`);
      check(
        'the ranked year labels its P1 exploit row and no attacked row',
        yrAll && yrTags.n === 538 && yrTags.p1Tagged === true && !yrTags.attackedTagged && yrTags.taggedTotal === 1,
        JSON.stringify(yrTags)
      );
    } finally {
      yrPage.close();
    }
  }

  {
    // the first page at 1440x900: headline, field, picture and eight rows
    // visible without scrolling
    const fit1440 = await open(servers.main + '/', { w: 1440, h: 900 });
    try {
      await waitFor(fit1440, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const lpGeom = await fit1440.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        const last = rows[7] ? rows[7].getBoundingClientRect() : null;
        const plot = document.querySelector('.latest-plot-box').getBoundingClientRect();
        const form = document.querySelector('.latest-form').getBoundingClientRect();
        const head = document.getElementById('latest-h1').getBoundingClientRect();
        return {
          head: Math.round(head.bottom),
          form: Math.round(form.bottom),
          plot: Math.round(plot.bottom),
          rows: last ? Math.round(last.bottom) : 0,
        };
      })()`);
      check(
        'at 1440x900 the headline, field, picture and eight rows fit without scrolling',
        lpGeom.head <= 900 && lpGeom.form <= 900 && lpGeom.plot <= 900 && lpGeom.rows <= 900,
        JSON.stringify(lpGeom)
      );
    } finally {
      fit1440.close();
    }
  }

  {
    // the phone, 390 and 360: no sideways scroll, targets at 40 px
    for (const width of [390, 360]) {
      const ph = await open(servers.main + '/?theme=light', { w: width, h: 844 });
      try {
        await waitFor(ph, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        const lpGeo = await ph.ev(`(() => ({
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
          nav: [...document.querySelectorAll('.viewnav a')].map((a) => Math.round(a.getBoundingClientRect().height)),
          submit: Math.round(document.querySelector('.latest-form button').getBoundingClientRect().height),
        }))()`);
        check('the first page has no sideways scroll at ' + width, lpGeo.scrollX <= 0, String(lpGeo.scrollX));
        check('the targets are 40 px at ' + width, lpGeo.nav.every((h) => h >= 40) && lpGeo.submit >= 40, JSON.stringify(lpGeo));
      } finally {
        ph.close();
      }
    }
  }

  {
    // API down and no snapshot: the question stays, the Retry is there, and
    // the field works at once
    for (const [url, name] of [
      [servers.error + '/', 'error'],
      [servers.noData + '/', 'no_data'],
    ]) {
      const badPage = await open(url);
      try {
        await sleep(700);
        check(
          'the first page keeps the question when the ' + name + ' answer fails',
          (await badPage.ev(`document.getElementById('latest-h1').textContent`)) === 'Which CVEs should you fix first?' &&
            (await badPage.ev(`document.getElementById('banner').hidden`)) === false &&
            (await badPage.ev(`document.getElementById('banner-retry').hidden`)) === false,
          await badPage.ev(`document.getElementById('banner-text').textContent`)
        );
        check(
          'the field works at once on the ' + name + ' answer',
          (await badPage.ev(`(() => { const q = document.getElementById('latest-q'); return !!q && !q.disabled; })()`)) === true
        );
      } finally {
        badPage.close();
      }
    }
  }

  {
    // a saved environment shows its urgent number on the header link
    const savedPage = await open(servers.main + '/#environment');
    try {
      await waitFor(savedPage, `!document.getElementById('env-empty').hidden`);
      await savedPage.ev(`document.getElementById('empty-example').click()`);
      const savedCounted = await waitFor(savedPage, `!document.getElementById('nav-env-count').hidden`);
      check(
        'the header link shows the urgent number of a saved environment',
        savedCounted,
        await savedPage.ev(`document.getElementById('nav-env-count').textContent`)
      );
    } finally {
      savedPage.close();
    }
  }
}
