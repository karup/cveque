// Part 12: the views of the page E13 and the layout on the phone: the tabs, the tiers of places, the Dependencies flow, "I run something like this", and the tappable places.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E13: the views of the page: the tabs, the tiers of places, the
    // Dependencies flow, and "I run something like this"
    const lvp = await open(servers.main + '/');
    try {
      await waitFor(lvp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      // the layouts arrive with the environment answer; the tabs wait for them
      await waitFor(
        lvp,
        `[...document.querySelectorAll('#latest-lens button')].some((b) => b.textContent === 'SaaS')`
      );
      const tabTexts = await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].map((b) => b.textContent)`);
      // Levels is the first page and the default, Ranked the dot chart, then
      // the answer's layouts and the Dependencies view, in the order above;
      // the old "Way in" is gone (Levels says the same and more)
      check(
        'the tabs come in order from the layouts',
        tabTexts.join('|') === 'Levels|Ranked|SaaS|App|Dependencies|Company',
        tabTexts.join('|')
      );
      const rankFirst = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      check('the ranked view starts on a row with its priority', rankFirst.length > 0, rankFirst);
      // the SaaS tab: the hash carries no period until one is chosen, the view
      // opens on the year, and the tiers replace the plot
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'SaaS').click()`);
      await waitFor(lvp, `location.hash === '#latest/saas'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      // the year answer lands a moment after the click
      await waitFor(lvp, `document.getElementById('latest-when') && document.getElementById('latest-when').value === 'year'`);
      check(
        'the SaaS view starts on the year and shows the tiers',
        (await lvp.ev(`document.getElementById('latest-when').value`)) === 'year' &&
          (await lvp.ev(`document.querySelector('.latest-plot').hidden`)) === true &&
          (await lvp.ev(`document.querySelectorAll('#latest-layout .lt-place').length`)) === 12 &&
          (await lvp.ev(`document.querySelector('#latest-layout .lt-from').textContent`)) === 'Internet',
        await lvp.ev(`document.getElementById('latest-when').value`)
      );
      const lvHead = await lvp.ev(`document.getElementById('latest-h1').textContent`);
      // the year answer of the real set: 124,803 new CVEs in the year
      check('the SaaS headline counts the year', lvHead.includes('124,803'), lvHead.slice(0, 60));
      // a layout never changes a priority: the same rows, the same tags, on
      // the same period
      await lvp.ev(`window.location.hash = '#latest/rank/year'`);
      await waitFor(lvp, `location.hash === '#latest/rank/year'`);
      await sleep(150);
      const rankFirstYear = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      await lvp.ev(`window.location.hash = '#latest/saas/year'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      await sleep(150);
      const saasFirstYear = await lvp.ev(
        `(() => { const r = document.querySelector('#latest-rows .lt-row'); return r.dataset.cve + ' ' + r.querySelector('.lt-tag').textContent; })()`
      );
      check('a layout never changes a priority', rankFirstYear === saasFirstYear, rankFirstYear + ' vs ' + saasFirstYear);
      // a place holds its rows: pressing it filters the list, and the clear
      // button ends it
      const placeName = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none) .lt-ph').childNodes[0].textContent`
      );
      const placeMarks = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none)').querySelectorAll('.lt-dia').length`
      );
      const fullCount = await lvp.ev(`document.getElementById('latest-count').textContent`);
      await lvp.ev(`document.querySelector('#latest-layout .lt-place:not(.none)').click()`);
      await sleep(150);
      check(
        'pressing a place filters the list to its rows',
        (await lvp.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first: ' + placeName &&
          (await lvp.ev(`document.getElementById('latest-count').textContent`)) === String(placeMarks) &&
          placeMarks > 0 &&
          (await lvp.ev(`!document.getElementById('latest-clear').hidden`)) === true,
        placeName + ' marks ' + placeMarks
      );
      await lvp.ev(`document.getElementById('latest-clear').click()`);
      await sleep(150);
      check(
        'Show all places ends the filter',
        (await lvp.ev(`document.getElementById('latest-count').textContent`)) === fullCount &&
          (await lvp.ev(`document.getElementById('latest-clear').hidden`)) === true &&
          (await lvp.ev(`document.getElementById('latest-list-title').textContent`)) === 'Fix first'
      );
      // the Dependencies view: a flaw, its package, your app, and the curves
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'Dependencies').click()`);
      await waitFor(lvp, `location.hash === '#latest/deps'`);
      await waitFor(lvp, `document.querySelectorAll('#latest-layout .lt-flow path').length > 0`);
      const depsFoot = await lvp.ev(`document.querySelector('#latest-layout .layout-foot').textContent`);
      check(
        'the Dependencies view shows the flow and counts the rest',
        depsFoot.includes('are in libraries') &&
          (await lvp.ev(`document.querySelector('#latest-layout .lt-fa').textContent`)) === 'Your app',
        depsFoot.slice(0, 80)
      );
      // "I run something like this": the layout's start drawing joins the
      // environment. The button adds the whole SaaS start, whose systems are
      // named by their kind (Web filter (WAF), Load balancer, …), not the place
      // that was pressed, so the check looks for one of those systems.
      await lvp.ev(`[...document.querySelectorAll('#latest-lens button')].find((b) => b.textContent === 'SaaS').click()`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      const useName = await lvp.ev(
        `document.querySelector('#latest-layout .lt-place:not(.none) .lt-ph').childNodes[0].textContent`
      );
      await lvp.ev(`[...document.querySelectorAll('#latest-layout .layout-foot button')].find((b) => b.textContent === 'I run something like this').click()`);
      await waitFor(lvp, `document.body.dataset.view === 'environment'`);
      const layoutRan = await waitFor(
        lvp,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => r.textContent.includes('Web filter (WAF)'))`
      );
      check('"I run something like this" builds the environment', layoutRan, useName);
      const effect = await lvp.ev(`document.getElementById('env-effect-text').textContent`);
      check('the effect line says what happened', /SaaS added/.test(effect), effect);
      // a hash without a period starts a layout on the year, and the page
      // knows it chose the period itself (the lede then says why)
      await lvp.ev(`window.location.hash = '#latest'`);
      await waitFor(lvp, `document.body.dataset.view === 'latest'`);
      await lvp.ev(`window.location.hash = '#latest/saas'`);
      await waitFor(lvp, `!document.getElementById('latest-layout').hidden`);
      await sleep(250);
      check(
        'a layout hash without a period starts on the year',
        (await lvp.ev(`document.getElementById('latest-when').value`)) === 'year'
      );
    } finally {
      lvp.close();
    }
  }

  {
    // the layout on the phone: no sideways scroll, the places stay tappable
    const lvPhone = await open(servers.main + '/#latest/saas/year', { w: 390, h: 844 });
    try {
      await waitFor(lvPhone, `document.querySelectorAll('#latest-layout .lt-place').length > 0`);
      const lvGeo = await lvPhone.ev(`(() => ({
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
        place: Math.min(...[...document.querySelectorAll('#latest-layout .lt-place')].map((p) => Math.round(p.getBoundingClientRect().height))),
        lens: document.getElementById('latest-lens').scrollWidth,
      }))()`);
      check('the layout has no sideways scroll on the phone', lvGeo.scrollX <= 0, String(lvGeo.scrollX));
      check('the places stay tappable on the phone', lvGeo.place >= 40, String(lvGeo.place));
      // the headline keeps its break on the phone: the sentence stands on a
      // line of its own, a line height below the period select
      const lvHead = await lvPhone.ev(`(() => {
        const em = document.querySelector('#latest-h1 em').getBoundingClientRect();
        const when = document.getElementById('latest-when').getBoundingClientRect();
        return em.top - when.top >= 20;
      })()`);
      check('the headline keeps its break on the phone', lvHead === true);
      // the layout list carries the label too. The week holds two
      // edge rows, both P1+, and its one exploit entry (CVE-2022-0342) is a
      // P1+, so the place carries the label on no row, and the page holds its
      // width
      await lvPhone.ev(`window.location.hash = '#latest/saas/week'`);
      // the rows of the period before stand until the week has come
      await waitFor(lvPhone, `document.getElementById('latest-when').value === 'week' && document.querySelectorAll('#latest-layout .lt-place').length > 0`, 15000);
      await lvPhone.ev(`(() => {
        const p = [...document.querySelectorAll('#latest-layout .lt-place')].find((n) => /Firewall and VPN/.test(n.textContent));
        if (p) p.click();
      })()`);
      await waitFor(lvPhone, `(document.getElementById('latest-list-title') || { textContent: '' }).textContent === 'Fix first: Firewall and VPN'`, 8000);
      const lay69 = await lvPhone.ev(`(() => ({
        rows: [...document.querySelectorAll('#latest-rows .lt-row')].map((r) => ({ id: r.dataset.cve, tag: !!r.querySelector('.tag-exploit') })),
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
      }))()`);
      check(
        'the layout list labels no row of the place, its one exploit being a P1+',
        lay69.rows.length === 2 &&
          lay69.rows.some((r) => r.id === 'CVE-2022-0342') &&
          lay69.rows.every((r) => !r.tag) &&
          lay69.scrollX <= 0,
        JSON.stringify(lay69)
      );
    } finally {
      lvPhone.close();
    }
  }
}
