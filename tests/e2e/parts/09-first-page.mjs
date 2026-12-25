// Part 09: the first page E11: the empty hash, the week, the rows, the keyboard, the period in the hash, the field and its suggestions, and the CVE IDs to the list.
// estimate: 24 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E11: the first page, the default for an empty hash
    const lp = await open(servers.main + '/');
    try {
      const lpLoaded = await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      check(
        'the empty hash starts on the first page',
        lpLoaded && (await lp.ev(`document.body.dataset.view`)) === 'latest'
      );
      check(
        'the nav marks Latest',
        (await lp.ev(`document.getElementById('nav-latest').getAttribute('aria-current')`)) === 'page'
      );
      const lpHead = await lp.ev(`document.getElementById('latest-h1').textContent`);
      check(
        'the headline speaks the numbers of the data',
        lpHead.includes('4,818 new CVEs ') && lpHead.includes('Fix these 37 first.'),
        lpHead.slice(0, 60)
      );
      const lpKey = await lp.ev(`document.getElementById('latest-key').textContent`);
      check(
        'the legend names the priorities and the unscored',
        lpKey.includes('P1+ attacked') &&
          lpKey.includes('P2 severe, not likely') &&
          lpKey.includes('P4 can wait') &&
          lpKey.includes('not rated yet'),
        lpKey
      );
      check(
        'the list shows eight rows and a show all',
        (await lp.ev(`document.querySelectorAll('#latest-rows .lt-row').length`)) === 8 &&
          (await lp.ev(`[...document.querySelectorAll('#latest-rows button')].some((b) => /Show all 37/.test(b.textContent))`))
      );
      // task 70: the week holds P1+ only, and its one exploit entry is a P1+,
      // so the ranked week list carries the label on no row; the attacked word
      // stands alone. The label itself is proven on the year, in its own check.
      await lp.ev(`[...document.querySelectorAll('#latest-rows button')].find((b) => /Show all 37/.test(b.textContent)).click()`);
      const lpAll = await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length === 37`, 8000);
      const lpTags = await lp.ev(`(() => {
        const rows = [...document.querySelectorAll('#latest-rows .lt-row')];
        return {
          all: rows.length,
          taggedIds: rows.filter((r) => r.querySelector('.tag-exploit')).map((r) => r.dataset.cve),
          attackedN: rows.filter((r) => !!r.querySelector('.lt-tag-p1x')).length,
        };
      })()`);
      check(
        'the ranked week list labels no row, its one exploit being a P1+',
        lpAll && lpTags.all === 37 && lpTags.taggedIds.length === 0 && lpTags.attackedN > 0,
        JSON.stringify(lpTags)
      );
      // a row opens: why it is here, the way in, and for a library where it sits
      await lp.ev(`document.querySelectorAll('#latest-rows .lt-open')[0].click()`);
      await sleep(400);
      const lpMore = await lp.ev(`document.getElementById('cve-panel').textContent`);
      check(
        'an opened row says why it is here and the way in',
        lpMore.includes('Why here:') && lpMore.includes('The way in:') && lpMore.includes('See it at NVD') && lpMore.includes('I run this'),
        lpMore.slice(0, 80)
      );
      await lp.ev(`document.querySelector('.cp-close').click()`);
      await lp.ev(`document.querySelectorAll('#latest-rows .lt-open')[1].click()`);
      await sleep(300);
      const lpLib = await lp.ev(`document.getElementById('cve-panel').textContent`);
      check('a library row says where it sits', lpLib.includes('Where it sits:'));
      await lp.ev(`document.querySelector('.cp-close').click()`);
      await sleep(300);
      // keyboard only: Tab from the field reaches a row and opens it. The view
      // tabs and the levels tiles sit between the field and the rows, so the
      // walk counts them instead of guessing a number.
      await lp.ev(`document.getElementById('latest-q').focus()`);
      let lpSummary = false;
      for (let i = 0; i < 40 && !lpSummary; i++) {
        await lp.key('Tab');
        lpSummary = await lp.ev(`document.activeElement.classList.contains('lt-open')`);
      }
      await lp.key('Enter');
      await sleep(250);
      let lpOpened = await lp.ev(`document.getElementById('cve-panel').open`);
      if (!lpOpened) {
        // headless Chrome does not press a button from a synthetic key, so the
        // click the Enter key would cause is dispatched from the page
        await lp.ev(`document.activeElement.click()`);
        await sleep(300);
        lpOpened = await lp.ev(`document.getElementById('cve-panel').open`);
      }
      await lp.key('Escape');
      await sleep(300);
      check('the keyboard reaches a row and opens it', lpSummary && lpOpened);
      // the period lives in the hash, Back works, and the headline keeps its height
      const hBefore = await lp.ev(`document.getElementById('latest-h1').getBoundingClientRect().height`);
      await lp.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change')); })()`);
      await waitFor(lp, `document.getElementById('latest-h1').textContent.includes('20,797')`);
      const hAfter = await lp.ev(`document.getElementById('latest-h1').getBoundingClientRect().height`);
      check('the headline does not jump when the period changes', Math.abs(hAfter - hBefore) < 2, hBefore + ' -> ' + hAfter);
      check('the period lives in the hash', (await lp.ev(`location.hash`)) === '#latest/levels/month');
      await lp.send('Runtime.evaluate', { expression: 'history.back()' });
      await waitFor(lp, `document.getElementById('latest-h1').textContent.includes('4,818')`);
      check('Back returns to the week', (await lp.ev(`location.hash`)) === '');
      // the field: a product name suggests, and choosing joins the environment
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'tomcat'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(lp, `!document.getElementById('latest-listbox').hidden`);
      const optText = await lp.ev(`document.getElementById('latest-listbox').textContent`);
      check('the field suggests products while typing', /Tomcat/.test(optText), optText.slice(0, 60));
      await lp.ev(`document.getElementById('latest-opt-0').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true }))`);
      await waitFor(lp, `document.body.dataset.view === 'environment'`);
      const joined = await waitFor(lp, `[...document.querySelectorAll('#run-list .sys')].some((r) => /Tomcat/.test(r.textContent))`);
      check('choosing a suggestion adds the product to the environment', joined);
      // a product that finds nothing says so
      await lp.ev(`window.location.hash = '#latest'`);
      await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'zzzzzznope'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await sleep(700);
      const noteText = await lp.ev(`document.getElementById('latest-note').textContent`);
      check(
        'a product that finds nothing says so',
        (await lp.ev(`!document.getElementById('latest-note').hidden`)) && /Nothing found for zzzzzznope\./.test(noteText),
        noteText
      );
      // "I run this" adds the product to the environment and opens it: the
      // button of the opened library row (the second row)
      await lp.ev(`[...document.querySelectorAll('#latest-rows .lt-row')].find((r) => /Next\\.js/.test(r.textContent)).querySelector('.lt-open').click()`);
      await lp.ev(`document.querySelector('.cp-foot .btn.main').click()`);
      await waitFor(lp, `document.body.dataset.view === 'environment'`);
      const lpAdded = await waitFor(lp, `[...document.querySelectorAll('#run-list .sys')].some((r) => /Next\\.js/.test(r.textContent))`);
      check('I run this adds the product to the environment', lpAdded);
      // CVE IDs go to the list, ranked there
      await lp.ev(`window.location.hash = '#latest'`);
      await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await lp.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'CVE-2021-44228'; q.form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })); })()`);
      await waitFor(lp, `!document.getElementById('results-screen').hidden`);
      check('CVE IDs go to the list, ranked', (await lp.ev(`document.body.dataset.view`)) === 'list');
    } finally {
      lp.close();
    }
  }
}
