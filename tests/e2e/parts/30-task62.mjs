// Part 30: task 62: the view file with limits of its own, the empty page that asks, and the policy the page carries.
// estimate: 18 seconds (the runner runs the longest parts first)

import { CSP_DIRECTIVES } from '../../../dev.mjs';
import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // --- task 62: the findings of the independent review ------------------

    // 62-1: a view file with limits of its own: the limits hold for the view
    // only, the page says so in a line, "Use mine" brings the person's own
    // back, undo brings them back too, and nothing of the view is written to
    // localStorage. A change in the fields is saved as before.
    const t62 = await open(servers.main + '/?theme=light&debug#list', { w: 1360, h: 1000 });
    try {
      await waitFor(t62, `!document.getElementById('start-screen').hidden`);
      await t62.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(t62, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`);
      // nothing is saved yet: the person's own limits are the defaults
      const stored0 = await t62.ev(`window.localStorage.getItem('cveque-thresholds')`);
      check('no limits are saved before any view', stored0 === null, String(stored0));
      const view62 = JSON.stringify({
        format: 'cveque-view',
        version: 1,
        saved: '2026-12-23T00:00:00.000Z',
        data_date: null,
        view: 'list',
        filters: null,
        options: { cvss_threshold: 9, epss_threshold: 0.5 },
        environment: null,
        cves: ['CVE-2021-44228', 'CVE-2024-3094', 'CVE-2023-4863', 'CVE-2020-1472', 'CVE-2019-0708', 'CVE-2023-38545', 'CVE-2014-0160', 'CVE-2022-0001', 'CVE-1999-0001'],
        note: null,
        counts: null,
      });
      await t62.ev(`window.__cpvExport.open(${JSON.stringify(view62)})`);
      // the page asks, and the question names the limits of the file
      await waitFor(t62, `document.getElementById('view-ask') !== null`);
      const askText = await t62.ev(`document.getElementById('view-ask-q').textContent`);
      check('the question names the limits of the view', askText.includes('CVSS from 9.0, EPSS from 50%'), askText);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      await waitFor(t62, `document.getElementById('view-undo') !== null`);
      const limits1 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
        line: document.getElementById('view-limits').textContent,
        mine: [...document.querySelectorAll('#view-limits button')].map((b) => b.textContent),
        stored: window.localStorage.getItem('cveque-thresholds'),
      })`);
      check('the view limits stand in the fields', limits1.cvss === '9.0' && limits1.epss === '50', JSON.stringify(limits1));
      check('the page says the view uses its own limits', limits1.lineHidden === false && limits1.line.includes('This view uses its own limits: CVSS from 9.0, EPSS from 50%.'), limits1.line);
      check('the line offers "Use mine"', limits1.mine.includes('Use mine'), limits1.mine.join('|'));
      check('the view limits are not written to localStorage', limits1.stored === null, String(limits1.stored));
      // undo brings the limits back with the systems and the list
      await t62.ev(`(() => { const b = document.querySelector('#view-undo button'); if (b) b.click(); })()`);
      await sleep(300);
      const limits2 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
      })`);
      check('undo brings the limits back', limits2.cvss === '6.0' && limits2.epss === '20' && limits2.lineHidden === true, JSON.stringify(limits2));
      // "Use mine" brings the person's own back, and writes nothing
      await t62.ev(`window.__cpvExport.open(${JSON.stringify(view62)})`);
      await waitFor(t62, `document.getElementById('view-ask') !== null`);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      await waitFor(t62, `document.getElementById('view-undo') !== null`);
      await t62.ev(`(() => { const b = [...document.querySelectorAll('#view-limits button')].find((x) => x.textContent === 'Use mine'); if (b) b.click(); })()`);
      await sleep(300);
      const limits3 = await t62.ev(`({
        cvss: document.getElementById('cvss-thr').value,
        epss: document.getElementById('epss-thr').value,
        lineHidden: document.getElementById('view-limits').hidden,
        stored: window.localStorage.getItem('cveque-thresholds'),
      })`);
      check('"Use mine" brings the person\'s own limits back', limits3.cvss === '6.0' && limits3.epss === '20' && limits3.lineHidden === true, JSON.stringify(limits3));
      check('"Use mine" writes nothing', limits3.stored === null, String(limits3.stored));
      // a change the person makes in the fields is saved as before
      await t62.ev(`(() => { const i = document.getElementById('cvss-thr'); i.value = '7.5'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(200);
      const stored2 = await t62.ev(`window.localStorage.getItem('cveque-thresholds')`);
      check('a change in the fields is saved as before', stored2 !== null && stored2.includes('7.5'), String(stored2));
    } finally {
      t62.close();
    }
  }

  {
    // 62-2: an empty page asks when the file changes the limits, and does
    // not ask when it does not: the limits are a change worth a question
    // even with nothing to replace.
    const t62e = await open(servers.main + '/?theme=light&debug#list', { w: 1360, h: 1000 });
    try {
      await waitFor(t62e, `!document.getElementById('start-screen').hidden`);
      const view62b = JSON.stringify({
        format: 'cveque-view',
        version: 1,
        saved: '2026-12-23T00:00:00.000Z',
        data_date: null,
        view: 'list',
        filters: null,
        options: { cvss_threshold: 10, epss_threshold: 1 },
        environment: null,
        cves: ['CVE-2021-44228'],
        note: null,
        counts: null,
      });
      // a view with limits of its own: the empty page asks, and the question
      // names them
      await t62e.ev(`window.__cpvExport.open(${JSON.stringify(view62b)})`);
      const asked = await waitFor(t62e, `document.getElementById('view-ask') !== null`);
      check('an empty page asks when the file changes the limits', asked === true);
      const askText2 = await t62e.ev(`document.getElementById('view-ask-q').textContent`);
      check('the question on the empty page names the limits', askText2.includes('CVSS from 10.0, EPSS from 100%'), askText2);
      // canceling leaves the page as it was
      await t62e.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .quiet')].find((x) => x.textContent === 'Cancel'); if (b) b.click(); })()`);
      await sleep(200);
      const afterCancel = await t62e.ev(`({
        ask: document.getElementById('view-ask') !== null,
        undo: document.getElementById('view-undo') !== null,
        text: document.getElementById('cve-text').value,
      })`);
      check('canceling leaves the empty page as it was', afterCancel.ask === false && afterCancel.undo === false && afterCancel.text === '', JSON.stringify(afterCancel));
      // a view with the person's own limits: nothing to ask, it opens at once
      const sameText = view62b.replace('"cvss_threshold":10', '"cvss_threshold":6').replace('"epss_threshold":1', '"epss_threshold":0.2');
      await t62e.ev(`window.__cpvExport.open(${JSON.stringify(sameText)})`);
      await sleep(300);
      const afterSame = await t62e.ev(`({
        ask: document.getElementById('view-ask') !== null,
        undo: document.getElementById('view-undo') !== null,
        text: document.getElementById('cve-text').value,
        lineHidden: document.getElementById('view-limits').hidden,
      })`);
      check('an empty page does not ask for a view with the same limits', afterSame.ask === false, JSON.stringify(afterSame));
      check('the view with the same limits opens at once', afterSame.undo === true && afterSame.text === 'CVE-2021-44228' && afterSame.lineHidden === true, JSON.stringify(afterSame));
    } finally {
      t62e.close();
    }
  }

  {
    // 62-3: the page carries its own policy: the content policy of the dev
    // server (without frame-ancestors, which only works as a header) as a meta
    // tag first in the head, and no referrer. The worker still starts and
    // everything still loads, with no console error.
    const t62p = await open(servers.main + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      const policy = await t62p.ev(`({
        first: document.head.firstElementChild ? document.head.firstElementChild.getAttribute('http-equiv') : null,
        csp: (document.querySelector('meta[http-equiv="Content-Security-Policy"]') || {}).content || null,
        referrer: (document.querySelector('meta[name="referrer"]') || {}).content || null,
      })`);
      const expected = CSP_DIRECTIVES.filter((d) => !d.startsWith('frame-ancestors')).join('; ');
      check('the policy meta is first in the head', policy.first === 'Content-Security-Policy', String(policy.first));
      check('the page carries the policy of the dev server', policy.csp === expected, String(policy.csp));
      check('the page asks for no referrer', policy.referrer === 'no-referrer', String(policy.referrer));
      // the worker starts and everything loads under the policy
      await waitFor(t62p, `!document.getElementById('start-screen').hidden`);
      await t62p.ev(`document.querySelector('#sample-btn').click()`);
      check(
        'the page still ranks under its own policy',
        await waitFor(t62p, `document.querySelectorAll('#table-body tr.row').length > 0`)
      );
      check('no console errors on the page with the policy', t62p.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0, t62p.log.join(' | '));
    } finally {
      t62p.close();
    }
  }
}
