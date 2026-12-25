// Part 31: task 70, section 2: the old-data notice. The part starts its own server whose data was built 60 hours ago.
// estimate: 16 seconds (the runner runs the longest parts first)

import { sleep, waitFor, getFreePort, startServer } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // The data of this part was built 60 hours ago (task 70).
  const staleAt = new Date(Date.now() - 60 * 60 * 60 * 1000).toISOString();


  // Task 70, section 2: the part about old data. A server whose data was
  // built 60 hours ago. The notice about old data is a state (section 1), so
  // it stands after the list has loaded, after a change of period, after going
  // to Your list and back, and after ranking a list. Its role="alert" is read
  // once per load and never again when it returns. A message ("Ranking ...")
  // may stand in front of it; when that message goes the notice stands again.
  // A new load with fresh data takes it away (the fresh page below never shows
  // it). The headline moves down once when the notice comes and never up again.
  // The environment and the compare hide the banner, and their date line says
  // the data is old in words.
  const stalePort = await getFreePort();
  const staleServer = await startServer('plain', stalePort, staleAt);
  try {
    // the headline top of the old-data page, kept for the fresh page below
    let staleHeadTop = 0;
    // A sampler records every change of the banner from the first document, so
    // the first read of the alert is not missed. It is installed before the
    // navigation, and the navigation opens a new document with its own query.
    const sp = await open('http://127.0.0.1:' + stalePort + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      await sp.send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__bnLog = [];
          const scanBn = () => {
            const banner = document.getElementById('banner');
            const text = document.getElementById('banner-text');
            if (!banner || !text) return;
            const rec = { hidden: banner.hidden, text: text.textContent, role: text.getAttribute('role') };
            const last = window.__bnLog[window.__bnLog.length - 1];
            if (!last || last.hidden !== rec.hidden || last.text !== rec.text || last.role !== rec.role) {
              window.__bnLog.push(rec);
            }
          };
          new MutationObserver(scanBn).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'role'] });
          window.setInterval(scanBn, 50);`,
      });
      await sp.send('Page.navigate', { url: 'http://127.0.0.1:' + stalePort + '/?theme=light&boot=1#latest' });
      await sleep(2500);

      // the notice stands after the list has loaded
      const stUp = await waitFor(sp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
      await sleep(700);
      const stList = await sp.ev(`(() => {
        const banner = document.getElementById('banner');
        const text = document.getElementById('banner-text');
        const head = document.getElementById('latest-h1');
        return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
      })()`);
      check('the old-data notice stands after the list has loaded', stUp && !stList.hidden && /older than 48 hours/.test(stList.text), JSON.stringify(stList));
      staleHeadTop = stList.headTop;

      // the notice stands after a change of period
      await sp.ev(`(() => { const s = document.getElementById('latest-when'); s.value = 'month'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const stMonth = await waitFor(sp, `document.getElementById('latest-when')?.value === 'month'`, 12000);
      await sleep(500);
      const stPeriod = await sp.ev(`(() => {
        const banner = document.getElementById('banner');
        const text = document.getElementById('banner-text');
        const head = document.getElementById('latest-h1');
        return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
      })()`);
      check('the notice stands after a change of period', stMonth && !stPeriod.hidden && /older than 48 hours/.test(stPeriod.text), JSON.stringify(stPeriod));

      // the notice stands after going to Your list and back
      await sp.ev(`window.location.hash = '#list'`);
      await waitFor(sp, `document.body.dataset.view === 'list'`);
      await sp.ev(`window.location.hash = '#latest'`);
      await waitFor(sp, `document.body.dataset.view === 'latest'`, 9000);
      await sleep(700);
      const stBack = await sp.ev(`(() => {
        const banner = document.getElementById('banner');
        const text = document.getElementById('banner-text');
        const head = document.getElementById('latest-h1');
        return { hidden: banner.hidden, text: text.textContent, headTop: Math.round(head.getBoundingClientRect().top) };
      })()`);
      check('the notice stands after going to Your list and back', !stBack.hidden && /older than 48 hours/.test(stBack.text), JSON.stringify(stBack));

      // the notice stands again after ranking a list: the "Ranking" message
      // stood in front of it, and when that message went the notice returned,
      // not read out again
      await sp.ev(`window.location.hash = '#list'`);
      await waitFor(sp, `document.body.dataset.view === 'list'`);
      await sp.ev(`document.getElementById('sample-btn').click()`);
      const stRanked = await waitFor(sp, `document.querySelectorAll('#table-body tr.row').length > 0`, 12000);
      await sleep(500);
      const stRank = await sp.ev(`(() => {
        const banner = document.getElementById('banner');
        const text = document.getElementById('banner-text');
        return { hidden: banner.hidden, text: text.textContent, role: text.getAttribute('role') };
      })()`);
      check('the notice stands again after ranking a list, not read out again', stRanked && !stRank.hidden && /older than 48 hours/.test(stRank.text) && stRank.role !== 'alert', JSON.stringify(stRank));

      // the headline keeps its place once the notice stands: its top is the
      // same after the list, the period and the way back. It moved down once
      // when the notice came and never up again.
      check(
        'the headline keeps its place once the notice stands',
        stList.headTop === stPeriod.headTop && stPeriod.headTop === stBack.headTop,
        JSON.stringify([stList.headTop, stPeriod.headTop, stBack.headTop])
      );

      // the alert of the notice is read once per load: the sampler saw the
      // notice with role="alert" exactly once, and the "Ranking" message stood
      // in front of it while the notice waited
      const bnLog = (await sp.ev(`window.__bnLog`)) || [];
      const staleRecs = bnLog.filter((r) => !r.hidden && /older than 48 hours/.test(r.text));
      const alertRecs = staleRecs.filter((r) => r.role === 'alert');
      check(
        'the alert of the notice is read once per load',
        alertRecs.length === 1 && bnLog.some((r) => /Ranking/.test(r.text)),
        JSON.stringify({ stale: staleRecs.length, alert: alertRecs.length, ranking: bnLog.some((r) => /Ranking/.test(r.text)) })
      );

      // the environment and the compare hide the banner; their date line says
      // the data is old in words
      await sp.ev(`window.location.hash = '#environment'`);
      await waitFor(sp, `document.body.dataset.view === 'environment'`, 9000);
      await sleep(500);
      const stEnv = await sp.ev(`(() => ({
        banner: getComputedStyle(document.getElementById('banner')).display,
        date: document.getElementById('data-from').textContent,
      }))()`);
      check('the environment hides the banner and its date line says the data is old', stEnv.banner === 'none' && /older than 48 hours/.test(stEnv.date), JSON.stringify(stEnv));

      await sp.ev(`window.location.hash = '#compare'`);
      await waitFor(sp, `document.body.dataset.view === 'compare'`, 9000);
      await sleep(500);
      const stCmp = await sp.ev(`(() => ({
        banner: getComputedStyle(document.getElementById('banner')).display,
        date: document.getElementById('data-from').textContent,
      }))()`);
      check('the compare hides the banner and its date line says the data is old', stCmp.banner === 'none' && /older than 48 hours/.test(stCmp.date), JSON.stringify(stCmp));
    } finally {
      sp.close();
    }

    // a new load with fresh data takes the notice away: the page of the server
    // built an hour ago never shows it, and the headline there stands higher
    // than the pushed-down headline of the old-data page (the notice moves the
    // headline down once)
    const freshPage = await open(servers.main + '/?theme=light#latest', { w: 1440, h: 900 });
    try {
      const frUp = await waitFor(freshPage, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 12000);
      await sleep(700);
      const fr = await freshPage.ev(`(() => {
        const banner = document.getElementById('banner');
        const head = document.getElementById('latest-h1');
        return { hidden: banner.hidden, headTop: Math.round(head.getBoundingClientRect().top) };
      })()`);
      check('a new load with fresh data shows no old-data notice', frUp && fr.hidden, JSON.stringify(fr));
      check(
        'the old-data notice moves the headline down once',
        fr.headTop < staleHeadTop,
        JSON.stringify({ fresh: fr.headTop, stale: staleHeadTop })
      );
    } finally {
      freshPage.close();
    }
  } finally {
    staleServer.kill();
  }
}
