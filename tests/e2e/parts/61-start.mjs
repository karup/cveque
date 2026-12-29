// Part 61: one file that does not load never leaves an empty page.
// The server answers 503 for named files a given number of times
// (CVEQUE_FAIL_FILES): a script that fails once brings the page back by
// itself with its # part kept; a script that fails always leaves the message
// and the button, with exactly one reload by itself and no more; the
// stylesheet that fails always never loops; a data file and the worker script
// that fail once leave the page up without a message. At 390 px the message
// and the button are visible.
// estimate: 70 seconds (five servers and five pages, each with a reload)

import { sleep, waitFor, getFreePort, startServer } from '../helpers.mjs';

// The page is up: the first page has its rows.
const UP = `document.querySelectorAll('#latest-rows .lt-row').length > 0`;

// The page forgot its one reload.
const FORGOTTEN = `window.sessionStorage.getItem('cveque-start-reload') === null`;

// The message and the button of site/start.js, as the page holds them.
const MSG = `(() => {
  const box = document.querySelector('.start-failed');
  if (!box) return { shown: false };
  const p = box.querySelector('p');
  const b = box.querySelector('button');
  const r = (n) => {
    const q = n.getBoundingClientRect();
    return q.width > 0 && q.height > 0 && q.top >= 0 && q.bottom <= window.innerHeight;
  };
  return {
    shown: true,
    role: box.getAttribute('role'),
    text: p ? p.textContent : null,
    button: b ? b.textContent : null,
    inView: r(box) && !!b && r(b),
    first: box.parentNode.firstChild === box,
    inMain: box.parentNode.id === 'main',
  };
})()`;

// How many times the document itself (index.html) was asked. The reloads by
// itself and the press on "Load again" all show up here.
const docAsks = (page) =>
  page.requests.filter((r) => {
    try {
      const p = new URL(r.url).pathname;
      return p === '/' || p === '/index.html';
    } catch {
      return false;
    }
  }).length;

export default async function ({ open, check, servers }) {
  // The data is built an hour ago, as the runner builds it: never old, so no
  // result of this part depends on the day it runs.
  const freshAt = new Date(Date.now() - 60 * 60 * 1000).toISOString();

  // 61-1: a script that app.js imports fails once. The page loads again by itself, the # part of
  // the address stays, and no message is left.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'privacy.js:1' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/#latest', { w: 1360, h: 1000 });
    try {
      const up = await waitFor(page, UP, 20000);
      check('a script that fails once: the page comes up by itself', up === true);
      const st = await page.ev(`(() => ({
        hash: window.location.hash,
        message: !!document.querySelector('.start-failed'),
      }))()`);
      check('the # part of the address stays', st.hash === '#latest', st.hash);
      check('no message is left', st.message === false, JSON.stringify(st));
      // it goes with the load event, which may come after the rows
      check('the remembered time is gone once the page started', (await waitFor(page, FORGOTTEN, 8000)) === true);
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-2: a script that app.js imports fails always. The message and the button stand, the page
  // loaded itself back exactly once, and never a second time (never a loop).
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'privacy.js:999999' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 1360, h: 1000 });
    try {
      const shown = await waitFor(page, `!!document.querySelector('#main .start-failed')`, 20000);
      check('a script that fails always: the message and the button stand', shown === true);
      const st = await page.ev(MSG);
      check(
        'the message reads, with role alert, at the top of main',
        st.shown && st.role === 'alert' && st.text === 'Part of the page did not load.' && st.first === true && st.inMain === true,
        JSON.stringify(st)
      );
      check('the button says Load again and is in view', st.button === 'Load again' && st.inView === true, JSON.stringify(st));
      await sleep(2500); // the one reload by itself had its second
      const asks1 = docAsks(page);
      check('exactly one reload by itself: index.html was asked twice', asks1 === 2, String(asks1));
      await sleep(2500);
      const asks2 = docAsks(page);
      check('and no more, whatever fails: never a loop', asks2 === 2, String(asks2));
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-3: the script fails twice and then works; the press on "Load again"
  // brings the page.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'app.js:2' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 1360, h: 1000 });
    try {
      const shown = await waitFor(page, `!!document.querySelector('#main .start-failed')`, 20000);
      check('two failed loads leave the message and the button', shown === true);
      await page.ev(`document.querySelector('#main .start-failed button').click()`);
      const up = await waitFor(page, UP, 20000);
      check('the script works again and the press on Load again brings the page', up === true);
      const st = await page.ev(`(() => ({
        message: !!document.querySelector('.start-failed'),
      }))()`);
      check('the message is gone', st.message === false, JSON.stringify(st));
      check('and the remembered time is cleared', (await waitFor(page, FORGOTTEN, 8000)) === true);
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-4: the stylesheet fails always. Two failures in a row (the page loads,
  // but the stylesheet fails each time) must not loop: the page loads itself
  // back once, the message stands, the page itself still comes up, and no
  // third load ever happens.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'styles.css:999999' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 390, h: 844 });
    try {
      const shown = await waitFor(page, `!!document.querySelector('.start-failed')`, 20000);
      check('a stylesheet that fails always: the message stands', shown === true);
      const at = await page.ev(MSG);
      check('first of all and in view, above the bare logos', at.inView === true && at.first === true && at.inMain === false, JSON.stringify(at));
      const up = await waitFor(page, UP, 20000);
      check('the page itself still comes up: app.js ran', up === true);
      await sleep(2500);
      const asks1 = docAsks(page);
      check('the page loaded itself back once, as with any other file', asks1 === 2, String(asks1));
      await sleep(2500);
      const asks2 = docAsks(page);
      check('never a loop: no third load, whatever fails', asks2 === 2, String(asks2));
      const st = await page.ev(`window.sessionStorage.getItem('cveque-start-reload')`);
      check(
        'the remembered time stays: a failure was seen in this load',
        st !== null,
        String(st)
      );
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-5: a data file fails once. The worker asks it once more after a moment
  // and the page comes up without a message.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'index.json:1' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 1360, h: 1000 });
    try {
      const up = await waitFor(page, UP, 25000);
      check('a data file that fails once: the page comes up', up === true);
      const st = await page.ev(`(() => ({
        message: !!document.querySelector('.start-failed'),
        banner: !document.getElementById('banner').hidden,
      }))()`);
      check('without a message of its own', st.message === false, JSON.stringify(st));
      check('and without the error banner: the one more ask answered', st.banner === false, JSON.stringify(st));
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-6: the worker script fails once. The worker that dies before it ever
  // sent a message is started once more by itself, and the page comes up
  // without a message.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'local/worker.js:1' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 1360, h: 1000 });
    try {
      const up = await waitFor(page, UP, 25000);
      check('the worker script that fails once: the page comes up', up === true);
      const st = await page.ev(`(() => ({
        message: !!document.querySelector('.start-failed'),
        banner: !document.getElementById('banner').hidden,
      }))()`);
      check('without a message of its own', st.message === false, JSON.stringify(st));
      check('and without the error banner: the new worker answered', st.banner === false, JSON.stringify(st));
    } finally {
      page.close();
      server.kill();
    }
  }

  // 61-7: at 390 px the message and the button are visible.
  {
    const port = await getFreePort();
    const server = await startServer('plain', port, freshAt, { CVEQUE_FAIL_FILES: 'app.js:999999' });
    const base = 'http://127.0.0.1:' + port;
    const page = await open(base + '/', { w: 390, h: 844 });
    try {
      const shown = await waitFor(page, `!!document.querySelector('#main .start-failed')`, 20000);
      check('on the phone the message and the button are visible', shown === true);
      const st = await page.ev(MSG);
      check(
        'the line and the button are in view at 390 px',
        st.shown && st.inView === true && st.text === 'Part of the page did not load.' && st.button === 'Load again',
        JSON.stringify(st)
      );
    } finally {
      page.close();
      server.kill();
    }
  }
}
