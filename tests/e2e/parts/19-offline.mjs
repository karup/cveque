// Part 19: no connection (19-4), the wrong file (19-5), and the leftovers of part 20 without a connection. The two offline parts start their own error server.
// estimate: 22 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep, waitFor, getFreePort, startServer } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 19-4: no connection: the saved systems stay on screen with the line and
    // "Try again", the compare says the same, and the first page says the
    // server is away once. The data lives in the worker now, so the
    // honest way to be offline is a server that fails every data ask: the
    // worker's fetch of /data/ answers 500, which the worker turns into the
    // network error a dead server gives. The page's own files still load, so
    // the page runs and finds the data gone.
    const offPort = await getFreePort();
    const offServer = await startServer('error', offPort);
    const offBase = 'http://127.0.0.1:' + offPort;
    const off = await open(offBase + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(off, `!document.getElementById('env-empty').hidden`);
      await off.ev(`localStorage.setItem('cveque-environment', JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['web'] },
          { id: 'web', kind: 'box', name: 'Web shop', version: '2.1', products: ['made:up:shop'], uses: [] },
        ],
      }))`);
      await off.send('Page.reload');
      await waitFor(off, `!document.getElementById('env-banner').hidden`, 9000);
      await sleep(700);
      const st1 = await off.ev(`(() => ({
        banner: document.getElementById('env-banner-text').textContent,
        retry: document.getElementById('env-banner-retry').textContent,
        retryShown: !document.getElementById('env-banner-retry').hidden,
        empty: !document.getElementById('env-empty').hidden,
        work: !document.getElementById('env-work').hidden,
        rows: document.querySelectorAll('#run-list .sys').length,
        tiles: document.querySelectorAll('#map-area .tile').length,
        appBanner: document.getElementById('banner-text').textContent,
      }))()`);
      check('the saved systems stay on screen with no connection', st1.work && !st1.empty && st1.rows > 0, JSON.stringify({ rows: st1.rows, work: st1.work }));
      check('the names and the connections need no server', st1.rows === 1 && st1.tiles > 0, JSON.stringify({ rows: st1.rows, tiles: st1.tiles }));
      check(
        'the line says the systems are safe in this browser',
        st1.banner === 'The data files could not be loaded. Your systems are safe in this browser.',
        st1.banner
      );
      check('the button says Try again', st1.retryShown && st1.retry === 'Try again', st1.retry);
      check(
        'the first page tells the failure once',
        (st1.appBanner.match(/The data files could not be loaded/g) || []).length === 1,
        st1.appBanner
      );
      await off.ev(`window.location.hash = '#compare'`);
      await sleep(500);
      const cLine = await off.ev(`(() => {
        const shown = (id) => { const n = document.getElementById(id); return !!n && !n.hidden; };
        const text = (id) => { const n = document.getElementById(id); return n ? n.textContent : null; };
        return {
          text: text('compare-offline'),
          shown: shown('compare-offline'),
          needs: shown('compare-needs'),
          retry: shown('compare-offline-retry'),
        };
      })()`);
      check(
        'the compare says the same line',
        cLine.shown === true && cLine.retry === true && cLine.needs === false &&
          cLine.text === 'The data files could not be loaded. Your systems are safe in this browser.',
        JSON.stringify(cLine)
      );
    } finally {
      off.close();
      offServer.kill();
    }
  }

  {
    // 19-5: a file that is neither a saved view nor a list stays in the
    // environment and says what it is not; a report of CVE IDs still goes on
    const wf = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(wf, `!document.getElementById('env-empty').hidden`);
      const wfDir = mkdtempSync(path.join(os.tmpdir(), 'e2e-wf-'));
      const badFile = path.join(wfDir, 'bad.json');
      writeFileSync(badFile, JSON.stringify({ hello: 'world', note: 'not a view and not a list' }));
      await wf.file('#env-file-input', badFile);
      await sleep(700);
      const s = await wf.ev(`(() => ({
        view: document.body.dataset.view,
        note: document.getElementById('env-empty-note').textContent,
        shown: !document.getElementById('env-empty-note').hidden,
      }))()`);
      check('a wrong file keeps the person in the environment', s.view === 'environment', s.view);
      check(
        'a wrong file says what it is not',
        s.shown && s.note.includes('bad.json is not a saved view or a list of CVEs.'),
        s.note
      );
      const report = path.join(wfDir, 'report.txt');
      writeFileSync(report, 'CVE-2021-44228\nCVE-2024-3094\n');
      await wf.file('#env-file-input', report);
      await waitFor(wf, `document.body.dataset.view === 'list'`, 6000);
      check('a report of CVE IDs still goes to the list', true);
    } finally {
      wf.close();
    }
  }

  {
    // 20-7: the leftovers: the headline with no connection, the note after
    // starting again, and the phone header. As in 19-4 the data lives in the
    // worker, so a server that fails every data ask is the offline.
    const off46Port = await getFreePort();
    const off46Server = await startServer('error', off46Port);
    const off46Base = 'http://127.0.0.1:' + off46Port;
    const off46 = await open(off46Base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(off46, `!document.getElementById('env-empty').hidden`);
      await off46.ev(`localStorage.setItem('cveque-environment', JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['web'] },
          { id: 'web', kind: 'box', name: 'Web shop', version: '2.1', products: ['made:up:shop'], uses: [] },
        ],
      }))`);
      await off46.send('Page.reload');
      await waitFor(off46, `!document.getElementById('env-banner').hidden`, 9000);
      await waitFor(off46, `document.getElementById('env-title').textContent === 'Your systems are here, the data is not.'`, 9000);
      const offHead = await off46.ev(`document.getElementById('env-title').textContent`);
      check('the headline says the data is not here', offHead === 'Your systems are here, the data is not.', offHead);
      await off46.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(off46, `document.getElementById('env-start-again').open === true`);
      await off46.ev(`document.getElementById('env-again-yes').click()`);
      await sleep(400);
      const note46 = await off46.ev(`(() => {
        const n = document.getElementById('env-empty-note');
        return { shown: !n.hidden, text: n.textContent, keys: [...document.querySelectorAll('.env-note button')].map((b) => b.dataset.focusKey) };
      })()`);
      check(
        'the note after starting again reads Started again. Undo',
        note46.shown && note46.text === 'Started again. Undo' && note46.keys.length === 2 && new Set(note46.keys).size === 2,
        JSON.stringify(note46)
      );
    } finally {
      off46.close();
      off46Server.kill();
    }
  }

  {
    const ph46 = await open(servers.main + '/?theme=light#environment', { w: 390, h: 900 });
    try {
      await waitFor(ph46, `!document.getElementById('env-empty').hidden`);
      await ph46.ev(`document.getElementById('empty-example').click()`);
      await waitFor(ph46, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      const geo46 = await ph46.ev(`(() => {
        const r = (n) => n.getBoundingClientRect();
        const bar = r(document.querySelector('header.bar'));
        const ex = r(document.getElementById('export-btn'));
        const file = r(document.querySelector('.env-file-btn'));
        const h1 = r(document.getElementById('env-title'));
        return {
          exportEdge: Math.round(bar.right - 16 - ex.right),
          fileEdge: Math.round(bar.right - 16 - file.right),
          fileTop: Math.round(file.top - h1.top),
        };
      })()`);
      check('Export stands at the right edge of the header on the phone', geo46.exportEdge <= 2, JSON.stringify(geo46));
      check('File stands on the line of the headline on the phone', geo46.fileTop >= -4 && geo46.fileTop <= 30 && geo46.fileEdge <= 2, JSON.stringify(geo46));
    } finally {
      ph46.close();
    }
  }
}
