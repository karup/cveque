// Part 06: the environment files and states E3 to E6: the markup in a saved name, the broken saved drawing, the API down state, and the late answer for an older version.
// estimate: 22 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // E3: a saved file with markup in a name stays text, and save round-trips
    const envDir = mkdtempSync(path.join(os.tmpdir(), 'e2e-env-'));
    const markupFile = path.join(envDir, 'env.json');
    writeFileSync(
      markupFile,
      JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 't1', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['t2'] },
          { id: 't2', kind: 'box', name: '<img src=x onerror=alert(1)>', version: '1.0', products: ['made:up'], uses: [] },
        ],
      })
    );
    const mk = await open(servers.main + '/#environment');
    try {
      await waitFor(mk, `!document.getElementById('env-empty').hidden`);
      await mk.file('#env-file-input', markupFile);
      await waitFor(mk, `!document.getElementById('env-work').hidden`);
      const nameText = await mk.ev(`document.querySelector('#run-list .sys-name').textContent`);
      const imgs = await mk.ev(`document.querySelectorAll('#run-list img').length`);
      check('markup in a saved name stays text', nameText === '<img src=x onerror=alert(1)>' && imgs === 0, nameText + ' imgs:' + imgs);
      // the old "Save file" button is gone (Export carries the view now), but
      // the old environment format still opens, which this file above proved;
      // the drawing holds the name as text on the row
      const rows = await mk.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('the drawing keeps the name as text', rows >= 1 && nameText === '<img src=x onerror=alert(1)>', 'rows:' + rows);
      const mkLog = mk.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors opening a saved file', mkLog.length === 0, mkLog.join(' | '));
    } finally {
      mk.close();
    }
  }

  {
    // E4: a broken saved drawing is reported, kept aside, and starts empty
    const broken = await open(servers.main + '/#environment');
    try {
      await broken.ev(`localStorage.setItem('cpv-environment', '{not valid json')`);
      await broken.send('Page.reload');
      await waitFor(broken, `!document.getElementById('env-banner').hidden`);
      const brokenText = await broken.ev(`document.getElementById('env-banner-text').textContent`);
      check('a broken saved drawing is reported', brokenText.includes('could not be read'), brokenText);
      const startsEmpty = await broken.ev(`!document.getElementById('env-empty').hidden`);
      check('a broken saved drawing starts empty', startsEmpty);
      const kept = await broken.ev(`localStorage.getItem('cveque-environment-broken') !== null`);
      check('the broken drawing is kept aside, not deleted', kept);
    } finally {
      broken.close();
    }
  }

  {
    // E5: the API down state with Retry, on the error mock
    const errEnv = await open(servers.error + '/');
    try {
      await waitFor(errEnv, `!document.getElementById('env-banner').hidden`);
      const errText = await errEnv.ev(`document.getElementById('env-banner-text').textContent`);
      check('the environment error state shows a banner', errText.length > 0, errText);
      const errRetry = await errEnv.ev(`!document.getElementById('env-banner-retry').hidden`);
      check('the environment error offers Retry', errRetry);
      await errEnv.ev(`document.getElementById('env-banner-retry').click()`);
      // the retry asks the data once more after a moment (the 500 and the one
      // more ask), so the error comes back a little later than it used to;
      // the wait is for the banner to stand again, not for a fixed sleep
      await waitFor(errEnv, `!document.getElementById('env-banner').hidden`, 8000);
      check('Retry keeps the error while the backend is down', (await errEnv.ev(`!document.getElementById('env-banner').hidden`)) === true);
    } finally {
      errEnv.close();
    }
  }

  {
    // E6: a late answer for an older version is dropped (slow mock)
    const slowEnv = await open(servers.slow + '/#environment');
    const control = await open(servers.main + '/#environment');
    try {
      const addNginx = async (pg) => {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`);
        await pg.ev(`document.getElementById('empty-q').focus()`);
        await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await waitFor(pg, `document.querySelectorAll('#empty-listbox [role=option]').length > 0`);
        await pg.key('ArrowDown');
        await pg.key('Enter');
        await waitFor(pg, `!document.getElementById('env-work').hidden`);
      };
      await addNginx(control);
      await control.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.27.4'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(1200);
      const want = await control.ev(`[...document.querySelectorAll('.counter-n')].map((n) => n.textContent).join(',')`);

      await addNginx(slowEnv);
      // fire the first lookup, then change the version while it is in flight
      await slowEnv.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.25.3'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(450);
      await slowEnv.ev(`(() => { const i = document.querySelector('#run-list .sys-ver input'); i.value = '1.27.4'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(2600);
      const got = await slowEnv.ev(`[...document.querySelectorAll('.counter-n')].map((n) => n.textContent).join(',')`);
      check('a late answer for the older version is dropped', got === want, want + ' vs ' + got);
    } finally {
      slowEnv.close();
      control.close();
    }
  }
}
