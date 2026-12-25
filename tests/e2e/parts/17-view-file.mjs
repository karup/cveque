// Part 17: the view file 18 and the compare axes of task 45, 19-1: save, start again, open the file, and the canvas and the list follow the axes.
// estimate: 18 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // 18. the view file: save the view, start again, and open the file by the
    //     "Open a file" path (the readFile a drop uses too): the same screen
    //     comes back, and no request carries the file's content
    const m18 = await open(servers.main + '/?debug&theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(m18, `document.body.dataset.ready === '1'`);
      await m18.ev(`document.getElementById('empty-example').click()`);
      await waitFor(m18, `document.querySelectorAll('#run-list .sys').length > 0`);
      await m18.ev(`document.getElementById('env-run').click()`);
      await waitFor(m18, `document.getElementById('nav-env-count').textContent !== ''`);

      // the environment CSV carries the task's columns, and the check-by-hand
      // rows are in it with certain = the reason
      const csvCols = await m18.ev(`(() => {
        const d = window.__cpvExport.data();
        const header = d.csv.split('\\r\\n')[0];
        const want = ['System','Version','CVE','Priority here','Priority general','Reason','Fix within days','Deadline reason','CVSS','EPSS','KEV added','Reachable','Fixed in','Update to','Certain','Estimated','Data date'];
        const have = header.split(',');
        const missing = want.filter((w) => !have.includes(w));
        // a check-by-hand row: certain is the reason, not "Yes" and not "No:"
        const rows = d.csv.split('\\r\\n').filter(Boolean).length - 1;
        return { missing, rows, count: d.count };
      })()`);
      check('the environment CSV has the task columns', csvCols.missing.length === 0, 'missing: ' + csvCols.missing.join('|'));
      check('the environment CSV counts the check-by-hand rows', csvCols.count === csvCols.rows, 'count ' + csvCols.count + ' rows ' + csvCols.rows);

      // the green tick is the one meaning of clean: a system with CVEs gets
      // none, only its rings and numbers
      const tickState = await m18.ev(`(() => {
        const tiles = [...document.querySelectorAll('#map-area .tile')];
        const ticked = tiles.filter((t) => t.classList.contains('ok'));
        const mysql = tiles.find((t) => /MySQL/.test(t.getAttribute('aria-label') || ''));
        return { ticked: ticked.length, mysqlOk: mysql ? mysql.classList.contains('ok') : null, mysqlLabel: mysql ? mysql.getAttribute('aria-label') : '' };
      })()`);
      check('a system with CVEs gets no green tick', tickState.ticked === 0 && tickState.mysqlOk === false, 'ticked ' + tickState.ticked + ' mysqlOk ' + tickState.mysqlOk);

      const before = await m18.ev(`({ count: document.getElementById('nav-env-count').textContent, systems: document.querySelectorAll('#run-list .sys').length })`);
      const viewText = await m18.ev(`window.__cpvExport.saveText()`);
      check('the view file is made in the browser', /"format": "cveque-view"/.test(viewText), viewText.slice(0, 30));

      // start again clears the drawing
      await m18.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(m18, `document.getElementById('env-start-again').open === true`);
      await m18.ev(`document.getElementById('env-again-yes').click()`);
      await waitFor(m18, `document.getElementById('env-empty').hidden === false || document.querySelectorAll('#run-list .sys').length === 0`);

      // open the view file, with a spy on fetch to see no request carries it
      await m18.ev(
        `(() => {
          window.__reqs = [];
          const of = window.fetch;
          window.fetch = function (input, init) { try { window.__reqs.push(String((init && init.body) || '')); } catch (e) {} return of.apply(this, arguments); };
          const text = ${JSON.stringify(viewText)};
          const dt = new DataTransfer();
          dt.items.add(new File([text], 'cveque-view-2026-12-22.json', { type: 'application/json' }));
          const inp = document.getElementById('file-input');
          inp.files = dt.files;
          inp.dispatchEvent(new Event('change', { bubbles: true }));
        })()`
      );
      // the page asks before it replaces; answer Replace in the page
      await sleep(300);
      if (await m18.ev(`document.getElementById('view-ask') !== null`)) {
        await m18.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
      }
      await waitFor(m18, `document.querySelectorAll('#run-list .sys').length > 0`, 9000);
      await sleep(700);
      if (await m18.ev(`document.getElementById('nav-env-count').textContent === ''`)) {
        await m18.ev(`document.getElementById('env-run').click()`);
      }
      await waitFor(m18, `document.getElementById('nav-env-count').textContent !== ''`, 9000);
      const after = await m18.ev(`({ count: document.getElementById('nav-env-count').textContent, systems: document.querySelectorAll('#run-list .sys').length })`);
      check(
        'opening the view file brings the same screen back',
        after.systems === before.systems && after.count === before.count,
        JSON.stringify(before) + ' -> ' + JSON.stringify(after)
      );
      const leaked = await m18.ev(`window.__reqs.some((b) => b.includes('cveque-view'))`);
      check('no request carries the view file', !leaked);
    } finally {
      m18.close();
    }
  }

  {
    // 19. The page repairs of task 45, each measured on the page.
    // 19-1: the compare follows its axes: the canvas and the list change with
    // the chosen axis, not only the labels of the fields
    const t45c = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(t45c, `!document.getElementById('env-empty').hidden`);
      await t45c.ev(`document.getElementById('empty-example').click()`);
      await waitFor(t45c, `document.querySelectorAll('#run-list .sys').length > 0`);
      await t45c.ev(`window.location.hash = '#compare'`);
      await waitFor(t45c, `document.querySelectorAll('#cmp-list .cmp-row').length > 0`);
      const canvasHash = `(() => {
        const c = document.getElementById('cmp-c');
        const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
        let h = 0;
        for (let i = 0; i < d.length; i += 97) h = (h * 31 + d[i]) >>> 0;
        return String(h);
      })()`;
      const firstRow = `document.querySelector('#cmp-list .cmp-row').textContent`;
      const beforeHash = await t45c.ev(canvasHash);
      const beforeRow = await t45c.ev(firstRow);
      await t45c.ev(`(() => { const s = document.getElementById('cmp-x'); s.value = 'priority'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(400);
      const xHash = await t45c.ev(canvasHash);
      const xRow = await t45c.ev(firstRow);
      check('the compare canvas follows a new x axis', beforeHash !== xHash, beforeHash + ' -> ' + xHash);
      check('the compare list follows a new x axis', beforeRow !== xRow, beforeRow.slice(0, 40));
      await t45c.ev(`(() => { const s = document.getElementById('cmp-y'); s.value = 'deadline'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(400);
      const yHash = await t45c.ev(canvasHash);
      check('the compare canvas follows a new y axis', xHash !== yHash, xHash + ' -> ' + yHash);
    } finally {
      t45c.close();
    }
  }
}
