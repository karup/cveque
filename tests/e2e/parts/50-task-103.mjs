// Part 50: task 103, the sentences that mislead. The lede of the first page
// says whose CVEs these are, in every layout and period, and a layout that
// opened on the year by the page's own choice says why. The attacked CVEs to
// check by hand stand on the menu ("?" with the count) and as a line under
// the first page's headline, with the link; the menu holds one line on a
// phone. The submit without a chosen suggestion says what was made of the
// text, with the Undo. And while a system waits, the line under the headline
// of the environment says "Still counting." and no number, on its own server
// with E2E_SLOW=4, as a slow machine does.
// estimate: 70 seconds (the runner runs the longest parts first)

import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sleep, waitFor, getFreePort } from '../helpers.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

// The drawing of part 27: Windows Server 2008 at 6.1.7601, every CVE a maybe
// and 4 of them attacked: no certain P1+ or P1, and 4 attacked to check by
// hand (summary.hand.p1plus === 4).
const DRAW_HAND = [
  { id: 'internet', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['win2008'] },
  { id: 'win2008', kind: 'box', name: 'Windows Server 2008', version: '6.1.7601', products: ['microsoft:windows_server_2008'], uses: [] },
];

// Seed a drawing before the page runs, then reload it.
async function seed(pg, systems) {
  await pg.send('Page.addScriptToEvaluateOnNewDocument', {
    source: `localStorage.setItem('cveque-environment', JSON.stringify({
      format: 'cveque-environment',
      version: 1,
      systems: ${JSON.stringify(systems)},
    }))`,
  });
  await pg.send('Page.reload');
}

export default async function ({ open, check, servers, ports }) {
  {
    // --- the lede says whose CVEs these are, in every layout and period ----
    const pg = await open(servers.main + '/?theme=light');
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      const goto = async (hash, period) => {
        await pg.ev(`window.location.hash = ${JSON.stringify(hash)}`);
        await waitFor(
          pg,
          `document.getElementById('latest-when') && document.getElementById('latest-when').value === ${JSON.stringify(period)}`,
          15000
        );
        await sleep(200);
      };
      // every layout, and every period: the line starts the same way
      for (const [hash, period] of [
        ['#latest/levels/week', 'week'],
        ['#latest/levels/month', 'month'],
        ['#latest/levels/year', 'year'],
        ['#latest/rank/year', 'year'],
        ['#latest/saas/week', 'week'],
        ['#latest/saas/year', 'year'],
        ['#latest/app/month', 'month'],
        ['#latest/deps/week', 'week'],
        ['#latest/office/year', 'year'],
      ]) {
        await goto(hash, period);
        const lede = await pg.ev(`document.getElementById('latest-lede').textContent`);
        check(
          'the lede says "Worldwide" at ' + hash,
          /^Updated \d+ [A-Z][a-z]+( \d{4})?\. Worldwide: new, or newly attacked, since /.test(lede) && lede.includes('Attacked ones first'),
          lede
        );
      }
      // a layout that opened on the year by the page's own choice says why
      await pg.ev(`window.location.hash = '#latest/saas'`);
      await sleep(300);
      const autoLede = await pg.ev(`document.getElementById('latest-lede').textContent`);
      check(
        'a layout that opened on the year says why',
        autoLede.endsWith('A year, because one week is too thin for this picture.'),
        autoLede
      );
      // a period that was chosen says nothing, and the week never says it
      await goto('#latest/saas/year', 'year');
      const chosen = await pg.ev(`document.getElementById('latest-lede').textContent`);
      check('a period that was chosen says nothing', !chosen.includes('A year, because'), chosen);
      await goto('#latest/levels', 'week');
      const week = await pg.ev(`document.getElementById('latest-lede').textContent`);
      check('the week never says the year sentence', !week.includes('A year, because'), week);
    } finally {
      pg.close();
    }
  }

  {
    // --- the attacked CVEs to check by hand stand on the menu and the page --
    const pg = await open(servers.main + '/?debug&theme=light#environment', { w: 1440, h: 1000 });
    try {
      await seed(pg, DRAW_HAND);
      await waitFor(pg, `document.querySelectorAll('.fix-hand .fix-cve').length > 0`, 15000);
      await sleep(600);
      const nav = await pg.ev(`(() => {
        const link = document.getElementById('nav-env');
        const count = document.getElementById('nav-env-count');
        return { text: count.textContent, hidden: count.hidden, label: link.getAttribute('aria-label') };
      })()`);
      check(
        'the menu shows the attacked ones to check as "?" with the count',
        nav.hidden === false && nav.text === '?4',
        JSON.stringify(nav)
      );
      check(
        'the menu names them for the screen reader',
        nav.label === 'Your environment, 4 attacked CVEs to check by hand',
        String(nav.label)
      );
      // on the first page, one line under the headline, with the link
      await pg.ev(`window.location.hash = '#latest'`);
      await waitFor(pg, `document.body.dataset.view === 'latest'`);
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      await sleep(300);
      const line = await pg.ev(`(() => {
        const el = document.getElementById('latest-hand');
        const a = el ? el.querySelector('a') : null;
        return { hidden: el ? el.hidden : null, text: el ? el.textContent : '', href: a ? a.getAttribute('href') : null };
      })()`);
      check(
        'the first page says the attacked CVEs may hit your systems',
        line.hidden === false && line.text === '4 attacked CVEs may hit your systems: check by hand.',
        JSON.stringify(line)
      );
      check('the line links to "Your environment"', line.href === '#environment', String(line.href));
      // the phone at 390: the menu holds one line with the "?" badge, and the
      // line stands under the headline without pushing the page sideways
      await pg.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
      await sleep(400);
      const phone = await pg.ev(`(() => {
        const links = [...document.querySelectorAll('.viewnav a')].map((a) => Math.round(a.getBoundingClientRect().height));
        const count = document.getElementById('nav-env-count');
        const line = document.getElementById('latest-hand');
        return {
          links,
          badge: count.textContent,
          badgeHidden: count.hidden,
          lineHidden: line.hidden,
          lineText: line.textContent,
          scrollX: document.documentElement.scrollWidth - window.innerWidth,
        };
      })()`);
      check(
        'the menu holds one line at phone width with the "?" badge',
        phone.links.every((h) => h <= 48) && phone.badge === '?4' && phone.badgeHidden === false && phone.scrollX <= 0,
        JSON.stringify(phone)
      );
      check(
        'the line stands under the headline at phone width',
        phone.lineHidden === false && phone.lineText === '4 attacked CVEs may hit your systems: check by hand.',
        JSON.stringify(phone)
      );
    } finally {
      pg.close();
    }
  }

  {
    // --- nothing stands without a saved environment -------------------------
    const fresh = await open(servers.main + '/#latest', { w: 390, h: 844 });
    try {
      await waitFor(fresh, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await sleep(600);
      const none = await fresh.ev(`(() => {
        const line = document.getElementById('latest-hand');
        const count = document.getElementById('nav-env-count');
        return { lineHidden: line.hidden, badgeHidden: count.hidden, scrollX: document.documentElement.scrollWidth - window.innerWidth };
      })()`);
      check(
        'nothing stands without a saved environment',
        none.lineHidden === true && none.badgeHidden === true && none.scrollX <= 0,
        JSON.stringify(none)
      );
    } finally {
      fresh.close();
    }
  }

  {
    // --- the submit says what was made of the text --------------------------
    const pg = await open(servers.main + '/?debug#latest');
    try {
      await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'wordpres'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(pg, `!document.getElementById('latest-listbox').hidden`, 8000);
      const opt = await pg.ev(`document.getElementById('latest-listbox').textContent`);
      check('the field suggests WordPress for "wordpres"', /WordPress/.test(opt), opt.slice(0, 80));
      // the submit without a chosen suggestion: no arrow key was pressed
      const active = await pg.ev(`document.getElementById('latest-q').getAttribute('aria-activedescendant')`);
      check('no suggestion is chosen', active === null, String(active));
      await pg.ev(`document.getElementById('latest-q').form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }))`);
      await waitFor(pg, `document.body.dataset.view === 'environment'`, 8000);
      const joined = await waitFor(
        pg,
        `[...document.querySelectorAll('#run-list .sys')].some((r) => /WordPress/.test(r.textContent))`,
        8000
      );
      check('the submit adds WordPress without a chosen suggestion', joined);
      const said = await waitFor(
        pg,
        `document.getElementById('env-effect-text').textContent.includes('Added WordPress for "wordpres".')`,
        8000
      );
      const effect = await pg.ev(`document.getElementById('env-effect-text').textContent`);
      check('the line says what was made of the text', said && effect.includes('Added WordPress for "wordpres".'), effect);
      const undo = await pg.ev(`document.getElementById('env-undo').hidden === false`);
      check('the Undo stands beside it', undo === true);

      // typed fast, with Enter before the list follows: never the product of
      // the words before; and GitLab, whose kind is called "repo" as a line of
      // a GitHub repo is, joins as a system
      const names = () => pg.ev(`JSON.stringify(window.__cpv.store.state.drawing.systems.map((s) => s.name))`);
      for (const [first, then, name] of [['wordpres', 'nginx', 'nginx'], ['nginx', 'gitlab', 'GitLab']]) {
        await pg.ev(`window.location.hash = '#latest'`);
        await waitFor(pg, `document.body.dataset.view === 'latest'`, 8000);
        const type = (text) =>
          pg.ev(`(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = ${JSON.stringify(text)}; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await type(first);
        await waitFor(pg, `!document.getElementById('latest-listbox').hidden && !!document.getElementById('latest-listbox').textContent`, 8000);
        await type(then);
        await pg.key('Enter');
        const there = await waitFor(pg, `window.__cpv.store.state.drawing.systems.some((s) => s.name === '${name}')`, 8000);
        check('"' + then + '" typed over "' + first + '" with a quick Enter adds ' + name, there, await names());
      }
      const wps = JSON.parse(await names()).filter((n) => /WordPress/.test(n)).length;
      check('and WordPress stands there once only', wps === 1, await names());

      // the same in the field of the environment page's list
      await waitFor(pg, `document.body.dataset.view === 'environment'`, 8000);
      const typeIn = (text) =>
        pg.ev(`(() => { const q = document.getElementById('add-q'); q.focus(); q.value = ${JSON.stringify(text)}; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await pg.ev(`(() => { const b = [...document.querySelectorAll('button')].find((n) => n.textContent.trim() === 'Lists' && n.offsetParent); if (b) b.click(); })()`);
      await typeIn('nginx');
      await waitFor(pg, `!document.getElementById('add-listbox').hidden && /nginx/i.test(document.getElementById('add-listbox').textContent)`, 8000);
      await typeIn('jenkins');
      await pg.key('Enter');
      const quick = await waitFor(pg, `window.__cpv.store.state.drawing.systems.some((s) => s.name === 'Jenkins')`, 8000);
      const nginx = JSON.parse(await names()).filter((n) => n === 'nginx').length;
      check('a quick Enter in the add field takes the text as it stands', quick && nginx === 1, await names());
    } finally {
      pg.close();
    }
  }

  {
    // --- while a system waits, the line says "Still counting." --------------
    // its own dev server with E2E_SLOW=4: three hundred milliseconds on every
    // ask of the data, as a slow machine does
    const port = await getFreePort();
    const server = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--mock', '--port=' + port], {
      stdio: 'ignore',
      env: { ...process.env, E2E_SLOW: '4', CVEQUE_EXPORT: '' },
    });
    let base = null;
    for (let i = 0; i < 60; i++) {
      try {
        await fetch('http://127.0.0.1:' + port + '/data/index.json');
        base = 'http://127.0.0.1:' + port;
        break;
      } catch {
        await sleep(120);
      }
    }
    check('the slow server starts', base !== null, String(port));
    if (base) {
      const pg = await open(base + '/?debug#environment', { w: 1440, h: 1000 });
      try {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
        await pg.ev(`document.getElementById('empty-example').click()`);
        // while a system waits, the first line says "Still counting." and no
        // count sentence; when the answers land, the numbers stand again
        let sawWaiting = false;
        let saidSo = false;
        for (let i = 0; i < 300; i++) {
          const st = await pg.ev(`(() => {
            const s = window.__cpv && window.__cpv.store && window.__cpv.store.state;
            return {
              ready: !!(s && s.summary),
              waiting: s && s.summary ? (s.summary.systems || {}).waiting || 0 : 0,
              line: document.getElementById('env-effect-text') ? document.getElementById('env-effect-text').textContent : '',
            };
          })()`);
          if (st.ready && st.waiting > 0) {
            sawWaiting = true;
            if (st.line.startsWith('Still counting.') && !/CVEs (in your systems|to check)/.test(st.line)) saidSo = true;
          } else if (sawWaiting && st.ready) {
            break;
          }
          await sleep(100);
        }
        check('the line says "Still counting." while a system waits', sawWaiting && saidSo, 'saw ' + sawWaiting + ', said ' + saidSo);
        const done = await waitFor(
          pg,
          `window.__cpv && window.__cpv.store && window.__cpv.store.state.summary && window.__cpv.store.state.summary.systems.waiting === 0 && document.getElementById('env-effect-text').textContent.includes('CVEs in your systems')`,
          60000
        );
        const last = await pg.ev(`document.getElementById('env-effect-text').textContent`);
        check('the numbers stand when the counting is done', done === true, last);
      } finally {
        pg.close();
      }
      server.kill();
    }
  }
}