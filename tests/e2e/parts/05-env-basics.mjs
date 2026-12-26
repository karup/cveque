// Part 05: the environment view E1, E2 and E2b: the empty page, the example, what would help, undo, a version change, a filter and a reload; adding by keyboard only; and the Fix button on the map card.
// estimate: 28 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  {
    // --- the environment view ------------------------------------------
    // E1: the empty page, the example, what would help, undo, a version
    // change, a filter and a reload, on one page, undoing each change.
    const env = await open(servers.main + '/?debug#environment');
    try {
      await waitFor(env, `!document.getElementById('env-empty').hidden`);
      const emptyState = await env.ev(`(() => ({
        headline: document.querySelector('#env-empty h1').textContent,
        sub: document.querySelector('.env-empty-sub').textContent,
        example: !!document.getElementById('empty-example'),
        openBtn: !!document.getElementById('empty-open'),
        field: !!document.getElementById('empty-q'),
        priv: document.querySelector('.env-priv').textContent,
        scrollX: document.documentElement.scrollWidth - window.innerWidth,
      }))()`);
      check('empty page headline', emptyState.headline === 'What do you run?', emptyState.headline);
      check(
        'empty page has the sentence, field, buttons and privacy line',
        emptyState.sub.length > 0 && emptyState.example && emptyState.openBtn && emptyState.field &&
          emptyState.priv.includes('Your systems stay in this browser'),
        JSON.stringify(emptyState)
      );
      check('empty page has no sideways scroll', emptyState.scrollX <= 0, String(emptyState.scrollX));

      // the example loads and the work view shows numbers
      await env.ev(`document.getElementById('empty-example').click()`);
      await waitFor(env, `document.querySelectorAll('#fix-list .fix-cve').length > 0`);
      // the counts come after the systems: wait for the headline that names them
      await waitFor(env, `!!document.querySelector('#env-title .h-answer')`, 15000);
      await sleep(400);
      const work = await env.ev(`(() => ({
        headline: document.getElementById('env-title').textContent,
        rows: document.querySelectorAll('#run-list .sys').length,
        groups: document.querySelectorAll('#fix-list .fix-group').length,
        counters: document.querySelectorAll('.counter').length,
        hand: [...document.querySelectorAll('.counter')].some((b) => b.textContent.toLowerCase().includes('check by hand')),
      }))()`);
      check('example shows the work view with rows, groups and counters', work.rows > 0 && work.groups > 0 && work.counters >= 5, JSON.stringify(work));
      check('example headline comes from the numbers', /Fix [\d,]+ first|Nothing urgent|Which versions|Checking/.test(work.headline), work.headline);
      check('the counters include Check by hand', work.hand);

      // a guard through "What would help": open a reachable P1 system, take an offer
      await env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'GitLab'); r.querySelector('.sys-open').click(); })()`);
      await sleep(300);
      const helpBtn = await env.ev(`(() => { const b = document.querySelector('.sys-help .btn'); return b ? b.textContent : null; })()`);
      check('an open system offers what would help', !!helpBtn, String(helpBtn));
      if (helpBtn) {
        await env.ev(`document.querySelector('.sys-help .btn').click()`);
        await sleep(700);
        const guarded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
        check('taking an offer adds the guard', guarded === work.rows + 1, work.rows + ' -> ' + guarded);
        await env.ev(`document.getElementById('env-undo').click()`);
        await sleep(600);
        const unguarded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
        check('undo removes the guard', unguarded === work.rows, guarded + ' -> ' + unguarded);
      }

      // a version change is registered and its undo restores the field
      const verOf = () => env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'WordPress'); return r.querySelector('.sys-ver input').value; })()`);
      const before14 = await verOf();
      await env.ev(`(() => { const r = [...document.querySelectorAll('#run-list .sys')].find((x) => x.querySelector('.sys-name').textContent === 'WordPress'); const i = r.querySelector('.sys-ver input'); i.value = '6.5'; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await sleep(1000);
      const after14 = await verOf();
      check('a version change is registered', after14 === '6.5', before14 + ' -> ' + after14);
      await env.ev(`document.getElementById('env-undo').click()`);
      await sleep(700);
      const undone14 = await verOf();
      check('undo puts the version back', undone14 === before14, after14 + ' -> ' + undone14);

      // a counter filters the fix list and marks itself pressed
      await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').click()`);
      await sleep(300);
      const filtered = await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').getAttribute('aria-pressed')`);
      check('a counter marks itself pressed', filtered === 'true', String(filtered));
      // the number in the counter counts the CVEs once, and the list
      // keeps one row per system: expand every "show more" so all matching
      // rows are on screen, then count them
      const p1plusN = await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"] .counter-n').textContent`);
      for (let i = 0; i < 40; i++) {
        const hasMore = await env.ev(`(() => { const b = document.querySelector('#fix-list .fix-more:not([data-focus-key^="less-"])'); if (b) { b.click(); return true; } return false; })()`);
        if (!hasMore) break;
        await sleep(120);
      }
      const p1plusRows = await env.ev(`document.querySelectorAll('#fix-list .fix-cve').length`);
      const p1plusOnce = await env.ev(`String(window.__cpv.store.state.summary.p1plus)`);
      check(
        'the P1+ counter counts the CVEs once and the list keeps the rows',
        p1plusN.replace(/,/g, '') === p1plusOnce && p1plusRows >= p1plusOnce,
        p1plusN + ' vs ' + p1plusRows + ' vs ' + p1plusOnce
      );
      await env.ev(`document.querySelector('[data-focus-key="filter-p1plus"]').click()`);
      await sleep(300);

      // reload keeps the environment
      await env.send('Page.reload');
      await waitFor(env, `!document.getElementById('env-work').hidden && document.querySelectorAll('#run-list .sys').length > 0`);
      const reloaded = await env.ev(`document.querySelectorAll('#run-list .sys').length`);
      check('reload keeps the environment', reloaded === work.rows, work.rows + ' -> ' + reloaded);
      const envLog = env.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the environment page', envLog.length === 0, envLog.join(' | '));
    } finally {
      env.close();
    }
  }

  {
    // E2: adding by keyboard only, on a fresh empty page
    const kb = await open(servers.main + '/#environment');
    try {
      await waitFor(kb, `!document.getElementById('env-empty').hidden`);
      // the version field lives in the lists; the keyboard flow uses them
      await kb.ev(`document.getElementById('form-lists').click()`);
      await kb.ev(`document.getElementById('empty-q').focus()`);
      await kb.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(kb, `document.querySelectorAll('#empty-listbox [role=option]').length > 0`);
      await kb.key('ArrowDown');
      await kb.key('Enter');
      await waitFor(kb, `!document.getElementById('env-work').hidden`);
      const kbState = await kb.ev(`(() => ({
        rows: document.querySelectorAll('#run-list .sys').length,
        focus: document.activeElement && document.activeElement.tagName,
        isVersion: document.activeElement && document.activeElement.closest('.sys-ver') !== null,
      }))()`);
      check('keyboard-only add makes a system', kbState.rows === 1, JSON.stringify(kbState));
      check('the cursor lands in the version field', kbState.isVersion === true, JSON.stringify(kbState));
    } finally {
      kb.close();
    }
  }

  {
    // E2b: the Fix button on the map card sets the version as text and the
    // count of CVEs goes down (point 1). The recorded example company has a
    // Tomcat with CVEs the library knows a fix for, so its card names the
    // update and the repairs, and the Fix acts on the drawing the run made.
    const fixPage = await open(servers.main + '/#environment');
    try {
      await waitFor(fixPage, `!document.getElementById('env-empty').hidden`);
      await fixPage.ev(`document.getElementById('empty-example').click()`);
      await waitFor(fixPage, `document.querySelectorAll('#run-list .sys').length > 0`);
      await sleep(400);
      await fixPage.ev(`document.getElementById('env-run').click()`);
      await waitFor(fixPage, `document.getElementById('nav-env-count').textContent !== ''`);
      await sleep(500);
      const countBefore = await fixPage.ev(`Number(document.getElementById('nav-env-count').textContent.replace(/,/g, ''))`);
      // open the map card of the example Tomcat and take its Fix
      await fixPage.ev(`(() => { const t = [...document.querySelectorAll('#map-area .tile')].find((x) => (x.getAttribute('aria-label') || '').startsWith('Tomcat')); t.click(); })()`);
      await waitFor(fixPage, `!!document.querySelector('.map-card-fix')`);
      const fixCard = await fixPage.ev(`(() => {
        const fix = document.querySelector('.map-card-fix');
        const to = fix.querySelector('.map-card-fix-to');
        const rep = fix.querySelector('.map-card-fix-repairs');
        const btn = [...fix.querySelectorAll('button')].find((b) => b.textContent === 'Fix');
        return { to: to ? to.textContent : '', rep: rep ? rep.textContent : '', hasBtn: !!btn };
      })()`);
      check(
        'the map card names the update and the repairs',
        /Update to \d/.test(fixCard.to) && /all \d+|of \d+/.test(fixCard.rep) && fixCard.hasBtn,
        JSON.stringify(fixCard)
      );
      await fixPage.ev(`(() => { const fix = document.querySelector('.map-card-fix'); const btn = [...fix.querySelectorAll('button')].find((b) => b.textContent === 'Fix'); btn.click(); })()`);
      await sleep(1500);
      const countAfter = await fixPage.ev(`Number(document.getElementById('nav-env-count').textContent.replace(/,/g, ''))`);
      const stored = await fixPage.ev(`(() => {
        const raw = localStorage.getItem('cveque-environment');
        const d = JSON.parse(raw);
        const t = d.systems.find((s) => s.name === 'Tomcat');
        return t ? { version: t.version, type: typeof t.version } : { version: null, type: 'missing' };
      })()`);
      check('the Fix stores the version as text', stored.type === 'string' && /^\d/.test(stored.version), JSON.stringify(stored));
      check('the Fix lowers the count of CVEs', countAfter < countBefore, countBefore + ' -> ' + countAfter);
    } finally {
      fixPage.close();
    }
  }
}
