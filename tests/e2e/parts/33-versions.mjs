// Part 33: the version in one text, and the "not rated yet" counter.
// estimate: 20 seconds (the runner runs the longest parts first)

import { waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // A real mouse press on the nth element of a selector, after scrolling it
  // into view, so a headless run presses what a person presses.
  const pressAt = async (pg, selector, index = 0) => {
    const box = await pg.ev(`(() => {
      const list = document.querySelectorAll(${JSON.stringify(selector)});
      const el = list[${index}];
      if (!el) return null;
      el.scrollIntoView({ block: 'nearest' });
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    if (!box) return false;
    await pg.mouse('mouseMoved', box.x, box.y);
    await pg.mouse('mousePressed', box.x, box.y);
    await pg.mouse('mouseReleased', box.x, box.y);
    return true;
  };

  {
    // --- the version in one text, and the "not rated yet" counter -----------
    // "nginx 1.25.3" is no product name: the field offers the product with
    // the version behind its name, and the pick adds the system with that
    // version, by keyboard and by a real mouse press. "log4j 2" ends in a
    // lone digit, which is no version: the hits of the text without it are
    // offered with no version set. And the "not rated yet" counter
    // stands only when there are CVEs the data has not rated, which the mock
    // set never has.

    // Part 1: the add field ("Add a system") takes "nginx 1.25.3" by keyboard.
    const pg73a = await open(servers.main + '/?theme=light&debug#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73a, `!document.getElementById('env-empty').hidden`);
      await pg73a.ev(`document.getElementById('empty-q').focus()`);
      await pg73a.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'nginx 1.25.3'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offered = await waitFor(
        pg73a,
        `(() => {
          const o = document.querySelector('#empty-listbox [role=option]');
          return !!o && o.textContent.indexOf('nginx 1.25.3') === 0;
        })()`,
        8000
      );
      check('the version in one text is offered as the product with its version', offered);
      await pg73a.key('Enter');
      const joinedA = await waitFor(pg73a, `!document.getElementById('env-work').hidden`, 9000);
      const sysA = await pg73a.ev(`(() => {
        const s = window.__cpv.store.state.drawing.systems.find((x) => x.kind === 'nginx');
        return s ? { name: s.name, version: s.version } : null;
      })()`);
      check(
        'Enter adds the system with the version the text carried',
        joinedA && !!sysA && sysA.version === '1.25.3',
        JSON.stringify(sysA)
      );
      const effectA = await pg73a.ev(`document.getElementById('env-effect-text').textContent`);
      check('the sentence says what was added', /nginx added/.test(effectA), effectA);
      // the mock set rates every CVE it knows: with nothing to rate, the
      // "not rated yet" counter stands nowhere, whatever the drawing holds
      await waitFor(pg73a, `(window.__cpv.store.state.findings || []).length > 0`, 9000);
      const noUnscored = await pg73a.ev(`!document.querySelector('[data-focus-key="filter-unscored"]')`);
      check('the "not rated yet" counter stands only when there are CVEs to rate', noUnscored);
      const logA = pg73a.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the versioned add', logA.length === 0, logA.join(' | '));
    } finally {
      pg73a.close();
    }

    // Part 2: the first page's field takes "nginx 1.25.3" by a real mouse
    // press, and the system joins with its version, in one step.
    const pg73b = await open(servers.main + '/?theme=light&debug#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73b, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg73b.ev(`document.getElementById('latest-q').focus()`);
      await pg73b.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'nginx 1.25.3'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offeredB = await waitFor(
        pg73b,
        `(() => {
          const box = document.getElementById('latest-listbox');
          return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => o.textContent.indexOf('nginx 1.25.3') === 0);
        })()`,
        8000
      );
      check('the first page offers the version with the product name', offeredB);
      const idxB = await pg73b.ev(
        `[...document.querySelectorAll('#latest-listbox [role=option]')].findIndex((o) => o.textContent.indexOf('nginx 1.25.3') === 0)`
      );
      const pressedB = idxB >= 0 && (await pressAt(pg73b, '#latest-listbox [role=option]', idxB));
      check('the mouse press lands on the versioned option', pressedB);
      const joinedB = await waitFor(pg73b, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const sysB = await pg73b.ev(`(() => {
        const s = window.__cpv.store.state.drawing.systems.find((x) => x.kind === 'nginx');
        return s ? { name: s.name, version: s.version } : null;
      })()`);
      const effectB = await pg73b.ev(`document.getElementById('env-effect-text').textContent`);
      check(
        'the mouse press adds the system with its version, from the first page',
        joinedB && !!sysB && sysB.version === '1.25.3' && /nginx added to your systems/.test(effectB),
        JSON.stringify(sysB) + ' ' + effectB
      );
    } finally {
      pg73b.close();
    }

    // Part 3: "log4j 2" is a product name with a lone digit at the end:
    // a lone digit is no version, so the whole text finds nothing, and
    // the field offers the hits of the text without the digit, with no
    // version set. The press adds the system with no version, and the
    // sentence asks for the version as for any system without one. "Windows
    // 11" and "Office 2019" end in two or more digits, so they never reach
    // this path; versionWord takes their tail and the field answers them
    // with the version behind the name.
    const pg73c = await open(servers.main + '/?theme=light&debug#latest', { w: 1360, h: 1000 });
    try {
      await waitFor(pg73c, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
      await pg73c.ev(`document.getElementById('latest-q').focus()`);
      await pg73c.ev(`(() => { const q = document.getElementById('latest-q'); q.value = 'log4j 2'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offeredC = await waitFor(
        pg73c,
        `(() => {
          const box = document.getElementById('latest-listbox');
          return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => o.textContent.indexOf('Log4j') === 0);
        })()`,
        8000
      );
      check('the hits of the text without the lone digit are offered', offeredC);
      const noteC = await pg73c.ev(`(() => {
        const n = document.getElementById('latest-note');
        return { hidden: n.hidden, text: n.textContent };
      })()`);
      check('and the field does not say "nothing found" while it offers hits', noteC.hidden === true, JSON.stringify(noteC));
      const idxC = await pg73c.ev(
        `[...document.querySelectorAll('#latest-listbox [role=option]')].findIndex((o) => o.textContent.indexOf('Log4j') === 0)`
      );
      const pressedC = idxC >= 0 && (await pressAt(pg73c, '#latest-listbox [role=option]', idxC));
      check('the mouse press lands on the offered hit', pressedC);
      const joinedC = await waitFor(pg73c, `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`, 9000);
      const sysC = await pg73c.ev(`(() => {
        const s = window.__cpv.store.state.drawing.systems.find((x) => x.kind === 'log4j');
        return s ? { name: s.name, version: s.version || null } : null;
      })()`);
      check(
        'the press adds the system with no version, as the text carried none',
        joinedC && !!sysC && !sysC.version,
        JSON.stringify(sysC)
      );
      // the sentence asks for the version once the lookup has named CVEs for
      // the system (they may stand as "check by hand" until a version comes)
      const askedC = await waitFor(
        pg73c,
        `/Give its version/.test(document.getElementById('env-effect-text').textContent)`,
        15000
      );
      const effectC = await pg73c.ev(`document.getElementById('env-effect-text').textContent`);
      check(
        'the sentence asks for the version, as for any system without one',
        askedC,
        effectC
      );
      const logC = pg73c.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the lone-digit add', logC.length === 0, logC.join(' | '));
    } finally {
      pg73c.close();
    }
  }
}
