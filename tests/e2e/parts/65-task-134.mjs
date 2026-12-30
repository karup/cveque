// Part 65: the names copied from a command, a banner or a label.
// "iPhone 13": the 13 is the model of the phone and no version, the field
// offers the iPhone without one, and Enter adds the iPhone with the cursor in
// its Version field, as for a lone digit. "php7.4": the glued number falls
// apart, the field answers PHP 7.4, and Enter adds PHP with the version 7.4.
// "nginx/1.18.0": the text is a repo line to the address reader (the bare
// owner/name shape, owner nginx and name 1.18.0), and the field keeps its one
// choice for it, as every repo line does; the product answer of the cleaned
// text ("nginx 1.18.0") is checked with the real data in
// tests/strong-name-export.test.js. The mock set is the packed one; no check
// touches the network.
// estimate: 90 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

// Type a word into the "Add a system" field of the empty page and wait for its
// list to answer it, as a person does (part 64).
const typeWord = (pg, word) =>
  pg.ev(
    `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = ${JSON.stringify(
      word
    )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
  ).then(async () => {
    for (let i = 0; i < 40; i++) {
      const open = await pg.ev(
        `(() => { const box = document.getElementById('empty-listbox'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`
      );
      if (open) return true;
      await pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.focus(); i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(300);
    }
    return false;
  });

export default async function ({ open, check, servers }) {
  const base = servers.main;

  // --- "iPhone 13": the number is the model, and the page asks for the version
  {
    const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
      const answered = await typeWord(pg, 'iPhone 13');
      check('the empty page answers "iPhone 13"', answered === true);
      const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
      check(
        'the 13 is the model of the phone, not a version: the iPhone leads without one',
        /^iPhone \(iOS\)/.test(String(first)) && !/13/.test(String(first)),
        String(first).slice(0, 60)
      );
      await pg.key('Enter');
      const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
      const added = await waitFor(
        pg,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'iphone' && !s.version); })()`,
        9000
      );
      const sys = await pg.ev(
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'iphone'); return s ? { name: s.name, version: s.version ?? null } : null; })()`
      );
      check(
        'Enter adds the iPhone without a version',
        joined && added && !!sys && /iPhone/.test(String(sys.name)) && sys.version === null,
        JSON.stringify(sys)
      );
      // the page asks for the version, as for a lone digit: the add opens the
      // card with the cursor in its Version field (part 48)
      const asked = await waitFor(
        pg,
        `(() => { const a = document.activeElement; return !!(a && a.dataset && /^card-ver-/.test(a.dataset.focusKey || '')); })()`,
        10000
      );
      check('the page asks for the version of the iPhone', asked);
    } finally {
      pg.close();
    }
  }

  // --- "php7.4": the glued number falls apart, and the version stays
  {
    const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
      const answered = await typeWord(pg, 'php7.4');
      check('the empty page answers "php7.4"', answered === true);
      const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
      check(
        '"php7.4" is "php 7.4", and PHP leads with the version behind its name',
        /^PHP 7\.4/.test(String(first)),
        String(first).slice(0, 60)
      );
      await pg.key('Enter');
      const added = await waitFor(
        pg,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'php' && s.version === '7.4'); })()`,
        9000
      );
      const sys = await pg.ev(
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'php'); return s ? { name: s.name, version: s.version } : null; })()`
      );
      check('Enter adds PHP with the version 7.4', added && !!sys && sys.version === '7.4', JSON.stringify(sys));
    } finally {
      pg.close();
    }
  }

  // --- "nginx/1.18.0": a server's banner, not a repo address
  {
    const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
      const answered = await typeWord(pg, 'nginx/1.18.0');
      check('the empty page answers "nginx/1.18.0"', answered === true);
      await pg.key('Enter');
      const added = await waitFor(
        pg,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'nginx' && s.version === '1.18.0'); })()`,
        9000
      );
      check('Enter adds nginx with the version 1.18.0', added);
    } finally {
      pg.close();
    }
  }
}
