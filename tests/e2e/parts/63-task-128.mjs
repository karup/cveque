// Part 63: task 128, the version of a package, the page's twin of the
// library's rule. Two browser checks on the shared mock set, which holds the
// knowledge as the library names it: the iPhone entry is "iPhone (iOS)" with
// the alias "ios", so "ios 17.4" adds the iPhone with the version 17.4; and a
// system with a package version ("apache 2.4.48-1ubuntu4", a CVE that reaches
// up to 2.4.48) shows CVE-2021-40438 under "Check by hand" instead of
// nowhere, because the package part of the version is not the program's.
// estimate: 40 seconds (the runner runs the longest parts first)

import { waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
  // --- "ios 17.4" adds the iPhone with the version -------------------------
  {
    const pg = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`);
      await pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'ios 17.4'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      const offered = await waitFor(
        pg,
        `(() => { const o = document.querySelector('#empty-listbox [role=option]'); return !!o && o.textContent.indexOf('iPhone (iOS) 17.4') === 0; })()`,
        8000
      );
      check('the field offers the iPhone with the version', offered);
      await pg.key('Enter');
      const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
      const added = await waitFor(
        pg,
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'iphone'); return !!s && s.version === '17.4' && s.name === 'iPhone (iOS)'; })()`,
        9000
      );
      const sys = await pg.ev(
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'iphone'); return s ? { name: s.name, version: s.version } : null; })()`
      );
      check(
        'Enter on "ios 17.4" adds the iPhone with the version 17.4',
        joined && added,
        JSON.stringify(sys)
      );
    } finally {
      pg.close();
    }
  }

  // --- a package version shows the CVE under "check by hand" ----------------
  {
    const pg = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`);
      await pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'apache 2.4.48-1ubuntu4'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      const offered = await waitFor(
        pg,
        `(() => { const o = document.querySelector('#empty-listbox [role=option]'); return !!o && o.textContent.indexOf('Apache HTTP 2.4.48-1ubuntu4') === 0; })()`,
        8000
      );
      check('the field offers Apache with the package version', offered);
      await pg.key('Enter');
      const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
      // CVE-2021-40438 reaches up to 2.4.48: the package version is not
      // outside a row that holds the version it packages, and the CVE stands
      // under "Check by hand" instead of nowhere
      const hand = await waitFor(
        pg,
        `(() => [...document.querySelectorAll('.fix-hand .fix-cve')].some((n) => n.textContent.includes('CVE-2021-40438')))()`,
        15000
      );
      check('the package version shows CVE-2021-40438 under "Check by hand"', joined && hand);
    } finally {
      pg.close();
    }
  }
}
