// Part 52: task 106, a version with a patch in "Your environment". A person
// adds a system whose version carries a patch ("2.4.6p15", the form of the
// OpenSSH "9.7p1" and the Adobe Commerce "2.4.7-p3" the description names),
// by a real mouse press on the offered product. The data repairs that CVE at
// an earlier patch (the rows of CVE-2026-34648 name the patches up to p14 of
// 2.4.6), so the version is past the repair: the lookup answers it "no", and
// the CVE is not shown as "check by hand" - the patch rule reads it against
// the base, where the old rules left it a maybe. The data is the mock set, so
// no check touches the network.
// estimate: 40 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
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
    const pg = await open(servers.main + '/?theme=light&debug#environment', { w: 1360, h: 1000 });
    try {
      // The add field takes "magento 2.4.6p15": the whole text is no product
      // name, its last word is a version, so the product is offered with the
      // version behind its name.
      await waitFor(pg, `!document.getElementById('env-empty').hidden`);
      await pg.ev(`document.getElementById('empty-q').focus()`);
      await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'magento 2.4.6p15'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      const offered = await waitFor(
        pg,
        `(() => { const o = [...document.querySelectorAll('#empty-listbox [role=option]')]; return o.some((x) => x.textContent.indexOf('2.4.6p15') !== -1); })()`,
        8000
      );
      check('the field offers magento with the patch version', offered);
      const idx = await pg.ev(
        `[...document.querySelectorAll('#empty-listbox [role=option]')].findIndex((x) => x.textContent.indexOf('2.4.6p15') !== -1)`
      );
      const pressed = idx >= 0 && (await pressAt(pg, '#empty-listbox [role=option]', idx));
      check('the mouse press lands on the offered product', pressed, 'index ' + idx);
      // the system joins with the version the text carried
      const added = await waitFor(
        pg,
        `(() => { const s = window.__cpv.store.state.drawing.systems.find((x) => x.version === '2.4.6p15'); return !!s; })()`,
        9000
      );
      check('the press adds the system with the patch version', added);
      // the lookup judges the system: some CVEs stand as affected, so the
      // absence of CVE-2026-34648 below is a real "no", not an unjudged CVE
      await waitFor(pg, `(window.__cpv.store.state.findings || []).length > 0`, 15000);
      await sleep(800);
      const state = await pg.ev(`(() => {
        const st = window.__cpv.store.state;
        const sys = st.drawing.systems.find((x) => x.version === '2.4.6p15');
        if (!sys) return null;
        const hand = (st.unsure || []).filter((r) => r.system === sys.id && r.cve === 'CVE-2026-34648');
        const sure = (st.findings || []).filter((r) => r.system === sys.id && r.cve === 'CVE-2026-34648');
        const affected = (st.findings || []).filter((r) => r.system === sys.id).map((r) => r.cve);
        return { id: sys.id, version: sys.version, hand: hand.length, sure: sure.length, affected };
      })()`);
      check(
        'the system is judged with the patch version, and holds affected CVEs',
        !!state && state.version === '2.4.6p15' && state.affected.length > 0,
        JSON.stringify(state)
      );
      check(
        'CVE-2026-34648, repaired at an earlier patch, is not shown as check by hand',
        !!state && state.hand === 0,
        JSON.stringify(state)
      );
      const log = pg.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
      check('no console errors on the patch-version add', log.length === 0, log.join(' | '));
    } finally {
      pg.close();
    }
  }
}