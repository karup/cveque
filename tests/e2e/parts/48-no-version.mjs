// Part 48: the PHP drawing without a version: the list beside the drawing
// says "Check by hand" with the CVEs to check, offers "Give PHP its version",
// the card of the system puts the attacked ones first, and a version typed
// makes the list follow. PHP is added from the empty drawing's field, as a
// person adds it; the mock set is the data, and no check touches the network.
// estimate: 45 seconds (the runner runs the longest parts first)

import { waitFor } from '../helpers.mjs';

// the away asks of a page: everything that is not the dev server
const away = (pg) => pg.requests.map((r) => r.url).filter((u) => !/^http:\/\/127\.0\.0\.1:/.test(u));

export default async function ({ open, check, servers }) {
  const pg = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
  try {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
    // PHP from the field of the empty drawing, without a version
    await pg.ev(`document.getElementById('empty-q').focus()`);
    await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.value = 'php'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitFor(
      pg,
      `(() => { const box = document.getElementById('empty-listbox'); const o = box.querySelector('[role=option]'); return !box.hidden && !!o && o.textContent.startsWith('PHP'); })()`,
      15000
    );
    await pg.key('Enter');
    await waitFor(pg, `!document.getElementById('env-work').hidden`, 15000);
    // the add opens the card of the new system with the cursor in its Version
    // field, as every add does
    const opened = await waitFor(
      pg,
      `!document.getElementById('map-card').hidden && document.activeElement && document.activeElement.dataset && document.activeElement.dataset.focusKey === 'card-ver-t2'`,
      10000
    );
    check('the add opens the card of PHP with the cursor in its Version field', opened);
    // the lookup ends and the state stands still
    const settled = await waitFor(
      pg,
      `(() => { const all = [...window.__cpv.store.state.systemInfo.values()]; return all.length > 0 && all.every((i) => !['waiting', 'checking'].includes(i.state)); })()`,
      30000
    );
    check('the lookup of PHP ends', settled);
    // close the card, so the list beside the drawing stands
    await pg.ev(`document.querySelector('#map-card .map-card-close').click()`);
    await waitFor(pg, `document.getElementById('map-card').hidden`, 10000);

    // the list says what stands: the CVEs to check by hand
    const titled = await waitFor(
      pg,
      `document.getElementById('map-first-title') && document.getElementById('map-first-title').textContent === 'Check by hand'`,
      30000
    );
    check('the list beside the drawing says "Check by hand" for the CVEs to check', titled);
    const why = await pg.ev(`(document.querySelector('#map-first .map-first-why') || {}).textContent`);
    check(
      'the line says the version decides the rows',
      why === 'These are attacked or urgent. Whether they hit you depends on your version.',
      String(why)
    );

    // the rows: the P1+ and P1 of the unsure list, in its order, the CVEs the
    // certain findings hold left out
    const expected = await pg.ev(`(() => {
      const st = window.__cpv.store.state;
      const held = new Set(st.findings.map((r) => r.cve));
      return (st.unsure || [])
        .filter((r) => (r.priority === 'P1+' || r.priority === 'P1') && !held.has(r.cve))
        .map((r) => r.cve);
    })()`);
    const shown = await pg.ev(`[...document.querySelectorAll('#map-first .map-first-row .map-first-idline b')].map((b) => b.textContent)`);
    check(
      'the rows are the P1+ and P1 to check by hand, in the order of the store',
      expected.length > 0 && JSON.stringify(shown) === JSON.stringify(expected),
      JSON.stringify({ expected, shown })
    );

    // the quiet part of every row: the system and "check by hand", never a day
    const quids = await pg.ev(`(() => {
      const rows = [...document.querySelectorAll('#map-first .map-first-row')];
      return {
        wheres: rows.map((r) => { const mid = r.querySelector('.map-first-mid'); return mid && mid.children[1] ? mid.children[1].textContent : null; }),
        anyDays: rows.some((r) => /\\bdays\\b/.test(r.textContent)),
      };
    })()`);
    check(
      'the quiet part of every row says "PHP · check by hand", never a deadline',
      quids.wheres.length > 0 && quids.wheres.every((w) => w === 'PHP · check by hand') && !quids.anyDays,
      JSON.stringify(quids)
    );

    // the button that asks for the version of the system
    const btn = await pg.ev(`(() => {
      const b = document.querySelector('#map-first .map-first-asks button');
      return b ? { text: b.textContent, key: b.dataset.focusKey, n: document.querySelectorAll('#map-first .map-first-asks button').length } : null;
    })()`);
    check(
      'one button asks for the version of PHP',
      !!btn && btn.text === 'Give PHP its version' && btn.n === 1 && btn.key === 'first-ver-t2',
      JSON.stringify(btn)
    );

    // the press: the system stands selected and the focus in its Version field
    await pg.ev(`document.querySelector('#map-first .map-first-asks button').click()`);
    const picked = await waitFor(
      pg,
      `!document.getElementById('map-card').hidden && document.activeElement && document.activeElement.dataset && document.activeElement.dataset.focusKey === 'card-ver-t2'`,
      10000
    );
    check('the press selects the system and the focus stands in its Version field', picked);

    // the card of the system: the attacked CVEs to check stand first
    const card = await pg.ev(`(() => {
      const st = window.__cpv.store.state;
      const first = document.querySelector('#map-card .map-first-row');
      const id = first ? first.querySelector('.map-first-idline b') : null;
      const pr = first ? first.querySelector('.visually-hidden') : null;
      const hand = (st.unsure || []).find((r) => r.cve === (id && id.textContent));
      return { cve: id ? id.textContent : null, pr: pr ? pr.textContent : null, attacked: hand ? hand.attacked : null, sure: hand ? hand.sure : null };
    })()`);
    check(
      'the first row of the card is an attacked one',
      card.cve === 'CVE-2026-109618' && card.pr === 'P1+' && card.attacked === true && card.sure === false,
      JSON.stringify(card)
    );

    // a version typed: the lookup answers again and the list follows
    await pg.ev(`(() => { const i = document.querySelector('#map-card [data-focus-key="card-ver-t2"]'); i.value = '8.1.20'; i.dispatchEvent(new Event('change')); })()`);
    const judged = await waitFor(
      pg,
      `(() => { const all = [...window.__cpv.store.state.systemInfo.values()]; return all.length > 0 && all.every((i) => !['waiting', 'checking'].includes(i.state)) && window.__cpv.store.state.findings.some((r) => r.priority === 'P1+'); })()`,
      30000
    );
    check('the version is judged', judged);
    await pg.ev(`document.querySelector('#map-card .map-card-close').click()`);
    const follow = await waitFor(
      pg,
      `document.getElementById('map-first-title') && document.getElementById('map-first-title').textContent === 'Fix first'`,
      10000
    );
    check('the list follows the version and says "Fix first"', follow);
    const after = await pg.ev(`(() => {
      const st = window.__cpv.store.state;
      const urgent = st.findings.filter((r) => r.priority === 'P1+' || r.priority === 'P1').map((r) => r.cve);
      const shown = [...document.querySelectorAll('#map-first .map-first-row .map-first-idline b')].map((b) => b.textContent);
      return { urgent, shown, asks: document.querySelectorAll('#map-first .map-first-asks button').length };
    })()`);
    check(
      'the rows are the certain urgent ones, and no version is asked any more',
      after.urgent.length > 0 && JSON.stringify(after.shown) === JSON.stringify(after.urgent) && after.asks === 0,
      JSON.stringify(after)
    );
    check('the part asks no other host', away(pg).length === 0, away(pg).join('|'));
  } finally {
    pg.close();
  }

  // the same system, added in the bar at the bottom and through the field:
  // one drawing, one set of priorities
  const settledNow = `(() => { const st = window.__cpv.store.state; const all = [...st.systemInfo.values()]; return st.drawing.systems.length === 2 && all.length > 0 && all.every((i) => !['waiting', 'checking'].includes(i.state)); })()`;
  const seen = `(() => { const st = window.__cpv.store.state; const net = st.drawing.systems.find((s) => s.kind === 'internet'); const rows = (l) => l.map((r) => r.cve + ' ' + r.priority + ' ' + r.exposed).sort(); return JSON.stringify({ uses: net.uses, sure: rows(st.findings), hand: rows(st.unsure) }); })()`;
  const answers = [];
  for (const way of ['field', 'bar']) {
    const two = await open(servers.main + '/?debug#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(two, `!document.getElementById('env-empty').hidden`, 15000);
      if (way === 'field') {
        await two.ev(`(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'php'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await waitFor(
          two,
          `(() => { const o = document.querySelector('#empty-listbox [role=option]'); return !!o && o.textContent.startsWith('PHP'); })()`,
          15000
        );
        await two.key('Enter');
      } else {
        await two.ev(`[...document.querySelectorAll('#env-empty button')].find((b) => /empty/i.test(b.textContent)).click()`);
        await waitFor(two, `[...document.querySelectorAll('.dock-chip')].some((c) => c.textContent.trim() === 'PHP')`, 15000);
        await two.ev(`[...document.querySelectorAll('.dock-chip')].find((c) => c.textContent.trim() === 'PHP').click()`);
      }
      await waitFor(two, settledNow, 30000);
      answers.push(await two.ev(seen));
    } finally {
      two.close();
    }
  }
  check('PHP pressed in the bar stands on the internet', JSON.parse(answers[1]).uses.length === 1, answers[1].slice(0, 80));
  check('the bar and the field give the same CVEs with the same priorities', answers[0] === answers[1]);
}
