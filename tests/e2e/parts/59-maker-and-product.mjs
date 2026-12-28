// Part 59: a maker and a product typed together, with a version behind them:
// "oracle mysql 8.0.40" finds no product of its own, the version is cut off,
// and the text without it answers with our MySQL entry, which takes the place
// of the hit oracle:mysql that stands in its cpe list. Enter adds it to the
// drawing with the version, and the tile says MySQL. The mock set is the data,
// and no check touches the network.
// estimate: 30 seconds (the runner runs the longest parts first)

import { waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
  const pg = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
  try {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
    // type a maker and a product with a version: the whole text finds nothing,
    // the version is split off, and the text without it answers
    await pg.ev(`(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'oracle mysql 8.0.40'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    const answered = await waitFor(
      pg,
      `(() => { const box = document.getElementById('empty-listbox'); const o = box.querySelector('[role=option]'); return !box.hidden && !!o; })()`,
      15000
    );
    const first = answered ? await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`) : null;
    check(
      'the field answers "oracle mysql 8.0.40" with our MySQL, the version behind its name',
      typeof first === 'string' && first.startsWith('MySQL 8.0.40'),
      String(first)
    );
    // Enter adds the first choice: the drawing holds the system
    await pg.key('Enter');
    const tile = await waitFor(
      pg,
      `[...document.querySelectorAll('#map-area .tile-name')].some((n) => n.textContent === 'MySQL')`,
      15000
    );
    check('Enter adds MySQL to the drawing', tile);
    // the stored drawing carries the kind, the name and the version of the add
    const saved = await pg.ev(`(() => {
      const d = JSON.parse(localStorage.getItem('cveque-environment'));
      const sys = d.systems.find((s) => s.kind === 'mysql');
      return sys ? { name: sys.name, version: sys.version } : null;
    })()`);
    check(
      'the stored system is our MySQL with the version behind its name',
      !!saved && saved.name === 'MySQL' && saved.version === '8.0.40',
      JSON.stringify(saved)
    );
    // the add opens the card with the cursor in its Version field, which holds
    // the version the text carried
    const opened = await waitFor(
      pg,
      `!document.getElementById('map-card').hidden && !!document.querySelector('[data-focus-key="card-ver-t2"]')`,
      10000
    );
    const ver = opened ? await pg.ev(`document.querySelector('[data-focus-key="card-ver-t2"]').value`) : null;
    check('the version 8.0.40 stands in the Version field of the card', ver === '8.0.40', String(ver));
    // the line under the headline says what was made of the text
    const effect = await waitFor(
      pg,
      `/MySQL added/.test(document.getElementById('env-effect-text').textContent)`,
      9000
    );
    check('the line says MySQL was added', effect, await pg.ev(`document.getElementById('env-effect-text').textContent`));
  } finally {
    pg.close();
  }
}
