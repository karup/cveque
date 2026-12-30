// Part 56: task 113, a maker's name finds the maker's products. In "Add a
// system" the first suggestion is what Enter takes: "onlyoffice" must lead
// with the maker's Document Server (21 CVEs), not with the small product
// onlyoffice:onlyoffice (4 CVEs) that the old order put first because its
// product name equals the word. The mock set holds both rows already, so no
// set is extended. The check types the maker's name, presses Enter (which asks,
// task 136: a maker alone is a guess), presses Enter again and reads which
// system stands in the drawing. No check touches the network.
// estimate: 30 seconds

import { waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers }) {
  const pg = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
  try {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
    // Type the maker's name in the add field of the empty drawing and wait for
    // the list to answer it, as a person does.
    const answered = await pg.ev(
      `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'onlyoffice'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
    ).then(() =>
      waitFor(
        pg,
        `(() => { const box = document.getElementById('empty-listbox'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`,
        15000
      )
    );
    check('the field answers "onlyoffice"', answered === true);
    // The box: the maker's big product first, under the products head, for no
    // built-in thing holds the word.
    const box = await pg.ev(`(() => {
      const box = document.getElementById('empty-listbox');
      const o = box.querySelector('[role=option]');
      return {
        first: o ? o.textContent : '',
        heads: [...box.querySelectorAll('.combo-group')].map((h) => h.textContent),
      };
    })()`);
    check(
      'the maker\'s big product leads the field',
      /^Document Server/.test(box.first),
      box.first.slice(0, 60)
    );
    check(
      'the box holds one head over the products',
      box.heads.join(',') === 'More products',
      JSON.stringify(box.heads)
    );
    // Task 136: the maker's name is a guess, so Enter never adds it alone. The
    // first Enter asks which product it is and adds nothing; the second takes
    // the first suggestion, and the drawing holds the product.
    await pg.key('Enter');
    const asked = await waitFor(
      pg,
      `(() => { const line = document.querySelector('#empty-listbox .combo-ask'); return !!line && line.textContent === 'Which one do you have?'; })()`,
      8000
    );
    const untouched = await pg.ev(`(() => !document.getElementById('env-empty').hidden)()`);
    check('the first Enter on the maker asks which product it is', asked && untouched);
    await pg.key('Enter');
    const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
    const names = await pg.ev(`[...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent)`);
    check(
      'the second Enter puts the maker\'s Document Server in the drawing, not the small product',
      joined && names.includes('Document Server') && !names.includes('Onlyoffice'),
      JSON.stringify(names)
    );
  } finally {
    pg.close();
  }
}
