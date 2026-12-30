// The empty environment: what most visitors see first. A headline, one
// sentence, the "Add a system" field, the two ways to start (an example
// company or a file), and the one line on privacy. Adding the first system,
// loading the example or opening a file all move the page to the work view.

import { fmtInt } from './dom.js';
import { createCombobox } from './combobox.js';
import { askWhich } from './options.js';

export function createEmpty(ctx) {
  const $ = (id) => document.getElementById(id);

  // The one field: a product search that adds the first system. The empty
  // field opens the common stacks, so minChars is 0 and a focus on
  // an empty field asks for them; picking a stack adds the whole stack.
  // `ask` makes Enter ask which product it is when the first answer is a
  // guess, and the question is said aloud in the live region the page has.
  const combo = createCombobox({
    input: $('empty-q'),
    listbox: $('empty-listbox'),
    search: (text) => ctx.searchProducts(text, { addFree: true, stacks: true }),
    pick: (option) => {
      ctx.addFromOption(option);
      $('empty-q').value = '';
      combo.close();
    },
    minChars: 0,
    ask: askWhich,
    announce: ctx.say,
  });

  // the empty field opens the list of the common stacks on focus
  $('empty-q').addEventListener('focus', () => {
    if (!$('empty-q').value) combo.update();
  });

  $('empty-example').addEventListener('click', () => ctx.loadExample());
  $('empty-open').addEventListener('click', () => ctx.openFile());
  // the drawing with only the internet in it, to drag into
  $('empty-blank').addEventListener('click', () => ctx.startBlank());

  // Without systems the page still says which CVEs matter: the ones to fix
  // first in the world this week, the same rows as the first page. The rows of
  // the products the person does not have are out, and the count
  // counts the rows that stand. The list is drawn again when the list of the
  // hidden products changes (a hide, a Show, a Show all, an Undo, another
  // tab), and not on every render.
  let filled = false;
  let filledKey = null; // the hidden products the world list was drawn from
  function fillWorld(world) {
    if (!world || !(world.first || []).length || !ctx.fillWorld) return;
    const key = ctx.notMine ? JSON.stringify(ctx.notMine.read()) : '';
    if (filled && filledKey === key) return;
    filled = true;
    filledKey = key;
    const shownCount = ctx.fillWorld($('env-world-rows'), world, 6);
    const total = typeof shownCount === 'number' ? shownCount : world.first_total || world.first.length;
    $('env-world-count').textContent = fmtInt(total);
    $('env-world-all').textContent = 'See all ' + fmtInt(total);
    $('env-world').hidden = false;
    $('env-empty').classList.add('with-world');
  }

  function render(_st) {
    fillWorld(ctx.world());
    // the panel is static; the field says the same words as the dock's field
    $('empty-q').placeholder = 'Add a system';
  }

  return { render, combo };
}