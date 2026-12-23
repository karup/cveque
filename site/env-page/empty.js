// The empty environment: what most visitors see first. A headline, one
// sentence, the "Add a system" field, the two ways to start (an example
// company or a file), and the one line on privacy. Adding the first system,
// loading the example or opening a file all move the page to the work view.

import { fmtInt } from './dom.js';
import { createCombobox } from './combobox.js';

export function createEmpty(ctx) {
  const $ = (id) => document.getElementById(id);

  // The one field: a product search that adds the first system.
  const combo = createCombobox({
    input: $('empty-q'),
    listbox: $('empty-listbox'),
    search: (text) => ctx.searchProducts(text, { addFree: true }),
    pick: (option) => {
      ctx.addFromOption(option);
      $('empty-q').value = '';
      combo.close();
    },
    minChars: 1,
  });

  $('empty-example').addEventListener('click', () => ctx.loadExample());
  $('empty-open').addEventListener('click', () => ctx.openFile());
  // the drawing with only the internet in it, to drag into
  $('empty-blank').addEventListener('click', () => ctx.startBlank());

  // Without systems the page still says which CVEs matter: the ones to fix
  // first in the world this week, the same rows as the first page.
  let filled = false;
  function fillWorld(world) {
    if (filled || !world || !(world.first || []).length || !ctx.fillWorld) return;
    filled = true;
    const total = world.first_total || world.first.length;
    ctx.fillWorld($('env-world-rows'), world, 6);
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