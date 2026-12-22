// The empty environment: what most visitors see first. A headline, one
// sentence, the "Add a system" field, the two ways to start (an example
// company or a file), and the one line on privacy. Adding the first system,
// loading the example or opening a file all move the page to the work view.

import { el } from './dom.js';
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

  function render(_st) {
    // the panel is static; only the placeholder follows the window width
    $('empty-q').placeholder = ctx.isPhone() ? 'Add a system' : 'Add a system, e.g. nginx or Tomcat';
  }

  return { render, combo };
}