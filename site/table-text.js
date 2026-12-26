// The table as text, for "Copy as text" (task 62). Every cell goes through
// the one guard of the CSV cell (site/logic.js), and tabs and line breaks
// inside a cell become a space, so the text stays one row per line and a
// pasted cell cannot start a formula. Pure: no DOM.

import { guardCell } from './logic.js';

// One cell as text: the guard of the CSV cell, without its quoting.
export function textCell(value) {
  return guardCell(value).replace(/[\t\r\n]/g, ' ');
}

// The header and the rows as text: the cells of a row apart by a tab, one
// row per line.
export function tableText(header, rows) {
  return [header.map(textCell).join('\t'), ...rows.map((r) => r.map(textCell).join('\t'))].join('\n');
}
