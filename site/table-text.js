// The table as text, for "Copy as text" (task 62). Every cell goes through
// the same guard as the CSV cell (an apostrophe before = + - @, tab,
// carriage return, as exportCell does in site/app.js), and tabs and line
// breaks inside a cell become a space, so the text stays one row per line
// and a pasted cell cannot start a formula. Pure: no DOM.

// One cell as text, guarded like the CSV cell of site/app.js.
export function textCell(value) {
  if (value == null || value === '') return '';
  let text = typeof value === 'number' ? String(value) : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return text.replace(/[\t\r\n]/g, ' ');
}

// The header and the rows as text: the cells of a row apart by a tab, one
// row per line.
export function tableText(header, rows) {
  return [header.map(textCell).join('\t'), ...rows.map((r) => r.map(textCell).join('\t'))].join('\n');
}
