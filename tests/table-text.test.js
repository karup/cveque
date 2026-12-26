// "Copy as text" (task 62): every cell of site/table-text.js goes through the
// same guard as the CSV cell (an apostrophe before = + - @, tab, carriage
// return), and tabs and line breaks inside a cell become a space, so the text
// stays one row per line and a pasted cell cannot start a formula.

import test from 'node:test';
import assert from 'node:assert/strict';
import { textCell, tableText } from '../site/table-text.js';

test('a cell that would start a formula gets an apostrophe, as the CSV cell does', () => {
  for (const bad of ['=1+1', '+1', '-1', '@SUM(A1)', '\t=1', '\rx']) {
    const cell = textCell(bad);
    assert.ok(cell.startsWith("'"), JSON.stringify(bad) + ' -> ' + JSON.stringify(cell));
  }
  // the same guard as the CSV cell: these are not guarded
  assert.equal(textCell('normal'), 'normal');
  assert.equal(textCell('a=b'), 'a=b');
  assert.equal(textCell('(x)'), '(x)');
  assert.equal(textCell(''), '');
  assert.equal(textCell(null), '');
  assert.equal(textCell(undefined), '');
});

test('tabs and line breaks inside a cell become a space', () => {
  assert.equal(textCell('a\tb'), 'a b');
  assert.equal(textCell('a\nb'), 'a b');
  assert.equal(textCell('a\r\nb'), 'a  b'); // the carriage return is a space too
  assert.equal(textCell('a\r\nb'.replaceAll('\r', '')), 'a b');
  // a number rides along as its text
  assert.equal(textCell(9.5), '9.5');
});

test('the table is one row per line, the cells apart by a tab', () => {
  const text = tableText(['Priority', 'CVE'], [
    ['P1', 'CVE-2021-44228'],
    ['P2', 'CVE-2024-3094'],
  ]);
  assert.equal(text, 'Priority\tCVE\nP1\tCVE-2021-44228\nP2\tCVE-2024-3094');
});

test('the header and a hostile cell are guarded too', () => {
  const text = tableText(['=Header', 'OK'], [['a\tb', '=cmd|calc']]);
  assert.equal(text, "'=Header\tOK\na b\t'=cmd|calc");
  // the shape holds: one row, two cells, no stray line break inside
  const rows = text.split('\n').slice(1);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].split('\t').length, 2, 'one row, two cells');
});
