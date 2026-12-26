// The package column of a repo check: the words of the cell, the search text,
// the lines of the detail part, the cells of the exports, and the filter and
// the CSV with the words the view adds. Pure functions, no DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  repoNameText,
  repoByKey,
  repoListOf,
  ownNameOf,
  fixedLine,
  orderPackages,
  packageCell,
  packageHay,
  repoPartLines,
  repoExportCells,
} from '../site/repos/results.js';
import { filterResults, toCsv } from '../site/logic.js';

// The repos of the words tests: two shops, a deep pile, and the project
// itself under its own name.
function byKey() {
  return repoByKey([
    { key: 'j/juice', owner: 'j', name: 'juice', ref: null },
    { key: 's/shop', owner: 's', name: 'shop', ref: null },
    { key: 'b/babel', owner: 'b', name: 'babel', ref: null },
    { key: 'd/deep', owner: 'd', name: 'deep', ref: null },
    { key: 'u/curl', owner: 'u', name: 'curl', ref: null },
  ]);
}

const vite = { name: 'vite', version: '8.3.0', fixed: '8.3.7', own: false, repos: ['j/juice', 's/shop'] };
const babel = { name: '@babel/core', version: '7.0.0', fixed: '7.1.0', own: false, repos: ['b/babel'] };
const lodash = { name: 'lodash', version: '4.17.20', fixed: null, own: false, repos: ['d/deep'] };
const curl = { name: 'u/curl', version: null, fixed: null, own: true, repos: ['u/curl'] };

test('a repo name carries its owner or its ref only when another asked repo shares the name', () => {
  const lib = { key: 'l/lib@2.2.0', owner: 'l', name: 'lib', ref: '2.2.0' };
  const other = { key: 'm/lib', owner: 'm', name: 'lib', ref: null };
  const repos = [lib, other];
  assert.equal(repoNameText(lib, repos), 'l/lib');
  assert.equal(repoNameText(other, repos), 'm/lib');
  // alone, the name stands as it is
  assert.equal(repoNameText(lib, [lib]), 'lib');
  // two states of one repo: the ref tells them apart
  const now = { key: 'l/lib', owner: 'l', name: 'lib', ref: null };
  assert.equal(repoNameText(lib, [lib, now]), 'lib 2.2.0');
  assert.equal(repoNameText(now, [lib, now]), 'lib latest');
});

test('the repos of a package stand as one name, two, three, or the count', () => {
  const by = byKey();
  assert.equal(repoListOf(['j/juice'], by), 'juice');
  assert.equal(repoListOf(['j/juice', 's/shop'], by), 'juice and shop');
  assert.equal(repoListOf(['j/juice', 's/shop', 'd/deep'], by), 'juice, shop and deep');
  const many = repoByKey([
    { key: 'a/a', owner: 'a', name: 'a', ref: null },
    { key: 'b/b', owner: 'b', name: 'b', ref: null },
    { key: 'c/c', owner: 'c', name: 'c', ref: null },
    { key: 'd/d', owner: 'd', name: 'd', ref: null },
  ]);
  assert.equal(repoListOf(['a/a', 'b/b', 'c/c', 'd/d'], many), '4 repos');
  const five = repoByKey([
    { key: 'a/a', owner: 'a', name: 'a', ref: null },
    { key: 'b/b', owner: 'b', name: 'b', ref: null },
    { key: 'c/c', owner: 'c', name: 'c', ref: null },
    { key: 'd/d', owner: 'd', name: 'd', ref: null },
    { key: 'e/e', owner: 'e', name: 'e', ref: null },
  ]);
  assert.equal(repoListOf(['a/a', 'b/b', 'c/c', 'd/d', 'e/e'], five), '5 repos');
});

test('the package column: one package, several, own, no fixed version', () => {
  const by = byKey();
  assert.deepEqual(packageCell([vite], by, null), {
    lead: 'vite 8.3.0',
    sub: 'Fixed in 8.3.7, in juice and shop',
    more: null,
  });
  // several packages: the first stands, and the count of the rest
  const several = packageCell([vite, babel, lodash], by, null);
  assert.equal(several.lead, 'vite 8.3.0');
  assert.equal(several.more, 'and 2 more');
  assert.equal(several.sub, 'Fixed in 8.3.7, in juice and shop');
  // the data names no version: the two quiet words
  assert.equal(packageCell([lodash], by, null).sub, 'No fixed version known, in deep');
  // a flaw of the project itself: never "no fixed version known"
  assert.deepEqual(packageCell([curl], by, null), {
    lead: 'curl itself',
    sub: 'Look for a newer release',
    more: null,
  });
  // a CVE in no repo has no cell at all
  assert.equal(packageCell([], by, null), null);
});

test('the pressed repo names its packages first, the rest after', () => {
  const by = byKey();
  // the order the merge holds: babel's repo was asked before juice's
  const rows = [babel, vite];
  assert.equal(packageCell(rows, by, null).lead, '@babel/core 7.0.0');
  const pressed = packageCell(rows, by, 'j/juice');
  assert.equal(pressed.lead, 'vite 8.3.0');
  assert.equal(pressed.sub, 'Fixed in 8.3.7, in juice and shop');
  assert.equal(pressed.more, 'and 1 more');
  // the order function alone: the pressed repo first, each row once
  const ordered = orderPackages(rows, 'j/juice');
  assert.deepEqual(ordered.map((r) => r.name), ['vite', '@babel/core']);
  assert.deepEqual(orderPackages(rows, null).map((r) => r.name), ['@babel/core', 'vite']);
});

test('a shared repo name stands with its ref in the fixed line', () => {
  const by = repoByKey([
    { key: 'l/lib@2.2.0', owner: 'l', name: 'lib', ref: '2.2.0' },
    { key: 'm/lib', owner: 'm', name: 'lib', ref: null },
  ]);
  const row = { name: 'one', version: '1.0.0', fixed: '2.0.0', own: false, repos: ['l/lib@2.2.0', 'm/lib'] };
  assert.equal(fixedLine(row, by), 'Fixed in 2.0.0, in l/lib and m/lib');
  const states = repoByKey([
    { key: 'l/lib@2.2.0', owner: 'l', name: 'lib', ref: '2.2.0' },
    { key: 'm/lib', owner: 'l', name: 'lib', ref: null },
  ]);
  assert.equal(fixedLine(row, states), 'Fixed in 2.0.0, in lib 2.2.0 and lib latest');
  // the name of a flaw of the project itself is the repo, not its line
  assert.equal(ownNameOf(curl, byKey()), 'curl');
  assert.equal(ownNameOf({ name: 'u/curl', repos: [] }, byKey()), 'curl');
});

test('the search text holds the package names, whole and short, and the repos', () => {
  const by = byKey();
  const hay = packageHay(
    [{ name: 'com.thoughtworks.xstream:xstream', version: '1.4.5', fixed: null, own: false, repos: ['j/juice'] }, curl],
    by
  );
  assert.ok(hay.includes('com.thoughtworks.xstream:xstream'));
  assert.ok(hay.includes('xstream'));
  assert.ok(hay.includes('juice'));
  assert.ok(hay.includes('curl'));
  assert.equal(packageHay([], by), '');
});

test('the detail part has one line per package, with its fixed version and its repos', () => {
  const by = byKey();
  assert.deepEqual(repoPartLines([vite, curl], by), [
    { name: 'vite 8.3.0', detail: 'Fixed in 8.3.7, in juice and shop' },
    { name: 'curl itself', detail: 'Look for a newer release' },
  ]);
  assert.deepEqual(repoPartLines([], by), []);
  // the table counts more than three repos, the detail names every one
  const many = ['a', 'b', 'c', 'd'].map((n) => ({ key: 'x/' + n, owner: 'x', name: n, ref: null }));
  const wide = { ...vite, repos: many.map((r) => r.key) };
  assert.equal(packageCell([wide], repoByKey(many), null).sub, 'Fixed in 8.3.7, in 4 repos');
  assert.equal(repoPartLines([wide], repoByKey(many))[0].detail, 'Fixed in 8.3.7, in a, b, c and d');
});

test('the export cells hold one entry per package and null where nothing is named', () => {
  const by = byKey();
  assert.deepEqual(repoExportCells([vite, curl], by), {
    packages: ['vite', 'curl'],
    versions: ['8.3.0', null],
    fixed: ['8.3.7', null],
    repos: ['juice', 'shop', 'curl'],
  });
  // a package without a fixed version keeps its null, and the repos stand once
  const twice = repoExportCells([vite, { ...babel, repos: ['j/juice'] }], by);
  assert.deepEqual(twice.repos, ['juice', 'shop']);
  assert.deepEqual(twice.fixed, ['8.3.7', '7.1.0']);
});

test('the filter finds a row by its package and by its repo, and not without them', () => {
  const by = byKey();
  const rows = [
    { cve: 'CVE-2026-140097', vendor: '', product: '', priority: 'Unscored' },
    { cve: 'CVE-2024-99999', vendor: '', product: '', priority: 'Unscored' },
  ];
  const extraOf = (row) => packageHay(row.cve === 'CVE-2026-140097' ? [vite] : [curl], by);
  const ids = (found) => found.map((r) => r.cve);
  assert.deepEqual(ids(filterResults(rows, { text: 'vite', extraOf })), ['CVE-2026-140097']);
  assert.deepEqual(ids(filterResults(rows, { text: 'juice', extraOf })), ['CVE-2026-140097']);
  assert.deepEqual(ids(filterResults(rows, { text: 'shop', extraOf })), ['CVE-2026-140097']);
  assert.deepEqual(ids(filterResults(rows, { text: 'curl', extraOf })), ['CVE-2024-99999']);
  // without the words of the view the same texts find nothing
  assert.deepEqual(ids(filterResults(rows, { text: 'vite' })), []);
  // and the words of the view never take a row away
  assert.deepEqual(ids(filterResults(rows, { text: 'CVE-2026-140097', extraOf })), ['CVE-2026-140097']);
});

test('the CSV keeps its columns and gains the four of the repo mode, guarded', () => {
  const rows = [{ cve: 'CVE-2026-140097', priority: 'Unscored', status: 'not found' }];
  const extra = {
    header: ['Package', 'Version', 'Fixed in', 'Repos'],
    cellsOf: (row) => (row.cve === 'CVE-2026-140097' ? ['vite; @babel/core', '8.3.0; 7.0.0', '', 'juice; shop'] : ['', '', '', '']),
  };
  const csv = toCsv(rows, extra);
  const lines = csv.split('\r\n');
  assert.equal(lines[0].endsWith(',Reason,Package,Version,Fixed in,Repos'), true, lines[0]);
  assert.ok(lines[1].includes('vite; @babel/core'));
  // without the extra the file is as it always was
  assert.equal(toCsv(rows).split('\r\n')[0], lines[0].slice(0, lines[0].indexOf(',Package,')));
  // a cell that starts with @ is guarded like every other cell
  const guarded = toCsv(rows, { header: ['Package'], cellsOf: () => ['@babel/core'] });
  assert.ok(guarded.split('\r\n')[1].endsWith("'@babel/core"), guarded);
});