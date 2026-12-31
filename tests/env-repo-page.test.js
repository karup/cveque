// The words the environment page draws for its repo systems: the branch sign's
// page, the name beside a fork, the day of the check, the check line, the
// rows of the lists and of the panel, and the state texts. Pure functions of
// site/env-page/repo.js and the one cell of site/export.js; no DOM, no page.
import test from 'node:test';
import assert from 'node:assert/strict';
import { firstLineText, quietLines } from '../site/repos/results.js';
import {
  checkedLine,
  checkLineText,
  progressText,
  displayName,
  stateLine,
  entryFor,
  rowPkgText,
  cardRowWhere,
  listRowWhere,
  panelRepoText,
  productLineText,
  packagesLineText,
} from '../site/env-page/repo.js';
import { tagExampleOf } from '../site/repos/product.js';
import { findingsTable } from '../site/export.js';
import { clock } from '../site/repos/results.js';

const DAY = 86400000;

// --- the day of the check ---------------------------------------------------

test('the check line says the hour today, the days since, and the warning', () => {
  const now = new Date(2026, 11, 26, 20, 0, 0);
  const same = new Date(2026, 11, 26, 8, 0, 0);
  const line = checkedLine({ checked: same.toISOString() }, now);
  assert.ok(line.startsWith('Checked today, '), line);
  assert.ok(line.endsWith('.'), line);
  assert.equal(line, 'Checked today, ' + clock(same.toISOString()) + '.');
  assert.equal(checkedLine({ checked: new Date(2026, 11, 25, 8, 0).toISOString() }, now), 'Checked yesterday.');
  assert.equal(checkedLine({ checked: new Date(2026, 11, 23, 8, 0).toISOString() }, now), 'Checked 3 days ago.');
  assert.equal(checkedLine({ checked: new Date(2026, 11, 19, 8, 0).toISOString() }, now), 'Checked 7 days ago.');
  assert.equal(
    checkedLine({ checked: new Date(2026, 11, 17, 8, 0).toISOString() }, now),
    'Checked 9 days ago. New flaws may be missing.'
  );
  assert.equal(checkedLine({ checked: null }, now), '');
  assert.equal(checkedLine({}, now), '');
});

// --- the check line of the page ---------------------------------------------

test('the check line names the repo and the step of the ask', () => {
  assert.equal(
    checkLineText(['juice-shop'], 'osv', 500, 1900),
    'Checking juice-shop: asking OSV, 500 of 1,900 packages'
  );
  assert.equal(
    checkLineText(['a/alpha', 'b/beta'], 'github', 1, 4),
    'Checking 2 repos: asking GitHub, 1 of 4 repos'
  );
  assert.equal(progressText('details', 3, 9), 'reading 3 of 9 advisories');
});

// --- the name beside a fork --------------------------------------------------

test('the name takes as much more as it takes to tell the repos apart', () => {
  const st = {
    drawing: {
      systems: [
        { id: 't1', repo: { owner: 'pallets', name: 'flask', ref: null } },
        { id: 't2', repo: { owner: 'someone', name: 'flask', ref: null } },
        { id: 't3', repo: { owner: 'pallets', name: 'flask', ref: 'v2' } },
        { id: 't4', repo: { owner: 'solo', name: 'shop', ref: null } },
      ],
    },
  };
  // the words of "Your list": owner/name beside a fork, the ref beside a
  // twin of the same owner
  assert.equal(displayName(st, st.drawing.systems[0]), 'pallets/flask latest');
  assert.equal(displayName(st, st.drawing.systems[1]), 'someone/flask');
  assert.equal(displayName(st, st.drawing.systems[2]), 'pallets/flask v2');
  assert.equal(displayName(st, st.drawing.systems[3]), 'shop');
  assert.equal(displayName(st, { id: 't9', name: 'plain' }), 'plain');
});

// --- the state texts ----------------------------------------------------------

test('the state text is clean.js with the first letter raised', () => {
  assert.equal(stateLine({ state: 'checking', repo: true }, { total: 0 }), 'Being checked');
  assert.equal(stateLine({ state: 'unchecked', repo: true, reason: 'It has not been checked yet' }, {}), 'It has not been checked yet');
  const clean = { state: 'ok', repo: true, status: 'ok', noVersion: 0, without: 0, harmful: 0, more: 0, notes: [] };
  assert.equal(stateLine(clean, { total: 0, unsure: 0 }), 'No known CVE');
  // task 115: the row of a repo whose packages were checked tells the story of
  // the list of the repos, with its entry and the first letter raised
  const st = {
    drawing: {
      systems: [
        {
          id: 't1',
          repo: { owner: 'f', name: 'fifty', ref: null, status: 'ok', packages: 58, noVersion: 14, cves: [], harmful: [], without: 0, more: 0, notes: [] },
        },
      ],
    },
  };
  const info = { state: 'ok', repo: true, reason: null, status: 'ok', noVersion: 14, without: 0, harmful: 0, more: 0, notes: [] };
  assert.equal(stateLine(info, { total: 0, unsure: 0 }, entryFor(st, st.drawing.systems[0])), 'No CVE found in what could be checked');
  // and a repo where no package had a version keeps its words
  const gap = {
    drawing: {
      systems: [{ id: 't1', repo: { owner: 'g', name: 'gap', ref: null, status: 'ok', packages: 4, noVersion: 4, cves: [], harmful: [], without: 0, more: 0, notes: [] } }],
    },
  };
  const gapInfo = { state: 'ok', repo: true, reason: null, status: 'ok', noVersion: 4, without: 0, harmful: 0, more: 0, notes: [] };
  assert.equal(stateLine(gapInfo, { total: 0, unsure: 0 }, entryFor(gap, gap.drawing.systems[0])), 'Could not be checked');
});

// --- the rows of the lists and of the panel ----------------------------------

const st = {
  drawing: {
    systems: [
      {
        id: 't2',
        name: 'juice-shop',
        repo: {
          owner: 'juice-shop',
          name: 'juice-shop',
          ref: null,
          cves: [
            ['CVE-2026-140097', 'tar', '6.2.1', '8.0.2'],
            ['CVE-2026-140097', 'aaa', '1.0.0', null],
          ],
        },
      },
    ],
  },
  findings: [{ system: 't2', cve: 'CVE-2026-140097', priority: 'P1' }],
  fixedIn: new Map([['t2\u0000CVE-2026-140097', '8.0.2']]),
};
const system = st.drawing.systems[0];
const finding = { cve: 'CVE-2026-140097', pkg: 'tar', also: 1 };
const own = { cve: 'CVE-2026-140097', pkg: '', also: 0 };

test('the rows name the package, the fixed version and the repo', () => {
  assert.equal(rowPkgText(system, finding), 'tar 6.2.1');
  assert.equal(cardRowWhere(st, system, finding), 'tar 6.2.1, fixed in 8.0.2, and 1 more');
  assert.equal(cardRowWhere(st, system, own), 'the project itself, fixed in 8.0.2');
  assert.equal(cardRowWhere(st, system, { ...own, sure: false }), 'check by hand');
  assert.equal(cardRowWhere(st, system, { ...finding, sure: false }), 'tar 6.2.1, check by hand');
  assert.equal(listRowWhere(st, system, finding), 'juice-shop · tar 6.2.1');
  assert.equal(listRowWhere(st, system, own), 'juice-shop itself');
  assert.equal(
    panelRepoText(st, system, finding),
    'tar 6.2.1, fixed in 8.0.2, in juice-shop/juice-shop.'
  );
  assert.equal(panelRepoText(st, system, own), 'a flaw of the project itself, in juice-shop/juice-shop.');
});

test('the entry of the words reads on the drawing, not on a second rule', () => {
  const entry = entryFor(st, system);
  assert.equal(entry.checked, true);
  assert.equal(entry.counts.total, 1); // two packages, one CVE
  assert.equal(entry.ownOnly, false);
  // before our own data has answered there are no findings: never "No known CVEs"
  assert.notEqual(firstLineText(entryFor({ ...st, findings: [] }, system)).plain, 'No known CVEs.');
  const empty = entryFor(st, {
    id: 't3',
    repo: { owner: 'a', name: 'b', status: 'ok', cves: [], without: 0, harmful: [], notes: [], noVersion: 0 },
  });
  assert.equal(empty.checked, true);
  assert.equal(empty.counts.total, 0);
  assert.equal(firstLineText(empty).plain, 'No known CVEs.');
  // a warning without a CVE number, or CVEs that were cut, take that away
  for (const extra of [{ without: 1 }, { more: 2 }]) {
    const repo = { owner: 'a', name: 'b', status: 'ok', cves: [], harmful: [], notes: [], noVersion: 0, ...extra };
    assert.notEqual(firstLineText(entryFor(st, { id: 't3', repo })).plain, 'No known CVEs.');
  }
  // the drawing keeps the number of the packages
  assert.equal(quietLines({ repo: { status: 'ok', packages: 1900, noVersion: 0 } })[0], '1,900 packages');
});

// --- the export cell ----------------------------------------------------------

test('the export names the package of a repo CVE in its version cell', () => {
  const rows = [{ system: 't2', cve: 'CVE-2026-140097', pkg: 'tar', priority: 'P1', base: 'P1' }];
  const { header, body } = findingsTable(st, rows, []);
  assert.ok(header.includes('Version'));
  assert.equal(body[0][header.indexOf('Version')], 'tar 6.2.1');
  assert.equal(body[0][header.indexOf('Fixed in')], '8.0.2');
  assert.equal(body[0][header.indexOf('System')], 'juice-shop');
  const plain = findingsTable({ drawing: { systems: [{ id: 't9', version: '1.0' }] }, findings: [] }, [], []);
  assert.equal(plain.body.length, 0);
});

// --- the product a repo is -----------------------------------------------------

test('the product line says what the repo is, in every state', () => {
  const php = { id: 'php', name: 'PHP', version: null, state: 'ok' };
  // no tag: the version decides, and a tag is asked for
  assert.equal(
    productLineText(php, null, 'php-1.2.3'),
    'This repo is PHP itself. Which of its CVEs apply depends on the version: give a tag, like php-1.2.3.'
  );
  // a tag that names no version: a branch and a commit both
  assert.equal(
    productLineText(php, 'main', 'php-1.2.3'),
    'This repo is PHP itself, but "main" names no version. Give a release tag, like php-1.2.3.'
  );
  assert.equal(
    productLineText(php, 'a1b2c3d4e5f6', 'php-1.2.3'),
    'This repo is PHP itself, but "a1b2c3d4e5f6" names no version. Give a release tag, like php-1.2.3.'
  );
  // a version: the CVEs of the product stand in the list too
  assert.equal(
    productLineText({ ...php, version: '8.1.10' }, 'php-8.1.10', 'php-1.2.3'),
    "This repo is PHP itself, version 8.1.10. PHP's own CVEs are in this list too."
  );
  // waiting: the CVEs are being read
  assert.equal(
    productLineText({ ...php, state: 'waiting' }, null, 'php-1.2.3'),
    'This repo is PHP itself. Reading its CVEs.'
  );
  // failed and too_many: the data gave no answer for its CVEs
  for (const state of ['failed', 'too_many']) {
    assert.equal(
      productLineText({ ...php, state }, 'main', 'php-1.2.3'),
      'This repo is PHP itself, but our own data gave no answer for its CVEs.'
    );
  }
  // another product, another name and another example
  assert.equal(
    productLineText(
      { id: 'nginx', name: 'nginx', version: '1.27.4', state: 'ok' },
      'release-1.27.4',
      'release-1.2.3'
    ),
    "This repo is nginx itself, version 1.27.4. nginx's own CVEs are in this list too."
  );
});

test('the tag example comes from the data entry of the product', () => {
  const products = [
    { id: 'php', repos: ['php/php-src'], repo_tags: ['php-'] },
    { id: 'nginx', repos: ['nginx/nginx'], repo_tags: ['release-'] },
  ];
  assert.equal(tagExampleOf(products, { id: 'php' }), 'php-1.2.3');
  assert.equal(tagExampleOf(products, { id: 'nginx' }), 'release-1.2.3');
  // a product the data does not hold, and no data at all: the plain example
  assert.equal(tagExampleOf(products, { id: 'openssl' }), '1.2.3');
  assert.equal(tagExampleOf(null, { id: 'php' }), '1.2.3');
});

test('the packages line of a product repo is scoped to its packages', () => {
  // the entry of the words reads on the repo of the drawing, as always
  const sys = (extra) => ({
    id: 't1',
    repo: Object.assign({ owner: 'php', name: 'php-src', ref: null }, extra),
  });
  // not checked yet, whatever the product's CVEs may be
  assert.equal(
    packagesLineText(entryFor({}, sys({ cves: [] }))),
    'Its packages: not checked yet.'
  );
  // checked, and there is no package list, or GitHub did not answer
  assert.equal(
    packagesLineText(entryFor({}, sys({ status: 'no-packages', cves: [] }))),
    'Its packages: no package list found.'
  );
  assert.equal(
    packagesLineText(entryFor({}, sys({ status: 'failed', cves: [] }))),
    'Its packages were not checked: GitHub did not answer.'
  );
  // read in full and nothing found: the packages hold no known CVE
  assert.equal(
    packagesLineText(entryFor({}, sys({ status: 'ok', cves: [], packages: 4 }))),
    'Its packages: no known CVEs.'
  );
  // every package lacks an exact version: nothing could be checked
  assert.equal(
    packagesLineText(entryFor({}, sys({ status: 'ok', cves: [], packages: 4, noVersion: 4 }))),
    'Its packages: nothing could be checked, no package has an exact version.'
  );
  // a flaw without a CVE number: the check read, but is not clean
  assert.equal(
    packagesLineText(entryFor({}, sys({ status: 'ok', cves: [], packages: 4, without: 1 }))),
    'Its packages: no CVE found in what could be checked.'
  );
});