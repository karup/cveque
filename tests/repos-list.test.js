// The words of the list of the top bar: the quiet line and the state of a row,
// the plan of the Check button, the words of the top button, the sentences of
// an add and of a removal, and the one choice of an add field for a repo line.
// Pure functions of site/repos/list.js and site/env-page/options.js; no DOM,
// no page, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  rowQuietText,
  rowStateText,
  checkPlan,
  checkingLabel,
  notRepoText,
  addWords,
  removedText,
  endWords,
} from '../site/repos/list.js';
import { repoAddOption } from '../site/env-page/options.js';
import { emptyRepo } from '../site/env/graph.js';

// A repo with a few fields of a check set, on the shape of the drawing's own.
const repoOf = (owner, name, ref, extra) =>
  Object.assign(emptyRepo(owner, name, ref), extra || {});

// A state with the repo systems of the drawing, in drawing order.
const stWith = (...repos) => ({
  drawing: {
    systems: repos.map((r, i) => ({ id: 't' + (i + 1), kind: 'webapp', name: r.name, repo: r })),
  },
});

// --- the quiet line of a row -------------------------------------------------

test('the quiet line is owner/name with the ref in the words of the rows', () => {
  assert.equal(rowQuietText(repoOf('pallets', 'flask', null)), 'pallets/flask, latest');
  assert.equal(rowQuietText(repoOf('pallets', 'flask', '2.2.0')), 'pallets/flask, tag 2.2.0');
  assert.equal(rowQuietText(repoOf('pallets', 'flask', '1a2b3c4d5e6')), 'pallets/flask, commit 1a2b3c4d5e6');
  assert.equal(rowQuietText(null), '');
});

// --- the state of a row ------------------------------------------------------

test('a repo that was never checked says so', () => {
  const st = stWith(repoOf('pallets', 'flask', null));
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'Not checked yet');
});

test('a check that did not read says why', () => {
  const st = stWith(
    repoOf('b', 'beta', null, { status: 'not-found' }),
    repoOf('c', 'gamma', null, { status: 'limit' }),
    repoOf('s', 'sad', null, { status: 'failed' })
  );
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    'Not checked: GitHub does not show this repo: it is private or the name is wrong.'
  );
  assert.equal(
    rowStateText(st, st.drawing.systems[1]),
    'Not checked: GitHub allows 60 questions an hour.'
  );
  assert.equal(rowStateText(st, st.drawing.systems[2]), 'Not checked: GitHub did not answer.');
});

test('a repo without a package list was checked, so its row never says "Not checked"', () => {
  const st = stWith(repoOf('o', 'hello-world', null, { status: 'no-packages' }));
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    'No package list found, so nothing could be checked.'
  );
  // the clean tick never stands on it
  assert.ok(!rowStateText(st, st.drawing.systems[0]).includes('No known CVEs'));
});

test('a checked repo says its CVEs, and one CVE as one', () => {
  const cves = [
    ['CVE-2024-0001', 'one', '1.0.0', '2.0.0'],
    ['CVE-2024-0002', 'one', '1.0.0', '2.0.0'],
  ];
  const st = stWith(
    repoOf('a', 'alpha', null, { status: 'ok', cves }),
    repoOf('a', 'alpha2', null, { status: 'ok', cves: [cves[0]] })
  );
  assert.equal(rowStateText(st, st.drawing.systems[0]), '2 CVEs');
  assert.equal(rowStateText(st, st.drawing.systems[1]), '1 CVE');
});

test('the clean sentence stands only when the check was read in full', () => {
  const st = stWith(
    repoOf('d', 'delta', null, { status: 'ok' }),
    repoOf('q', 'quiet', null, { status: 'ok', noVersion: 1 }),
    repoOf('w', 'wide', null, { status: 'ok', without: 1 }),
    repoOf('e', 'eleven', null, { status: 'partial' })
  );
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'No known CVEs');
  assert.equal(rowStateText(st, st.drawing.systems[1]), 'No CVE found in what could be checked');
  assert.equal(rowStateText(st, st.drawing.systems[2]), 'No CVE found in what could be checked');
  assert.equal(rowStateText(st, st.drawing.systems[3]), 'No CVE found in what could be checked');
});

test('a repo whose packages all lack an exact version says nothing could be checked', () => {
  const st = stWith(repoOf('p', 'php-src', null, { status: 'ok', packages: 4, noVersion: 4 }));
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'Nothing could be checked: no package has an exact version');
  // one package with a version, and no packages at all: the old words
  const mixed = stWith(repoOf('m', 'mixed', null, { status: 'ok', packages: 4, noVersion: 3 }));
  assert.equal(rowStateText(mixed, mixed.drawing.systems[0]), 'No CVE found in what could be checked');
  const none = stWith(repoOf('n', 'none', null, { status: 'ok' }));
  assert.equal(rowStateText(none, none.drawing.systems[0]), 'No known CVEs');
});

test('a check that was not complete says so beside its CVEs', () => {
  const cves = [];
  for (let i = 0; i < 36; i++) cves.push(['CVE-2024-' + String(i).padStart(4, '0'), 'one', '1.0.0', '2.0.0']);
  const st = stWith(repoOf('a', 'alpha', null, { status: 'partial', cves }));
  assert.equal(rowStateText(st, st.drawing.systems[0]), '36 CVEs, not all checked');
});

// --- the plan of the Check button --------------------------------------------

test('the Check button asks the repos not checked yet or checked over a week', () => {
  const now = new Date(2026, 11, 26, 12, 0).toISOString();
  const fresh = new Date(2026, 11, 26, 8, 0).toISOString();
  const old = new Date(2026, 11, 18, 8, 0).toISOString();
  const checked = { status: 'ok', checked: fresh, cves: [['CVE-2024-0001', 'one', '1.0.0', '2.0.0']] };
  const st = stWith(
    repoOf('a', 'alpha', null, checked),
    repoOf('b', 'beta', null, {}),
    repoOf('c', 'gamma', null, { status: 'ok', checked: old, cves: [] })
  );
  const plan = checkPlan(st, now);
  assert.deepEqual(plan.ids, ['t2', 't3']);
  assert.equal(plan.label, 'Check 2 repos');
  // a week old is still fresh: the warning of the card starts past it
  const kept = checkPlan(stWith(repoOf('a', 'alpha', null, { status: 'ok', checked: new Date(2026, 11, 19, 8, 0).toISOString(), cves: [] })), now);
  assert.equal(kept.label, 'Check again');
  assert.deepEqual(kept.ids, ['t1']);
});

test('without a repo to ask, the button says "Check again" for all', () => {
  const now = new Date(2026, 11, 26, 12, 0).toISOString();
  const checked = { status: 'ok', checked: now, cves: [['CVE-2024-0001', 'one', '1.0.0', '2.0.0']] };
  const st = stWith(repoOf('a', 'alpha', null, checked), repoOf('b', 'beta', null, checked));
  const plan = checkPlan(st, now);
  assert.equal(plan.label, 'Check again');
  assert.deepEqual(plan.ids, ['t1', 't2']);
  const none = checkPlan(stWith(), now);
  assert.equal(none.label, 'Check again');
  assert.deepEqual(none.ids, []);
});

// --- the words of the top button ----------------------------------------------

test('the top button says the progress of a running check', () => {
  assert.equal(checkingLabel({ ids: ['t1'], step: 'github', done: 2, total: 3 }), 'Checking 2 of 3');
  // packages and advisories are no repos: no number that reads as one
  assert.equal(checkingLabel({ ids: ['t1'], step: 'osv', done: 12, total: 1400 }), 'Checking…');
  assert.equal(checkingLabel(null), null);
});

// --- the sentences of an add ---------------------------------------------------

test('a line that is no repo is told, and a long line is cut', () => {
  assert.equal(notRepoText(['foo bar']), 'This is no GitHub repo: foo bar');
  assert.equal(notRepoText([]), 'This is no GitHub repo: ');
  const long = 'x'.repeat(100);
  assert.equal(notRepoText([long]), 'This is no GitHub repo: ' + 'x'.repeat(80) + '…');
});

test('an account page says the account and offers one of its repos', () => {
  assert.equal(
    notRepoText(['https://github.com/php']),
    'php is an account, not one repo. Add one of its repos: php/name.'
  );
  assert.equal(
    notRepoText(['github.com/orgs/php/repositories']),
    'php is an account, not one repo. Add one of its repos: php/name.'
  );
  // the first bad line decides, as today
  assert.equal(notRepoText(['not a repo', 'https://github.com/php']), 'This is no GitHub repo: not a repo');
  // a bare word keeps today's sentence
  assert.equal(notRepoText(['php']), 'This is no GitHub repo: php');
});

test('the repos that are there already and the ones over the limit are told', () => {
  assert.deepEqual(addWords(1, 'flask', 0), ['flask is in the list already.']);
  assert.deepEqual(addWords(2, 'flask and curl', 0), ['flask and curl are in the list already.']);
  assert.deepEqual(addWords(0, '', 1), ['1 repo left out: "Your environment" holds 30.']);
  assert.deepEqual(addWords(0, '', 31), ['31 repos left out: "Your environment" holds 30.']);
  assert.deepEqual(addWords(1, 'flask', 2), [
    'flask is in the list already.',
    '2 repos left out: "Your environment" holds 30.',
  ]);
  assert.deepEqual(addWords(0, '', 0), []);
});

test('the line of a removal and the sentence of the end of a check', () => {
  assert.equal(removedText('WebGoat'), 'WebGoat removed');
  assert.equal(endWords('The SBOM ask of GitHub failed.', false, 2), 'The SBOM ask of GitHub failed.');
  assert.equal(endWords(null, true, 1), 'Stopped.');
  assert.equal(endWords(null, false, 1), 'Checked 1 repo.');
  assert.equal(endWords(null, false, 3), 'Checked 3 repos.');
});

// --- the one choice of an add field -------------------------------------------

test('a repo line of an add field shows one choice', () => {
  const option = repoAddOption('pallets/flask@2.2.0');
  assert.equal(option.label, 'Add repo pallets/flask, tag 2.2.0');
  assert.equal(option.data.kind, 'repo');
  assert.deepEqual(option.data.repo, { owner: 'pallets', name: 'flask', ref: '2.2.0' });
  assert.equal(repoAddOption('https://github.com/pallets/flask').label, 'Add repo pallets/flask, latest');
  // not one repo line: the field keeps its other answers
  assert.equal(repoAddOption('pallets/flask\nnginx'), null);
  assert.equal(repoAddOption('flask'), null);
  assert.equal(repoAddOption('pallets/flask and more'), null);
  assert.equal(repoAddOption(''), null);
});
test('a CVE of two packages counts once, as the card and the tile count it', () => {
  const cves = [
    ['CVE-2024-0001', 'one', '1.0.0', '2.0.0'],
    ['CVE-2024-0001', 'two', '1.0.0', '2.0.0'],
  ];
  const st = stWith(repoOf('a', 'alpha', null, { status: 'ok', cves }));
  assert.equal(rowStateText(st, st.drawing.systems[0]), '1 CVE');
});

test('a harmful package comes before every number, and a running check is said', () => {
  const harmful = [{ name: 'virus', version: '1.0.0' }];
  const st = stWith(repoOf('a', 'alpha', null, { status: 'ok', without: 1, harmful }));
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'Harmful package: virus');
  const more = stWith(
    repoOf('a', 'alpha', null, {
      status: 'ok',
      cves: [['CVE-2024-0001', 'one', '1.0.0', '2.0.0']],
      harmful: [...harmful, { name: 'virus', version: '1.1.0' }, { name: 'worm', version: '2.0.0' }],
    })
  );
  assert.equal(rowStateText(more, more.drawing.systems[0]), 'Harmful package: virus and 1 more, 1 CVE');
  st.systemInfo = new Map([['t1', { state: 'checking' }]]);
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'Being checked…');
});

test('names that are not sure say to check where they come from (task 114)', () => {
  // only unsure ones: the row tells to check, never "Harmful package", and the
  // CVEs stand behind
  const unsure = stWith(
    repoOf('k', 'alias', null, {
      status: 'ok',
      cves: [['CVE-2024-0001', 'one', '1.0.0', '2.0.0']],
      harmful: [
        { name: 'eslint-v7', version: '7.32.0', sure: false },
        { name: 'scheduler-0-13', version: '0.13.0', sure: false },
      ],
    })
  );
  assert.equal(
    rowStateText(unsure, unsure.drawing.systems[0]),
    'Check 2 packages with the names of harmful ones, 1 CVE'
  );
  // one: the singular words, and no CVEs behind
  const one = stWith(
    repoOf('k', 'alias', null, {
      status: 'ok',
      harmful: [{ name: 'scheduler-0-13', version: '0.13.0', sure: false }],
    })
  );
  assert.equal(
    rowStateText(one, one.drawing.systems[0]),
    'Check 1 package with the name of a harmful one'
  );
  // with a sure one among them: the sure names only, never the harmless ones
  const mixed = stWith(
    repoOf('v', 'virus', null, {
      status: 'ok',
      harmful: [
        { name: 'virus', version: '1.2.3', sure: true },
        { name: 'eslint-v7', version: '7.32.0', sure: false },
      ],
    })
  );
  assert.equal(rowStateText(mixed, mixed.drawing.systems[0]), 'Harmful package: virus');
  // two versions of one package are one name
  const twice = stWith(
    repoOf('k', 'alias', null, {
      status: 'ok',
      harmful: [
        { name: 'eslint-v7', version: '7.32.0', sure: false },
        { name: 'eslint-v7', version: '7.31.0', sure: false },
      ],
    })
  );
  assert.equal(rowStateText(twice, twice.drawing.systems[0]), 'Check 1 package with the name of a harmful one');
  // a file without the sure reads as sure, as it always did
  const oldFile = stWith(
    repoOf('v', 'virus', null, { status: 'ok', harmful: [{ name: 'virus', version: '1.2.3' }] })
  );
  assert.equal(rowStateText(oldFile, oldFile.drawing.systems[0]), 'Harmful package: virus');
});

// --- the rows of a repo that is a product -------------------------------------

// A state of a product repo: the drawing's own shape, the store's info with
// its product, and the environment data that names the repo and its tags.
const productSt = (repo, info, rows) => ({
  drawing: { systems: [{ id: 't1', kind: 'webapp', name: repo.name, repo }] },
  findings: (rows && rows.findings) || [],
  unsure: (rows && rows.unsure) || [],
  systemInfo: new Map([['t1', info]]),
  environment: { products: [{ id: 'php', name: 'PHP', repos: ['php/php-src'], repo_tags: ['php-'] }] },
});
const phpInfo = (product) => ({ state: 'unchecked', repo: true, reason: 'It has not been checked yet', product });
const phpProduct = (extra) => ({ id: 'php', name: 'PHP', version: null, state: 'ok', ...extra });
// the rows of the task's sentence: 1 CVE of the check, 775 to check by hand,
// the first 5 of them attacked
function taskRows() {
  const findings = [{ system: 't1', cve: 'CVE-S-1', priority: 'P4', pkg: 'one' }];
  const unsure = [];
  for (let i = 0; i < 775; i += 1) {
    unsure.push({ system: 't1', cve: 'CVE-H-' + i, priority: i < 5 ? 'P1+' : 'P2', sure: false, pkg: '' });
  }
  return { findings, unsure };
}

test('a product repo without a version says its CVEs and asks for a tag', () => {
  const repo = repoOf('php', 'php-src', null, {
    status: 'ok',
    cves: [['CVE-S-1', 'one', '1.0.0', null]],
  });
  const st = productSt(repo, phpInfo(phpProduct()), taskRows());
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    'PHP itself: 775 to check by hand, 5 of them attacked. Give a tag, like php-1.2.3. 1 CVE in its packages.'
  );
  // the same, while the repo was not checked: the row says so
  const unchecked = productSt(repoOf('php', 'php-src', null), phpInfo(phpProduct()), taskRows());
  assert.equal(
    rowStateText(unchecked, unchecked.drawing.systems[0]),
    'PHP itself: 775 to check by hand, 5 of them attacked, packages not checked. Give a tag, like php-1.2.3. 1 CVE in its packages.'
  );
});

test('a product repo with a version says its CVEs, and the attacked part only when there is one', () => {
  const findings = [];
  const unsure = [];
  for (let i = 0; i < 63; i += 1) findings.push({ system: 't1', cve: 'CVE-F-' + i, priority: 'P2', pkg: '' });
  for (let i = 0; i < 7; i += 1) unsure.push({ system: 't1', cve: 'CVE-H-' + i, priority: 'P2', sure: false, pkg: '' });
  const repo = repoOf('php', 'php-src', 'php-8.1.10', { status: 'ok', cves: [] });
  const st = productSt(repo, phpInfo(phpProduct({ version: '8.1.10' })), { findings, unsure });
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'PHP itself: 63 CVEs, 7 to check by hand.');
  // two of the seven are attacked: the row says so
  unsure[0].priority = 'P1+';
  unsure[1].priority = 'P1+';
  const withAttack = productSt(repo, phpInfo(phpProduct({ version: '8.1.10' })), { findings, unsure });
  assert.equal(
    rowStateText(withAttack, withAttack.drawing.systems[0]),
    'PHP itself: 63 CVEs, 7 to check by hand, 2 of them attacked.'
  );
  // while the repo was not checked, the row adds it
  const unchecked = productSt(
    repoOf('php', 'php-src', 'php-8.1.10'),
    phpInfo(phpProduct({ version: '8.1.10' })),
    { findings, unsure }
  );
  assert.equal(
    rowStateText(unchecked, unchecked.drawing.systems[0]),
    'PHP itself: 63 CVEs, 7 to check by hand, 2 of them attacked, packages not checked.'
  );
  // the check found no package list: that is no missing check
  const noList = productSt(
    repoOf('php', 'php-src', 'php-8.1.10', { status: 'no-packages', cves: [] }),
    phpInfo(phpProduct({ version: '8.1.10' })),
    { findings, unsure }
  );
  assert.equal(
    rowStateText(noList, noList.drawing.systems[0]),
    'PHP itself: 63 CVEs, 7 to check by hand, 2 of them attacked, no package list found.'
  );
});

test('the CVEs of the packages are never called the CVEs of the product', () => {
  const findings = [
    { system: 't1', cve: 'CVE-1', priority: 'P2', pkg: '' },
    { system: 't1', cve: 'CVE-1', priority: 'P2', pkg: 'one' },
    { system: 't1', cve: 'CVE-2', priority: 'P2', pkg: 'one' },
    { system: 't1', cve: 'CVE-3', priority: 'P2', pkg: 'two' },
  ];
  const repo = repoOf('php', 'php-src', 'php-8.1.10', { status: 'ok', cves: [] });
  const product = phpInfo(phpProduct({ version: '8.1.10' }));
  const both = productSt(repo, product, { findings });
  assert.equal(rowStateText(both, both.drawing.systems[0]), 'PHP itself: 1 CVE. 2 CVEs in its packages.');
  // nothing in the product: only the packages are named
  const only = productSt(repo, product, { findings: findings.slice(2) });
  assert.equal(rowStateText(only, only.drawing.systems[0]), '2 CVEs in its packages.');
});

test('a product whose lookup failed says it could not be checked', () => {
  for (const state of ['failed', 'too_many']) {
    const st = productSt(
      repoOf('php', 'php-src', null, { status: 'ok', cves: [] }),
      phpInfo(phpProduct({ version: '8.1.10', state })),
      {}
    );
    assert.equal(rowStateText(st, st.drawing.systems[0]), 'PHP itself: could not be checked.');
  }
  // the harmful package stays before it
  const harmful = productSt(
    repoOf('php', 'php-src', null, { status: 'ok', harmful: [{ name: 'virus', version: '1.0.0' }] }),
    phpInfo(phpProduct({ state: 'failed' })),
    {}
  );
  assert.equal(rowStateText(harmful, harmful.drawing.systems[0]), 'Harmful package: virus');
});

test('the product row reads the same rule for the names that are not sure (task 114)', () => {
  const st = productSt(
    repoOf('php', 'php-src', null, {
      status: 'ok',
      harmful: [{ name: 'scheduler-0-13', version: '0.13.0', sure: false }],
    }),
    phpInfo(phpProduct({ state: 'failed' })),
    {}
  );
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    'Check 1 package with the name of a harmful one'
  );
});

test('"No known CVEs" stands on a product repo only when it answered with a version and holds nothing', () => {
  const clean = repoOf('php', 'php-src', 'php-8.1.10', { status: 'ok', cves: [] });
  // the product answered with a version and holds no CVE: the clean sentence
  const st = productSt(clean, phpInfo(phpProduct({ version: '8.1.10' })), {});
  assert.equal(rowStateText(st, st.drawing.systems[0]), 'No known CVEs');
  // without a version the product's CVEs are not known: never the clean sentence
  const noVersion = productSt(
    repoOf('php', 'php-src', null, { status: 'ok', cves: [] }),
    phpInfo(phpProduct()),
    {}
  );
  assert.notEqual(rowStateText(noVersion, noVersion.drawing.systems[0]), 'No known CVEs');
  assert.equal(rowStateText(noVersion, noVersion.drawing.systems[0]), 'No CVE found in what could be checked');
  // with a version, but a check that was not read in full: the words of the check
  const partial = productSt(
    repoOf('php', 'php-src', 'php-8.1.10', { status: 'partial', packages: 4, noVersion: 4, notes: ['one package was not read'] }),
    phpInfo(phpProduct({ version: '8.1.10' })),
    {}
  );
  assert.equal(rowStateText(partial, partial.drawing.systems[0]), 'Nothing could be checked: no package has an exact version');
});

test('a product row counts each CVE once, and the lookup that has not answered says nothing yet', () => {
  // a CVE the findings hold is not counted again in the unsure rows
  const st = productSt(
    repoOf('php', 'php-src', null),
    phpInfo(phpProduct()),
    {
      findings: [{ system: 't1', cve: 'CVE-1', priority: 'P1+', pkg: '' }],
      unsure: [
        { system: 't1', cve: 'CVE-1', priority: 'P1+', sure: false, pkg: '' },
        { system: 't1', cve: 'CVE-2', priority: 'P2', sure: false, pkg: '' },
      ],
    }
  );
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    'PHP itself: 1 CVE, 1 to check by hand, packages not checked. Give a tag, like php-1.2.3.',
    'the CVE of the findings is not a second one in the hand, the attacked part belongs to the hand, and the repo was not checked'
  );
  // the waiting product: the words of the check stand, as today
  const waiting = productSt(
    repoOf('php', 'php-src', null),
    phpInfo(phpProduct({ state: 'waiting' })),
    {}
  );
  assert.equal(rowStateText(waiting, waiting.drawing.systems[0]), 'Not checked yet');
});

test('a repo that is no product, and older data without repos, read as today', () => {
  // no product at all: the words of the check, even with CVE rows of its own
  const none = productSt(
    repoOf('me', 'php-src', null, { status: 'ok', cves: [['CVE-1', 'one', '1.0.0', '2.0.0']] }),
    { state: 'ok', repo: true, product: null },
    {}
  );
  assert.equal(rowStateText(none, none.drawing.systems[0]), '1 CVE');
  const unchecked = productSt(repoOf('me', 'php-src', null), { state: 'unchecked', repo: true, product: null }, {});
  assert.equal(rowStateText(unchecked, unchecked.drawing.systems[0]), 'Not checked yet');
  // older data: the store gives no product, and the row never asks for one
  const older = stWith(repoOf('p', 'php-src', null, { status: 'ok', cves: [] }));
  assert.equal(rowStateText(older, older.drawing.systems[0]), 'No known CVEs');
});

// --- the note of the package lists a repo cannot read (task 108) -------------

test('the row names the lists it cannot read, and never looks finished', () => {
  const st = stWith(
    repoOf('p', 'phoenix', null, {
      status: 'partial',
      packages: 2,
      notes: ['Not read: mix.lock (Elixir).'],
      cves: [['CVE-2026-108001', 'phoenix_html', '2.13.3', '2.14.0']],
    }),
    repoOf('z', 'zero', null, {
      status: 'partial',
      packages: 1,
      notes: ['Not read: mix.lock (Elixir).'],
    }),
    repoOf('y', 'yolo', null, {
      status: 'no-packages',
      notes: ['Not read: Package.resolved (Swift), so nothing could be checked.'],
    })
  );
  // a CVE and a note: the CVEs stand, then the note, and ", not all checked"
  assert.equal(
    rowStateText(st, st.drawing.systems[0]),
    '1 CVE, not all checked. Not read: mix.lock (Elixir).'
  );
  // no CVE: the hedged sentence, never the clean one, and the note beside it
  assert.equal(
    rowStateText(st, st.drawing.systems[1]),
    'No CVE found in what could be checked. Not read: mix.lock (Elixir).'
  );
  // a repo that holds only a list the page cannot read: the sentence, not
  // "No package list found"
  assert.equal(
    rowStateText(st, st.drawing.systems[2]),
    'Not read: Package.resolved (Swift), so nothing could be checked.'
  );
  // a repo without the note keeps the words of today
  const ok = stWith(repoOf('d', 'delta', null, { status: 'ok' }));
  assert.equal(rowStateText(ok, ok.drawing.systems[0]), 'No known CVEs');
});
