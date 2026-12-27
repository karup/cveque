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
