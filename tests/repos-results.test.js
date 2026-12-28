// The results screen's model: the order of the rows, the words of a row and
// the sentence under the headline. Pure functions, no DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  repoModel,
  headlineRepo,
  summaryLine,
  refText,
  packageText,
  notCheckedText,
  countsOf,
  malwareOf,
  quietLines,
  firstLineText,
  nothingChecked,
  packagesChecked,
  canRest,
  isChecked,
  isClean,
  clock,
  packagesLine,
  unreadNoteText,
  harmfulUnsureText,
  githubListHolds,
} from '../site/repos/results.js';

// One advisory: its CVEs, its package and the version that repairs it.
function advisory(id, cves, ecosystem, name, fixed) {
  const events = [{ introduced: '0' }];
  if (fixed !== null) events.push({ fixed });
  return {
    id,
    cves,
    malware: id.slice(0, 4) === 'MAL-',
    summary: null,
    affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events }] }],
  };
}

function repo(key, owner, name, ref, status, extra = {}) {
  return {
    key,
    owner,
    name,
    ref,
    status,
    sha: null,
    packages: [],
    noVersion: 0,
    notes: [],
    limitUntil: null,
    findings: [],
    ...extra,
  };
}

function finding(ecosystem, name, version, id) {
  return { ecosystem, name, version, files: [], own: false, advisory: id };
}

// The check of the order test: one repo of every shape the rows can hold.
function bigCheck() {
  const advisories = new Map([
    ['MAL-2026-0001', advisory('MAL-2026-0001', [], 'npm', 'virus', '9.9.9')],
    [
      'GHSA-lib',
      advisory('GHSA-lib', ['CVE-2021-44228', 'CVE-2020-1472', 'CVE-2024-3094'], 'npm', 'lib', '2.0.0'),
    ],
    [
      'GHSA-xstream-1',
      advisory('GHSA-xstream-1', ['CVE-2021-44228', 'CVE-2024-3094', 'CVE-2006-3017'], 'Maven', 'com.thoughtworks.xstream:xstream', '1.4.21'),
    ],
    ['GHSA-test-one', advisory('GHSA-test-one', ['CVE-2021-44228'], 'npm', 'one', '2.0.0')],
    ['GHSA-test-two', advisory('GHSA-test-two', ['CVE-2024-3094'], 'npm', 'one', '2.0.0')],
    ['GHSA-taint', advisory('GHSA-taint', ['CVE-2021-44228'], 'npm', '<img src=x onerror=alert(1)>', '2.0.0')],
    ['GHSA-wide', advisory('GHSA-wide', ['CVE-2020-99999'], 'npm', 'wide', '3.0.0')],
  ]);
  const repos = [
    repo('v/virus', 'v', 'virus', null, 'ok', {
      packages: [{ ecosystem: 'npm', name: 'virus', version: '1.2.3', files: [] }],
      findings: [finding('npm', 'virus', '1.2.3', 'MAL-2026-0001')],
    }),
    repo('l/lib@2.2.0', 'l', 'lib', '2.2.0', 'ok', {
      packages: [{ ecosystem: 'npm', name: 'lib', version: '1.0.0', files: [] }],
      findings: [finding('npm', 'lib', '1.0.0', 'GHSA-lib')],
    }),
    repo('e/eleven', 'e', 'eleven', null, 'ok', {
      packages: [{ ecosystem: 'Maven', name: 'com.thoughtworks.xstream:xstream', version: '1.4.5', files: [] }],
      findings: [finding('Maven', 'com.thoughtworks.xstream:xstream', '1.4.5', 'GHSA-xstream-1')],
    }),
    repo('m/lib@3.0.0', 'm', 'lib', '3.0.0', 'ok', {
      packages: [{ ecosystem: 'npm', name: 'one', version: '1.0.0', files: [] }],
      findings: [finding('npm', 'one', '1.0.0', 'GHSA-test-one'), finding('npm', 'one', '1.0.0', 'GHSA-test-two')],
    }),
    repo('t/taint', 't', 'taint', null, 'ok', {
      packages: [{ ecosystem: 'npm', name: '<img src=x onerror=alert(1)>', version: '1.0.0', files: [] }],
      findings: [finding('npm', '<img src=x onerror=alert(1)>', '1.0.0', 'GHSA-taint')],
    }),
    repo('d/delta', 'd', 'delta', null, 'ok', {
      packages: [{ ecosystem: 'npm', name: 'two', version: '1.0.0', files: [] }],
    }),
    repo('w/wide', 'w', 'wide', null, 'ok', {
      packages: [{ ecosystem: 'npm', name: 'wide', version: '2.0.0', files: [] }],
      findings: [finding('npm', 'wide', '2.0.0', 'GHSA-wide')],
    }),
    repo('n/nose@1a2b3c4d', 'n', 'nose', '1a2b3c4d', 'no-packages'),
    repo('o/omit', 'o', 'omit', null, 'not-found'),
    repo('p/press', 'p', 'press', null, 'limit', { limitUntil: '2026-12-26T14:20:00Z' }),
    repo('q/quiet', 'q', 'quiet', null, 'no-packages'),
    repo('r/ref@v9', 'r', 'ref', 'v9', 'no-ref'),
    repo('s/sad', 's', 'sad', null, 'failed'),
  ];
  const rows = [
    { cve: 'CVE-2021-44228', priority: 'P1+' },
    { cve: 'CVE-2020-1472', priority: 'P1+' },
    { cve: 'CVE-2024-3094', priority: 'P1' },
    { cve: 'CVE-2006-3017', priority: 'P2' },
    { cve: 'CVE-2020-99999', priority: 'Unscored' },
  ];
  return { repos, advisories, rows };
}

test('the rows stand: harmful first, then most P1+, then P1, then P2, then the name, and the not checked last', () => {
  const check = bigCheck();
  const model = repoModel(check, check.rows);
  const keys = model.entries.map((e) => e.repo.key);
  assert.deepEqual(keys, [
    'v/virus',
    'l/lib@2.2.0',
    'e/eleven',
    'm/lib@3.0.0',
    't/taint',
    'd/delta',
    'w/wide',
    'n/nose@1a2b3c4d',
    'o/omit',
    'p/press',
    'q/quiet',
    'r/ref@v9',
    's/sad',
  ]);
});

test('the headline names the worst repo that has a P1+ or a P1, with its owner beside a fork', () => {
  const check = bigCheck();
  const model = repoModel(check, check.rows);
  assert.deepEqual(headlineRepo(model.entries), { name: 'l/lib' });
  // without a second "lib" the name stands alone
  const alone = { repos: check.repos.filter((r) => r.key !== 'm/lib@3.0.0'), advisories: check.advisories };
  assert.deepEqual(headlineRepo(repoModel(alone, check.rows).entries), { name: 'lib' });
  // no P1+ and no P1: no headline of a repo
  const none = { repos: check.repos.filter((r) => ['d/delta', 'w/wide', 'o/omit'].includes(r.key)), advisories: check.advisories };
  assert.equal(headlineRepo(repoModel(none, check.rows).entries), null);
});

test('the sentence under the headline counts the repos, the CVEs and the extra ids', () => {
  const check = bigCheck();
  const entries = repoModel(check, check.rows).entries;
  assert.equal(
    summaryLine(entries, 6, 2, 1),
    '13 repos: 7 checked, 6 not. 6 CVEs, attackers use 2 of them, 1 more from your list.'
  );
  assert.equal(summaryLine(entries, 5, 0, 0), '13 repos: 7 checked, 6 not. 5 CVEs, attackers use 0 of them.');
  assert.equal(summaryLine([entries[0]], 1, 1, 0), '1 repo: 1 checked, 0 not. 1 CVE, attackers use 1 of them.');
});

test('the quiet ref says latest, tag or commit', () => {
  assert.equal(refText(repo('a/a', 'a', 'a', null, 'ok')), 'latest');
  assert.equal(refText(repo('a/a', 'a', 'a', '', 'ok')), 'latest');
  assert.equal(refText(repo('a/a', 'a', 'a', '2.2.0', 'ok')), 'tag 2.2.0');
  assert.equal(refText(repo('a/a', 'a', 'a', 'v9', 'ok')), 'tag v9');
  assert.equal(refText(repo('a/a', 'a', 'a', '1a2b3c4', 'ok')), 'commit 1a2b3c4');
  assert.equal(refText(repo('a/a', 'a', 'a', 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678', 'ok')), 'commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678');
  // a short hex is a tag, not a commit
  assert.equal(refText(repo('a/a', 'a', 'a', '123456', 'ok')), 'tag 123456');
});

test('a Maven name shows the part after the colon', () => {
  assert.equal(packageText('com.thoughtworks.xstream:xstream'), 'xstream');
  assert.equal(packageText('one'), 'one');
  assert.equal(packageText(null), '');
});

test('every state that was not checked says its own word', () => {
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'not-found')), 'GitHub does not show this repo: it is private or the name is wrong.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', 'v9', 'no-ref')), 'This repo has no tag or commit "v9".');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'no-ref')), 'This repo has no tag or commit.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'no-packages')), 'No package list found, so nothing could be checked.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'limit', { limitUntil: '2026-12-26T14:20:00Z' })), 'GitHub allows 60 questions an hour. Try again after ' + clock('2026-12-26T14:20:00Z') + '.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'limit')), 'GitHub allows 60 questions an hour.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'too-many')), 'Only 50 repos at once.');
  assert.equal(notCheckedText(repo('a/a', 'a', 'a', null, 'failed')), 'GitHub did not answer.');
});

test('the first line of a row: the step, its count, and the two plain words', () => {
  const check = bigCheck();
  const model = repoModel(check, check.rows);
  const by = new Map(model.entries.map((e) => [e.repo.key, e]));
  assert.deepEqual(by.get('e/eleven').first, {
    lead: 'First: update xstream 1.4.5 to 1.4.21.',
    rest: ' It clears 3 CVEs, among them 1 P1+ and 1 P1.',
  });
  assert.deepEqual(by.get('t/taint').first, {
    lead: 'First: update <img src=x onerror=alert(1)> 1.0.0 to 2.0.0.',
    rest: ' It clears 1 CVE, among them 1 P1+.',
  });
  // a step whose CVEs are none of the urgent ones says only the count
  assert.deepEqual(by.get('w/wide').first, {
    lead: 'First: update wide 2.0.0 to 3.0.0.',
    rest: ' It clears 1 CVE.',
  });
  // no step with CVEs, and the clean word only for an ok repo without one
  const stuck = repoModel({ repos: [repo('x/x', 'x', 'x', null, 'ok', { packages: [{ ecosystem: 'npm', name: 'p', version: '1.0.0', files: [] }], findings: [finding('npm', 'p', '1.0.0', 'GHSA-nofix')] })], advisories: new Map([['GHSA-nofix', advisory('GHSA-nofix', ['CVE-2021-44228'], 'npm', 'p', null)]]) }, check.rows);
  assert.deepEqual(stuck.entries[0].first, { plain: 'No fixed version is known yet.' });
  assert.deepEqual(by.get('d/delta').first, { plain: 'No known CVEs.' });
  assert.equal(by.get('v/virus').first, null);
});

test('the counts hold the six slots and the total, and a CVE the ranking does not know is not rated', () => {
  const check = bigCheck();
  const model = repoModel(check, check.rows);
  const by = new Map(model.entries.map((e) => [e.repo.key, e]));
  assert.deepEqual(by.get('l/lib@2.2.0').counts, { 'P1+': 2, P1: 1, P2: 0, P3: 0, P4: 0, Unscored: 0, total: 3 });
  assert.deepEqual(by.get('w/wide').counts, { 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 1, total: 1 });
  assert.deepEqual(by.get('v/virus').counts, { 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0, total: 0 });
  // a priority the model has never seen counts as not rated yet
  const odd = countsOf(repo('x/x', 'x', 'x', null, 'ok', { findings: [finding('npm', 'p', '1.0.0', 'GHSA-odd')] }), new Map([['GHSA-odd', advisory('GHSA-odd', ['CVE-1'], 'npm', 'p', '2.0.0')]]), () => 'P9');
  assert.equal(odd.Unscored, 1);
  assert.equal(odd.total, 1);
});

test('the harmful packages of a repo are the findings of a malware advisory', () => {
  const check = bigCheck();
  const model = repoModel(check, check.rows);
  const by = new Map(model.entries.map((e) => [e.repo.key, e]));
  // the advisory holds the version in its range (0 to 9.9.9): sure (task 114)
  assert.deepEqual(by.get('v/virus').malware, [{ name: 'virus', version: '1.2.3', sure: true }]);
  assert.deepEqual(malwareOf(repo('x/x', 'x', 'x', null, 'ok'), new Map()), []);
  assert.equal(canRest(repo('x/x', 'x', 'x', null, 'limit')), true);
  assert.equal(canRest(repo('x/x', 'x', 'x', null, 'failed')), true);
  assert.equal(canRest(repo('x/x', 'x', 'x', null, 'not-found')), false);
  assert.equal(isChecked(repo('x/x', 'x', 'x', null, 'ok')), true);
  assert.equal(isChecked(repo('x/x', 'x', 'x', null, 'partial')), true);
  assert.equal(isChecked(repo('x/x', 'x', 'x', null, 'limit')), false);
});

// --- task 114: "harmful" only when it is known ---------------------------------

// One malware advisory of any shape: its versions list and its ranges.
function malwareAdvisory(id, ecosystem, name, extra) {
  return {
    id,
    cves: [],
    malware: true,
    summary: null,
    affected: [Object.assign({ package: { ecosystem, name } }, extra)],
  };
}

test('a harmful name is sure only when the advisory holds this exact version', () => {
  // the four real shapes of the task
  // 1. a versions list without the version, and a range without an end: the
  //    yarn-alias case, where OSV answers for every version: never sure
  // 2. an empty list with an open range: nothing holds the version
  // 3. a bounded range that holds it: "introduced 1.0.0, fixed 1.2.11"
  // 4. the version in the list
  const advisories = new Map([
    [
      'MAL-1',
      malwareAdvisory('MAL-1', 'npm', 'eslint-v7', {
        versions: ['4.0.0', '4.0.1', '9.9.9'],
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      }),
    ],
    [
      'MAL-2',
      malwareAdvisory('MAL-2', 'npm', 'scheduler-0-13', {
        versions: [],
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      }),
    ],
    [
      'MAL-3',
      malwareAdvisory('MAL-3', 'npm', 'fsevents', {
        ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.11' }] }],
      }),
    ],
    [
      'MAL-4',
      malwareAdvisory('MAL-4', 'npm', 'one', {
        versions: ['7.32.0'],
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      }),
    ],
  ]);
  const of = (name, version, id) =>
    malwareOf(
      repo('x/x', 'x', 'x', null, 'ok', { findings: [finding('npm', name, version, id)] }),
      advisories
    );
  assert.deepEqual(of('eslint-v7', '7.32.0', 'MAL-1'), [
    { name: 'eslint-v7', version: '7.32.0', sure: false },
  ]);
  assert.deepEqual(of('scheduler-0-13', '0.13.0', 'MAL-2'), [
    { name: 'scheduler-0-13', version: '0.13.0', sure: false },
  ]);
  assert.deepEqual(of('fsevents', '1.1.2', 'MAL-3'), [{ name: 'fsevents', version: '1.1.2', sure: true }]);
  assert.deepEqual(of('one', '7.32.0', 'MAL-4'), [{ name: 'one', version: '7.32.0', sure: true }]);
  // the ends of a bounded range: "fixed" is above the version, "last_affected"
  // holds it as well; a version at or past the end is not held
  const ends = new Map([
    [
      'MAL-5',
      malwareAdvisory('MAL-5', 'npm', 'p', {
        ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { last_affected: '2.0.0' }] }],
      }),
    ],
  ]);
  const at = (version) =>
    malwareOf(repo('x/x', 'x', 'x', null, 'ok', { findings: [finding('npm', 'p', version, 'MAL-5')] }), ends);
  assert.deepEqual(at('2.0.0'), [{ name: 'p', version: '2.0.0', sure: true }]);
  assert.deepEqual(at('2.0.1'), [{ name: 'p', version: '2.0.1', sure: false }]);
});

test('several advisories for one name and version: sure when one of them is', () => {
  const advisories = new Map([
    [
      'MAL-6',
      malwareAdvisory('MAL-6', 'npm', 'two', {
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      }),
    ],
    [
      'MAL-7',
      malwareAdvisory('MAL-7', 'npm', 'two', {
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
      }),
    ],
  ]);
  const both = repo('x/x', 'x', 'x', null, 'ok', {
    findings: [finding('npm', 'two', '1.0.0', 'MAL-6'), finding('npm', 'two', '1.0.0', 'MAL-7')],
  });
  assert.deepEqual(malwareOf(both, advisories), [{ name: 'two', version: '1.0.0', sure: true }]);
  // and the other way round: the unsure advisory first
  const first = repo('x/x', 'x', 'x', null, 'ok', {
    findings: [finding('npm', 'two', '1.0.0', 'MAL-7'), finding('npm', 'two', '1.0.0', 'MAL-6')],
  });
  assert.deepEqual(malwareOf(first, advisories), [{ name: 'two', version: '1.0.0', sure: true }]);
});

test('the words of the names that are not sure: one, three, four and five', () => {
  assert.equal(
    harmfulUnsureText([{ name: 'scheduler-0-13', version: '0.13.0', sure: false }]),
    'scheduler-0-13 0.13.0 has the name of a harmful package. Check where it comes from.'
  );
  assert.equal(
    harmfulUnsureText([
      { name: 'eslint-v7', version: '7.32.0', sure: false },
      { name: 'eslint-v9', version: '9.2.0', sure: false },
    ]),
    '2 packages have the names of harmful packages: eslint-v7 and eslint-v9. Check where they come from.'
  );
  assert.equal(
    harmfulUnsureText([
      { name: 'eslint-v7', version: '7.32.0', sure: false },
      { name: 'eslint-v9', version: '9.2.0', sure: false },
      { name: 'scheduler-0-13', version: '0.13.0', sure: false },
    ]),
    '3 packages have the names of harmful packages: eslint-v7, eslint-v9 and scheduler-0-13. Check where they come from.'
  );
  assert.equal(
    harmfulUnsureText([
      { name: 'eslint-v7', version: '7.32.0', sure: false },
      { name: 'eslint-v9', version: '9.2.0', sure: false },
      { name: 'scheduler-0-13', version: '0.13.0', sure: false },
      { name: 'react-16', version: '16.13.1', sure: false },
    ]),
    '4 packages have the names of harmful packages: eslint-v7, eslint-v9, scheduler-0-13 and 1 more. Check where they come from.'
  );
  assert.equal(
    harmfulUnsureText([
      { name: 'eslint-v7', version: '7.32.0', sure: false },
      { name: 'eslint-v9', version: '9.2.0', sure: false },
      { name: 'scheduler-0-13', version: '0.13.0', sure: false },
      { name: 'react-16', version: '16.13.1', sure: false },
      { name: 'react-17', version: '17.0.2', sure: false },
    ]),
    '5 packages have the names of harmful packages: eslint-v7, eslint-v9, scheduler-0-13 and 2 more. Check where they come from.'
  );
  // two versions of one package are one name, and then no version is told
  assert.equal(
    harmfulUnsureText([
      { name: 'eslint-v7', version: '7.32.0', sure: false },
      { name: 'eslint-v7', version: '7.31.0', sure: false },
    ]),
    'eslint-v7 has the name of a harmful package. Check where it comes from.'
  );
  assert.equal(harmfulUnsureText([]), '');
});

test('a repo with only unsure names stands after the repos with attacked CVEs', () => {
  const advisories = new Map([
    [
      'MAL-2026-0002',
      malwareAdvisory('MAL-2026-0002', 'npm', 'eslint-v7', {
        versions: ['4.0.0', '4.0.1', '9.9.9'],
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      }),
    ],
    ['GHSA-lib', advisory('GHSA-lib', ['CVE-2021-44228'], 'npm', 'lib', '2.0.0')],
    ['MAL-2026-0001', advisory('MAL-2026-0001', [], 'npm', 'virus', '9.9.9')],
  ]);
  const check = {
    repos: [
      repo('k/alias', 'k', 'alias', null, 'ok', {
        packages: [{ ecosystem: 'npm', name: 'eslint-v7', version: '7.32.0', files: [] }],
        findings: [finding('npm', 'eslint-v7', '7.32.0', 'MAL-2026-0002')],
      }),
      repo('l/lib', 'l', 'lib', null, 'ok', {
        packages: [{ ecosystem: 'npm', name: 'lib', version: '1.0.0', files: [] }],
        findings: [finding('npm', 'lib', '1.0.0', 'GHSA-lib')],
      }),
      repo('v/virus', 'v', 'virus', null, 'ok', {
        packages: [{ ecosystem: 'npm', name: 'virus', version: '1.2.3', files: [] }],
        findings: [finding('npm', 'virus', '1.2.3', 'MAL-2026-0001')],
      }),
    ],
    advisories,
  };
  const model = repoModel(check, [{ cve: 'CVE-2021-44228', priority: 'P1+' }]);
  // the sure harmful package first, then the repo with the attacked CVE, and
  // the unsure-only repo last of the three: never before a repo with attacked
  // CVEs, and never calm
  assert.deepEqual(
    model.entries.map((e) => e.repo.key),
    ['v/virus', 'l/lib', 'k/alias']
  );
  assert.deepEqual(headlineRepo(model.entries), { name: 'lib' });
  const alias = model.entries.find((e) => e.repo.key === 'k/alias');
  assert.equal(isClean(alias), false);
  assert.equal(alias.first, null);
});

test('the quiet line of GitHub’s list: a repo of its own list with a CVE or a harmful name', () => {
  const entry = (repo, extra) => Object.assign({ repo, counts: { total: 0 }, malware: [] }, extra || {});
  // read from GitHub's own list, but nothing in it: no line
  assert.equal(githubListHolds([entry({ source: 'github' })]), false);
  // a CVE: the line
  assert.equal(githubListHolds([entry({ source: 'github' }, { counts: { total: 1 } })]), true);
  // a harmful name, sure or not: the line
  assert.equal(
    githubListHolds([entry({ source: 'github' }, { malware: [{ name: 'v', version: '1', sure: false }] })]),
    true
  );
  // read from the files, even with a CVE: no line
  assert.equal(githubListHolds([entry({}, { counts: { total: 1 } })]), false);
  assert.equal(githubListHolds([]), false);
});

test('the quiet lines count the packages and the notes of a partial repo', () => {
  const one = {
    repo: repo('x/x', 'x', 'x', null, 'ok', { packages: [{ ecosystem: 'npm', name: 'p', version: '1.0.0', files: [] }], noVersion: 1 }),
    notes: [],
    without: [],
  };
  assert.deepEqual(quietLines(one), ['1 package, 1 without an exact version: check by hand']);
  const partial = {
    repo: repo('x/x', 'x', 'x', null, 'partial', { packages: [], notes: ['One file was not read.'] }),
    notes: ['One file was not read.'],
    without: [],
  };
  assert.deepEqual(quietLines(partial), ['0 packages', 'One file was not read.']);
});

test('only a repo read in full is clean, in every other state it is not', () => {
  const entry = (status, extra) => repoModel({ repos: [repo('a/b', 'a', 'b', null, status, extra)], advisories: new Map() }, []).entries[0];
  assert.equal(isClean(entry('ok')), true);
  assert.equal(entry('ok').first.plain, 'No known CVEs.');
  for (const status of ['partial', 'not-found', 'no-ref', 'no-packages', 'limit', 'too-many', 'failed']) {
    assert.equal(isClean(entry(status)), false, status);
  }
  for (const extra of [{ noVersion: 1 }, { notes: ['One file was not read.'] }]) {
    assert.equal(isClean(entry('ok', extra)), false);
    assert.equal(entry('ok', extra).first.plain, 'No CVE found in what could be checked.');
  }
});

test('the product of a repo keeps it from clean when it failed or holds a maybe', () => {
  const entry = (extra) => repoModel({ repos: [repo('a/b', 'a', 'b', null, 'ok', extra)], advisories: new Map() }, []).entries[0];
  // without a product the repo can still be clean
  assert.equal(isClean(entry()), true);
  // a product that failed: the data could not say, so nothing is promised
  assert.equal(isClean(entry({ product: { id: 'p', name: 'P', version: null, failed: true } })), false);
  // a product with a CVE to check by hand
  assert.equal(isClean(entry({ product: { id: 'p', name: 'P', version: '1.0', sure: [], maybe: ['CVE-2024-3'] } })), false);
  // a product with sure CVEs: the CVEs are counted, so the total is not zero
  const sure = entry({ product: { id: 'p', name: 'P', version: '1.0', sure: [{ cve: 'CVE-2024-1', fixed: '2.0' }], maybe: [] } });
  assert.equal(sure.counts.total, 1);
  assert.equal(isClean(sure), false);
  // a product without flaws leaves the repo clean, and an odd shape never throws
  assert.equal(isClean(entry({ product: { id: 'p', name: 'P', version: '1.0', sure: [], maybe: [] } })), true);
  assert.equal(isClean(entry({ product: null })), true);
});

test('a repo without a package list still shows the flaws of the project itself', () => {
  const own = { ...finding('GIT', 'curl', '8.0.0', 'CURL-1'), own: true };
  const check = {
    repos: [repo('curl/curl@v8', 'curl', 'curl', 'v8', 'no-packages', { findings: [own] })],
    advisories: new Map([['CURL-1', advisory('CURL-1', ['CVE-2023-38545'], 'GIT', 'curl', null)]]),
  };
  const model = repoModel(check, [{ cve: 'CVE-2023-38545', priority: 'P1' }]);
  const entry = model.entries[0];
  assert.equal(entry.checked, true);
  assert.equal(entry.counts.P1, 1);
  // the row is known (it holds flaws), so its package state is the one quiet
  // line of packagesLine, never the words "nothing could be checked"
  assert.deepEqual(entry.quiet, ['Its packages: no package list found.']);
  assert.match(entry.first.plain, /flaws of the project itself: look for a newer release/);
  assert.match(summaryLine(model.entries, 1, 0, 0), /^1 repo: 1 checked, 0 not/);
});

// One entry of the shape the words read: a checked repo without flaws.
function bareEntry(repo, extra) {
  return Object.assign(
    {
      repo,
      checked: true,
      counts: { total: 0 },
      malware: [],
      without: [],
      notes: [],
      step: null,
      ownOnly: false,
    },
    extra || {}
  );
}

test('nothing could be checked only when every package lacks an exact version', () => {
  // the drawing keeps the number of the packages, a check their list
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 })), true);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: [{}, {}, {}, {}], noVersion: 4 })), true);
  // one package with a version, or no packages at all: no
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 3 })), false);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 0, noVersion: 0 })), false);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: [], noVersion: 1 })), false);
  // a CVE, a harmful package, a flaw without a CVE number, or no check: no
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 }, { counts: { total: 1 } })), false);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 }, { malware: [{ name: 'v', version: '1' }] })), false);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 }, { without: [{}] })), false);
  assert.equal(nothingChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 }, { checked: false })), false);
  assert.equal(nothingChecked(null), false);
});

test('a package was checked when the check was read and a package has an exact version', () => {
  // the 58 packages of the task: 44 with an exact version, 14 without one
  assert.equal(packagesChecked(bareEntry({ status: 'ok', packages: 58, noVersion: 14 })), true);
  // one package with a version is enough
  assert.equal(packagesChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 3 })), true);
  // every package lacks an exact version: nothing was checked
  assert.equal(packagesChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 })), false);
  // a CVE was found: the packages were checked
  assert.equal(packagesChecked(bareEntry({ status: 'ok', packages: 4, noVersion: 4 }, { counts: { total: 1 } })), true);
  // a repo that was not checked at all, like one whose tag does not exist
  assert.equal(packagesChecked(bareEntry({ status: 'no-ref', packages: 0 }, { checked: false })), false);
  assert.equal(packagesChecked(null), false);
});

test('the first line of such a repo says nothing could be checked, with a full stop', () => {
  const pkgs = Array.from({ length: 4 }, (_, i) => ({ ecosystem: 'Packagist', name: 'php/p' + i, version: null, files: [] }));
  const model = repoModel(
    { repos: [repo('p/php-src', 'p', 'php-src', null, 'ok', { packages: pkgs, noVersion: 4 })], advisories: new Map() },
    []
  );
  assert.deepEqual(model.entries[0].first, {
    plain: 'Nothing could be checked: no package has an exact version.',
  });
  // one package with a version keeps the old words
  const mixed = repoModel(
    {
      repos: [
        repo('m/mixed', 'm', 'mixed', null, 'ok', {
          packages: [{ ecosystem: 'Packagist', name: 'php/p0', version: null, files: [] }, { ecosystem: 'Packagist', name: 'php/p1', version: '8.1.0', files: [] }],
          noVersion: 1,
        }),
      ],
      advisories: new Map(),
    },
    []
  );
  assert.deepEqual(mixed.entries[0].first, { plain: 'No CVE found in what could be checked.' });
});

// --- the note of the package lists a repo cannot read (task 108) -------------

test('a repo that holds unread lists and no packages names them, never "No package list found"', () => {
  const sentence = 'Not read: Package.resolved (Swift), so nothing could be checked.';
  const unread = repo('y/yolo', 'y', 'yolo', null, 'no-packages', { notes: [sentence] });
  // the sentence stands where "No package list found" stood today
  assert.equal(notCheckedText(unread), sentence);
  assert.equal(packagesLine(unread), sentence);
  // a repo without a package list keeps the words of today
  const plain = repo('q/quiet', 'q', 'quiet', null, 'no-packages');
  assert.equal(notCheckedText(plain), 'No package list found, so nothing could be checked.');
  assert.equal(packagesLine(plain), 'Its packages: no package list found.');
  // the note is told from the other notes by its mark
  assert.equal(unreadNoteText(unread), sentence);
  assert.equal(unreadNoteText(repo('o/other', 'o', 'other', null, 'partial', { notes: ['One file was not read.'] })), '');
  assert.equal(unreadNoteText(null), '');
});

test('the quiet line of a partial repo with unread lists carries the note', () => {
  const entry = {
    repo: repo('p/phoenix', 'p', 'phoenix', null, 'partial', {
      packages: [{ ecosystem: 'npm', name: 'phoenix_html', version: '2.13.3', files: [] }],
      notes: ['Not read: mix.lock (Elixir).'],
    }),
    notes: ['Not read: mix.lock (Elixir).'],
    without: [],
  };
  assert.deepEqual(quietLines(entry), ['1 package', 'Not read: mix.lock (Elixir).']);
});
