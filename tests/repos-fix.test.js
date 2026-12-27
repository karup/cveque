// The sorting of the answers: pure functions, tested without a browser and
// without a network. An advisory here is the entry ask.js reads: { id, cves,
// malware, summary, affected } with the OSV affected entries inside.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixedFor, affects, cvesOf, bestStep, mergeRepos } from '../site/repos/fix.js';

// One advisory of the tests.
function adv(id, cves, blocks, extra) {
  return Object.assign({ id, cves: cves || [], malware: false, summary: null, affected: blocks || [] }, extra || {});
}

// One affected entry: the package, its ranges and its versions list.
function block(ecosystem, name, ranges, versions) {
  return { package: { name, ecosystem }, ranges: ranges || [], versions: versions || [] };
}

function semver(...events) {
  return { type: 'SEMVER', events };
}
const intro = (v) => ({ introduced: v });
const fixAt = (v) => ({ fixed: v });
const lastAf = (v) => ({ last_affected: v });

// ---------------------------------------------------------------------------
// fixedFor
// ---------------------------------------------------------------------------

test('fixedFor gives the fixed of the stretch that holds the version', () => {
  const a = adv('GHSA-1', ['CVE-2024-1'], [block('npm', 'left-pad', [semver(intro('0'), fixAt('1.2.4'))])]);
  const pkg = (version) => ({ ecosystem: 'npm', name: 'left-pad', version });
  assert.equal(fixedFor(a, pkg('1.0.0')), '1.2.4');
  assert.equal(fixedFor(a, pkg('1.2.3')), '1.2.4');
  // at the fixed and above it the stretch does not hold, and no fixed lies above
  assert.equal(fixedFor(a, pkg('1.2.4')), null);
  assert.equal(fixedFor(a, pkg('2.0.0')), null);
  // two stretches of one range, in the order of the events
  const b = adv('GHSA-2', ['CVE-2024-2'], [block('npm', 'x', [semver(intro('1.0'), fixAt('2.0'), intro('3.0'), fixAt('4.0'))])]);
  const pkg2 = (version) => ({ ecosystem: 'npm', name: 'x', version });
  assert.equal(fixedFor(b, pkg2('1.5')), '2.0');
  assert.equal(fixedFor(b, pkg2('3.5')), '4.0');
  // no stretch holds 2.5: the smallest fixed above it
  assert.equal(fixedFor(b, pkg2('2.5')), '4.0');
});

test('two release lines with their own fixed', () => {
  // one range with two lines, and two affected entries, each with its own line
  const one = adv('GHSA-3', ['CVE-2024-3'], [block('npm', 'lib', [semver(intro('1.0'), fixAt('1.9'), intro('2.0'), fixAt('2.5'))])]);
  assert.equal(fixedFor(one, { ecosystem: 'npm', name: 'lib', version: '1.5' }), '1.9');
  assert.equal(fixedFor(one, { ecosystem: 'npm', name: 'lib', version: '2.2' }), '2.5');
  const two = adv('GHSA-4', ['CVE-2024-4'], [
    block('npm', 'lib', [semver(intro('0'), fixAt('3.0'))]),
    block('npm', 'lib', [semver(intro('4.0'), fixAt('5.0'))]),
  ]);
  assert.equal(fixedFor(two, { ecosystem: 'npm', name: 'lib', version: '1.0' }), '3.0');
  assert.equal(fixedFor(two, { ecosystem: 'npm', name: 'lib', version: '4.5' }), '5.0');
});

test('a stretch that ends with last_affected or not at all gives null', () => {
  const la = adv('GHSA-5', ['CVE-2024-5'], [block('npm', 'lib', [semver(intro('0'), lastAf('1.0'))])]);
  assert.equal(fixedFor(la, { ecosystem: 'npm', name: 'lib', version: '0.5' }), null);
  assert.equal(affects(la, { ecosystem: 'npm', name: 'lib', version: '0.5' }, '0.5'), true);
  assert.equal(affects(la, { ecosystem: 'npm', name: 'lib', version: '0.5' }, '1.0'), true);
  assert.equal(affects(la, { ecosystem: 'npm', name: 'lib', version: '0.5' }, '1.1'), false);
  const open = adv('GHSA-6', ['CVE-2024-6'], [block('npm', 'lib', [semver(intro('2.0'))])]);
  assert.equal(fixedFor(open, { ecosystem: 'npm', name: 'lib', version: '2.5' }), null);
  assert.equal(affects(open, { ecosystem: 'npm', name: 'lib', version: '2.5' }, '2.5'), true);
  assert.equal(affects(open, { ecosystem: 'npm', name: 'lib', version: '2.5' }, '1.0'), false);
});

test('the versions list is matched exactly', () => {
  const vl = adv('GHSA-7', ['CVE-2024-7'], [block('npm', 'lib', [], ['1.5', '1.6'])]);
  const pkg = { ecosystem: 'npm', name: 'lib', version: '1.5' };
  assert.equal(affects(vl, pkg, '1.5'), true);
  assert.equal(affects(vl, pkg, '1.6'), true);
  assert.equal(affects(vl, pkg, '1.7'), false);
  assert.equal(affects(vl, pkg, '1.5.1'), false);
  // no range, so no fixed to give
  assert.equal(fixedFor(vl, pkg), null);
});

test('a version that cannot be ordered may still apply, never a wrong "gone"', () => {
  const a = adv('GHSA-8', ['CVE-2024-8'], [block('npm', 'lib', [semver(intro('1.0.0'), fixAt('2.0.0'))])]);
  const pkg = { ecosystem: 'npm', name: 'lib', version: '1.0.0' };
  // letters and -rc1: compareVersions orders rc1 only among its own kind, so
  // the version cannot be ordered against the bounds, and affects answers
  // true ("may still apply") rather than a wrong reassurance
  assert.equal(fixedFor(a, { ecosystem: 'npm', name: 'lib', version: 'banana' }), null);
  assert.equal(affects(a, pkg, 'banana'), true);
  assert.equal(fixedFor(a, { ecosystem: 'npm', name: 'lib', version: '1.0.0-rc1' }), null);
  assert.equal(affects(a, pkg, '1.0.0-rc1'), true);
  // but rc1 and rc2 order against each other
  const rc = adv('GHSA-9', ['CVE-2024-9'], [block('npm', 'lib', [semver(intro('1.0.0-rc1'), fixAt('1.0.0-rc2'))])]);
  assert.equal(fixedFor(rc, { ecosystem: 'npm', name: 'lib', version: '1.0.0-rc1' }), '1.0.0-rc2');
  assert.equal(affects(rc, pkg, '1.0.0-rc1'), true);
  assert.equal(affects(rc, pkg, '1.0.0-rc2'), false);
});

test('an advisory without an entry for this package may still apply', () => {
  const a = adv('GHSA-12', ['CVE-2024-12'], [block('npm', 'lib', [semver(intro('0'), fixAt('2.0'))])]);
  // another package of the advisory says nothing about this one
  assert.equal(affects(a, { ecosystem: 'npm', name: 'other', version: '1.0' }, '1.5'), true);
  assert.equal(affects(a, { ecosystem: 'PyPI', name: 'lib', version: '1.0' }, '1.5'), true);
  // a version the advisory orders clearly away is gone
  assert.equal(affects(a, { ecosystem: 'npm', name: 'lib', version: '1.0' }, '9.0'), false);
  // and bestStep does not count the unknown as cleared
  const result = { key: 'bs/none', findings: [findingOf('other', '1.0', 'GHSA-12')] };
  const step = bestStep(result, new Map([['GHSA-12', a]]), () => 'P1+');
  assert.equal(step, null); // no fixed for this package: no step at all
});

test('the ecosystem and the name match the way the task says', () => {
  const maven = adv('GHSA-10', ['CVE-2024-10'], [block('Maven', 'group:artifact', [semver(intro('0'), fixAt('2.0'))])]);
  // the part before a ":" is the ecosystem
  assert.equal(fixedFor(maven, { ecosystem: 'Maven', name: 'group:artifact', version: '1.0' }), '2.0');
  assert.equal(fixedFor(maven, { ecosystem: 'Maven:extra', name: 'group:artifact', version: '1.0' }), '2.0');
  // a name of another ecosystem is another package
  assert.equal(fixedFor(maven, { ecosystem: 'npm', name: 'group:artifact', version: '1.0' }), null);
  // PyPI in PEP 503 form
  const pypi = adv('GHSA-11', ['CVE-2024-11'], [block('PyPI', 'foo-bar', [semver(intro('0'), fixAt('2.0'))])]);
  assert.equal(fixedFor(pypi, { ecosystem: 'PyPI', name: 'Foo_Bar', version: '1.0' }), '2.0');
  assert.equal(affects(pypi, { ecosystem: 'PyPI', name: 'FOO.bar', version: '1.0' }, '1.5'), true);
});

// ---------------------------------------------------------------------------
// cvesOf
// ---------------------------------------------------------------------------

test('cvesOf joins two advisories with one CVE', () => {
  const a1 = adv('GHSA-a', ['CVE-2024-1'], [block('npm', 'left-pad', [semver(intro('0'), fixAt('2.0.0'))])]);
  const a2 = adv('GHSA-b', ['CVE-2024-1'], [block('npm', 'left-pad', [semver(intro('0'), fixAt('3.0.0'))])]);
  const finding = (advisory) => ({ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [], own: false, advisory });
  const result = {
    key: 'cx/repo',
    findings: [finding('GHSA-a'), finding('GHSA-b'), finding('GHSA-unknown')],
  };
  const out = cvesOf(result, new Map([['GHSA-a', a1], ['GHSA-b', a2]]));
  const rows = out.get('CVE-2024-1');
  // each package once per CVE, the fixed the higher one
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', fixed: '3.0.0', own: false });
  assert.equal(out.get('GHSA-unknown'), undefined);
  assert.deepEqual(out.withoutCve, []);
});

test('cvesOf lists the advisories without a CVE', () => {
  const mal = adv('MAL-2024-1', [], [block('npm', 'bad', [semver(intro('0'), fixAt('1.0'))])], { malware: true });
  const result = {
    key: 'cx/repo2',
    findings: [{ ecosystem: 'npm', name: 'bad', version: '0.9', files: [], own: false, advisory: 'MAL-2024-1' }],
  };
  const out = cvesOf(result, new Map([['MAL-2024-1', mal]]));
  assert.equal(out.size, 0);
  assert.deepEqual(out.withoutCve, [{ id: 'MAL-2024-1', name: 'bad', version: '0.9', malware: true }]);
});

test('cvesOf adds the sure CVEs of the product as rows of the project itself, each CVE once', () => {
  const result = {
    key: 'cx/repo3@v1',
    owner: 'px',
    name: 'repo',
    ref: 'v1',
    findings: [],
    product: {
      id: 'php',
      name: 'PHP',
      version: '1.0',
      sure: [
        { cve: 'CVE-2024-1', fixed: '2.0.0' },
        { cve: 'CVE-2024-2', fixed: null },
        { cve: 'CVE-2024-1', fixed: '9.9.9' }, // the same CVE twice stands once
      ],
      maybe: ['CVE-2024-3'],
    },
  };
  const out = cvesOf(result, new Map());
  // the shape of an own flaw: the project itself, the ref, own true
  assert.deepEqual(out.get('CVE-2024-1'), [
    { ecosystem: null, name: 'px/repo', version: 'v1', fixed: '2.0.0', own: true },
  ]);
  assert.deepEqual(out.get('CVE-2024-2'), [
    { ecosystem: null, name: 'px/repo', version: 'v1', fixed: null, own: true },
  ]);
  // the maybe stands nowhere: only the sure ones are rows
  assert.equal(out.get('CVE-2024-3'), undefined);
});

test('cvesOf keeps a CVE the findings already hold, and a failed product says nothing', () => {
  const a = adv('GHSA-p', ['CVE-2024-1'], [block('npm', 'left-pad', [semver(intro('0'), fixAt('2.0.0'))])]);
  const result = {
    key: 'cx/repo4',
    owner: 'px',
    name: 'repo',
    ref: null,
    findings: [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [], own: false, advisory: 'GHSA-p' }],
    product: { id: 'php', name: 'PHP', version: null, sure: [{ cve: 'CVE-2024-1', fixed: '9.9.9' }], maybe: [] },
  };
  const advisories = new Map([['GHSA-p', a]]);
  const out = cvesOf(result, advisories);
  // the CVE stands once, from the findings: the product adds no second row
  const rows = out.get('CVE-2024-1');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].name, 'left-pad');
  assert.equal(rows[0].own, false);
  // a product that failed says nothing
  const failed = { ...result, product: { id: 'php', name: 'PHP', version: null, failed: true } };
  assert.equal(cvesOf(failed, advisories).get('CVE-2024-1').length, 1);
  // without a product the rows are as they were
  const plain = { ...result };
  delete plain.product;
  assert.deepEqual(cvesOf(plain, advisories).get('CVE-2024-1'), rows);
});

// ---------------------------------------------------------------------------
// bestStep
// ---------------------------------------------------------------------------

const findingOf = (name, version, advisory, own) => ({
  ecosystem: 'npm',
  name,
  version,
  files: [],
  own: own === true,
  advisory,
});

test('bestStep gives the update that clears most P1+ first', () => {
  const a = adv('GHSA-sa', ['CVE-A'], [block('npm', 'app-lib', [semver(intro('0'), fixAt('2.0.0'))])]);
  const b = adv('GHSA-sb', ['CVE-B'], [block('npm', 'app-lib', [semver(intro('0'), fixAt('2.0.0'))])]);
  const c = adv('GHSA-sc', ['CVE-C'], [block('npm', 'app-lib', [semver(intro('0'), fixAt('4.0.0'))])]);
  const result = {
    key: 'bs/repo',
    findings: [findingOf('app-lib', '1.0.0', 'GHSA-sa'), findingOf('app-lib', '1.0.0', 'GHSA-sb'), findingOf('app-lib', '1.0.0', 'GHSA-sc')],
  };
  const advisories = new Map([['GHSA-sa', a], ['GHSA-sb', b], ['GHSA-sc', c]]);
  const priorityOf = (cve) => (cve === 'CVE-A' ? 'P1+' : cve === 'CVE-B' ? 'P1' : 'P2');
  const step = bestStep(result, advisories, priorityOf);
  assert.deepEqual(step, { name: 'app-lib', version: '1.0.0', to: '4.0.0', clears: 3, counts: { 'P1+': 1, P1: 1 } });
});

test('bestStep does not count an update that jumps into another affected range', () => {
  // CVE-A has two lines: 1.0.0 lies in the first, 4.0.0 in the second
  const a = adv('GHSA-ja', ['CVE-A'], [block('npm', 'jump-lib', [semver(intro('0'), fixAt('2.0.0'), intro('3.0.0'), fixAt('5.0.0'))])]);
  const b = adv('GHSA-jb', ['CVE-B'], [block('npm', 'jump-lib', [semver(intro('0'), fixAt('4.0.0'))])]);
  const result = {
    key: 'bs/repo2',
    findings: [findingOf('jump-lib', '1.0.0', 'GHSA-ja'), findingOf('jump-lib', '1.0.0', 'GHSA-jb')],
  };
  const advisories = new Map([['GHSA-ja', a], ['GHSA-jb', b]]);
  const priorityOf = (cve) => (cve === 'CVE-A' ? 'P1+' : 'P2');
  const step = bestStep(result, advisories, priorityOf);
  // to is the highest fixed (4.0.0), but 4.0.0 stands in the second line of
  // CVE-A, so CVE-A is not cleared
  assert.deepEqual(step, { name: 'jump-lib', version: '1.0.0', to: '4.0.0', clears: 1, counts: { 'P1+': 0, P1: 0 } });
});

test('bestStep leaves the own flaws out', () => {
  const a = adv('GHSA-own', ['CVE-OWN'], [block('npm', 'own-lib', [semver(intro('0'), fixAt('2.0.0'))])]);
  const only = { key: 'bs/repo3', findings: [findingOf('own-lib', '1.0.0', 'GHSA-own', true)] };
  assert.equal(bestStep(only, new Map([['GHSA-own', a]]), () => 'P1+'), null);
  // a mixed result counts only what is not own
  const b = adv('GHSA-mix', ['CVE-MIX'], [block('npm', 'own-lib', [semver(intro('0'), fixAt('2.0.0'))])]);
  const mixed = {
    key: 'bs/repo4',
    findings: [findingOf('own-lib', '1.0.0', 'GHSA-own', true), findingOf('own-lib', '1.0.0', 'GHSA-mix')],
  };
  const step = bestStep(mixed, new Map([['GHSA-own', a], ['GHSA-mix', b]]), () => 'P1+');
  assert.deepEqual(step, { name: 'own-lib', version: '1.0.0', to: '2.0.0', clears: 1, counts: { 'P1+': 1, P1: 0 } });
  // a package without any fixed is no step
  const la = adv('GHSA-nofix', ['CVE-NF'], [block('npm', 'own-lib', [semver(intro('0'), lastAf('1.0'))])]);
  const nofix = { key: 'bs/repo5', findings: [findingOf('own-lib', '0.5', 'GHSA-nofix')] };
  assert.equal(bestStep(nofix, new Map([['GHSA-nofix', la]]), () => 'P1+'), null);
});

test('bestStep ranks by P1+, then P1, then all, then the name', () => {
  const pOf = (map) => (cve) => (Object.prototype.hasOwnProperty.call(map, cve) ? map[cve] : 'P4');
  // most P1+ first: one P1+ beats three P1
  const z = adv('GHSA-z', ['CVE-Z1'], [block('npm', 'zz-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const a1 = adv('GHSA-a1', ['CVE-A1'], [block('npm', 'aa-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const a2 = adv('GHSA-a2', ['CVE-A2'], [block('npm', 'aa-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const a3 = adv('GHSA-a3', ['CVE-A3'], [block('npm', 'aa-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const result = {
    key: 'bs/repo6',
    findings: [
      findingOf('zz-lib', '1.0', 'GHSA-z'),
      findingOf('aa-lib', '1.0', 'GHSA-a1'),
      findingOf('aa-lib', '1.0', 'GHSA-a2'),
      findingOf('aa-lib', '1.0', 'GHSA-a3'),
    ],
  };
  const advisories = new Map([['GHSA-z', z], ['GHSA-a1', a1], ['GHSA-a2', a2], ['GHSA-a3', a3]]);
  const step = bestStep(result, advisories, pOf({ 'CVE-Z1': 'P1+', 'CVE-A1': 'P1', 'CVE-A2': 'P1', 'CVE-A3': 'P1' }));
  assert.equal(step.name, 'zz-lib');

  // then P1: one P1+ each, the one with more P1 wins
  const b1 = adv('GHSA-b1', ['CVE-B1'], [block('npm', 'bb-lib', [semver(intro('0'), fixAt('3.0'))])]);
  const b2 = adv('GHSA-b2', ['CVE-B2'], [block('npm', 'bb-lib', [semver(intro('0'), fixAt('3.0'))])]);
  const result2 = {
    key: 'bs/repo7',
    findings: [findingOf('aa-lib', '1.0', 'GHSA-a1'), findingOf('aa-lib', '1.0', 'GHSA-a2'), findingOf('bb-lib', '1.0', 'GHSA-b1'), findingOf('bb-lib', '1.0', 'GHSA-b2')],
  };
  const advisories2 = new Map([['GHSA-a1', a1], ['GHSA-a2', a2], ['GHSA-b1', b1], ['GHSA-b2', b2]]);
  const step2 = bestStep(result2, advisories2, pOf({ 'CVE-A1': 'P1+', 'CVE-A2': 'P1', 'CVE-B1': 'P1+', 'CVE-B2': 'P2' }));
  assert.equal(step2.name, 'aa-lib');

  // then all: equal P1+ and P1 counts, the one with more clears wins
  const c1 = adv('GHSA-c1', ['CVE-C1'], [block('npm', 'cc-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const c2 = adv('GHSA-c2', ['CVE-C2'], [block('npm', 'cc-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const result3 = {
    key: 'bs/repo8',
    findings: [findingOf('cc-lib', '1.0', 'GHSA-c1'), findingOf('cc-lib', '1.0', 'GHSA-c2'), findingOf('dd-lib', '1.0', 'GHSA-c1')],
  };
  const advisories3 = new Map([['GHSA-c1', c1], ['GHSA-c2', c2]]);
  const step3 = bestStep(result3, advisories3, pOf({ 'CVE-C1': 'P1', 'CVE-C2': 'P2' }));
  assert.equal(step3.name, 'cc-lib'); // 2 clears against 1, one P1 each

  // then the name: everything equal, the first name wins
  const e1 = adv('GHSA-e1', ['CVE-E1'], [block('npm', 'zz-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const e2 = adv('GHSA-e2', ['CVE-E2'], [block('npm', 'aa-lib', [semver(intro('0'), fixAt('2.0'))])]);
  const result4 = {
    key: 'bs/repo9',
    findings: [findingOf('zz-lib', '1.0', 'GHSA-e1'), findingOf('aa-lib', '1.0', 'GHSA-e2')],
  };
  const advisories4 = new Map([['GHSA-e1', e1], ['GHSA-e2', e2]]);
  const step4 = bestStep(result4, advisories4, pOf({ 'CVE-E1': 'P1', 'CVE-E2': 'P1' }));
  assert.equal(step4.name, 'aa-lib');
});

// ---------------------------------------------------------------------------
// mergeRepos
// ---------------------------------------------------------------------------

test('mergeRepos puts the repos of one CVE together', () => {
  const shared = adv('GHSA-m', ['CVE-2024-20'], [block('npm', 'shared', [semver(intro('0'), fixAt('2.0'))])]);
  const other = adv('GHSA-m2', ['CVE-2024-21'], [block('npm', 'other', [semver(intro('0'), fixAt('1.0'))])]);
  const r1 = { key: 'one/repo', findings: [findingOf('shared', '1.0', 'GHSA-m')] };
  const r2 = {
    key: 'two/repo',
    findings: [findingOf('shared', '1.0', 'GHSA-m'), findingOf('other', '0.5', 'GHSA-m2')],
  };
  const out = mergeRepos([r1, r2], new Map([['GHSA-m', shared], ['GHSA-m2', other]]));
  const rows = out.get('CVE-2024-20');
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { name: 'shared', version: '1.0', fixed: '2.0', own: false, repos: ['one/repo', 'two/repo'] });
  assert.deepEqual(out.get('CVE-2024-21')[0].repos, ['two/repo']);
});

test('mergeRepos keeps the own flag and the higher fixed', () => {
  const a = adv('GHSA-o1', ['CVE-2024-30'], [block('npm', 'same', [semver(intro('0'), fixAt('2.0'))])]);
  const b = adv('GHSA-o2', ['CVE-2024-30'], [block('npm', 'same', [semver(intro('0'), fixAt('3.0'))])]);
  const r1 = { key: 'own/repo', findings: [findingOf('same', '1.0', 'GHSA-o1', true)] };
  const r2 = { key: 'plain/repo', findings: [findingOf('same', '1.0', 'GHSA-o2')] };
  const out = mergeRepos([r1, r2], new Map([['GHSA-o1', a], ['GHSA-o2', b]]));
  const rows = out.get('CVE-2024-30');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].own, true);
  assert.equal(rows[0].fixed, '3.0');
  assert.deepEqual(rows[0].repos, ['own/repo', 'plain/repo']);
});

// ---------------------------------------------------------------------------
// odd names
// ---------------------------------------------------------------------------

test('names such as constructor are names like any other', () => {
  const a = adv('GHSA-ctor', ['CVE-2024-40'], [block('npm', 'constructor', [semver(intro('0'), fixAt('2.0'))])]);
  const pkg = { ecosystem: 'npm', name: 'constructor', version: '1.0' };
  assert.equal(fixedFor(a, pkg), '2.0');
  assert.equal(affects(a, pkg, '1.5'), true);
  assert.equal(affects(a, pkg, '2.0'), false);
  const result = { key: 'ctor/repo', findings: [findingOf('constructor', '1.0', 'GHSA-ctor')] };
  const out = cvesOf(result, new Map([['GHSA-ctor', a]]));
  assert.equal(out.get('CVE-2024-40').length, 1);
  const step = bestStep(result, new Map([['GHSA-ctor', a]]), () => 'P1+');
  assert.deepEqual(step, { name: 'constructor', version: '1.0', to: '2.0', clears: 1, counts: { 'P1+': 1, P1: 0 } });
  const merged = mergeRepos([result], new Map([['GHSA-ctor', a]]));
  assert.deepEqual(merged.get('CVE-2024-40')[0].name, 'constructor');
});