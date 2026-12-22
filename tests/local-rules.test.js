// The priority rules against the library's cases: all 2,000 priority cases of
// cases.json (the fixture cut from the real export keeps them whole), and the
// edges the description names. The full cases.json runs in local-export.test.js
// when CVEQUE_EXPORT names the export folder.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prioritize, formatPercent, formatScore, PRIORITY_BY_CODE, CODE_BY_PRIORITY, VERSION_BY_CODE } from '../site/local/rules.js';
import { LocalError } from '../site/local/errors.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixture = JSON.parse(
  readFileSync(path.join(REPO, 'tests', 'fixtures', 'local', 'cases-priority-search.json'), 'utf8')
);

test('every priority case of cases.json answers exactly as the library answers', () => {
  const { cvss_threshold, epss_threshold, cases } = fixture.priorities;
  assert.equal(cases.length, 2000, 'the fixture holds every priority case');
  const bad = [];
  cases.forEach((c, i) => {
    const got = prioritize(c.kev, c.attacked, c.cvss, c.epss, cvss_threshold, epss_threshold);
    if (got.priority !== c.priority || got.reason !== c.reason) {
      bad.push(
        'case ' + i + ' ' + JSON.stringify(c) + ' gave ' + JSON.stringify(got)
      );
    }
  });
  assert.deepEqual(bad.slice(0, 10), [], 'mismatches: ' + bad.length + ' total, first: ' + bad[0]);
});

test('the percentage is written the way the description says', () => {
  // below 0.0001
  assert.equal(formatPercent(0), '<0.01%');
  assert.equal(formatPercent(0.00009), '<0.01%');
  // the edge itself is not below: two decimals, zeros stripped
  assert.equal(formatPercent(0.0001), '0.01%');
  // trailing zeros and the trailing dot stripped
  assert.equal(formatPercent(0.19), '19%');
  assert.equal(formatPercent(0.2), '20%');
  assert.equal(formatPercent(0.1234), '12.34%');
  assert.equal(formatPercent(0.00999), '1%');
  assert.equal(formatPercent(0.19999), '20%');
  // halves to even on the exact binary value: 15.625 sits exactly between
  // 15.62 and 15.63, and the even answer wins (JavaScript's toFixed gives
  // 15.63 here, the description says the Python way is right)
  assert.equal(formatPercent(0.15625), '15.62%');
  assert.equal(formatPercent(0.0625), '6.25%');
  assert.equal((0.15625 * 100).toFixed(2), '15.63', 'the toFixed way differs, as the description says');
  // a value below 1 whose formatting would be "100" never claims certainty
  assert.equal(formatPercent(0.99999), '>99.99%');
  assert.equal(formatPercent(0.999999), '>99.99%');
  // a real 1.0 is a real 100%
  assert.equal(formatPercent(1), '100%');
  // the threshold of the reasons
  assert.equal(formatPercent(0.2), '20%');
});

test('a score is written the way Python writes a float', () => {
  assert.equal(formatScore(9.8), '9.8');
  assert.equal(formatScore(6), '6.0');
  assert.equal(formatScore(0), '0.0');
  assert.equal(formatScore(4.7), '4.7');
  assert.equal(formatScore(10), '10.0');
});

test('the ladder edges: equality meets, 0.0 is a real score', () => {
  // exactly at both thresholds: P1, and the reason writes 6.0 and 20%
  const at = prioritize(false, false, 6.0, 0.2, 6.0, 0.2);
  assert.equal(at.priority, 'P1');
  assert.equal(at.reason, 'CVSS 6.0 meets 6.0 and EPSS 20% meets 20%');
  // just below both
  const under = prioritize(false, false, 5.9, 0.19, 6.0, 0.2);
  assert.equal(under.priority, 'P4');
  assert.equal(under.reason, 'CVSS 5.9 is below 6.0 and EPSS 19% is below 20%');
  // 0.0 is a real score, not a missing one
  const zero = prioritize(false, false, 0, 0, 6.0, 0.2);
  assert.equal(zero.priority, 'P4');
  assert.equal(zero.reason, 'CVSS 0.0 is below 6.0 and EPSS <0.01% is below 20%');
  // the four quadrants
  assert.equal(prioritize(false, false, 9.8, 0.9, 6.0, 0.2).priority, 'P1');
  assert.equal(prioritize(false, false, 9.8, 0.1, 6.0, 0.2).priority, 'P2');
  assert.equal(prioritize(false, false, 1.1, 0.9, 6.0, 0.2).priority, 'P3');
  assert.equal(prioritize(false, false, 1.1, 0.1, 6.0, 0.2).priority, 'P4');
  // the quadrant reasons, in full
  assert.equal(
    prioritize(false, false, 9.8, 0.1, 6.0, 0.2).reason,
    'CVSS 9.8 meets 6.0, but EPSS 10% is below 20%'
  );
  assert.equal(
    prioritize(false, false, 1.1, 0.9, 6.0, 0.2).reason,
    'CVSS 1.1 is below 6.0, but EPSS 90% meets 20%'
  );
});

test('KEV and an exploited vector come first, even with no scores at all', () => {
  const both = prioritize(true, true, null, null, 6.0, 0.2);
  assert.equal(both.priority, 'P1+');
  assert.equal(both.reason, 'Listed in CISA KEV: attackers are known to use it, and the CVSS vector shows active exploitation');
  const kev = prioritize(true, false, 9.8, 0.9, 6.0, 0.2);
  assert.equal(kev.priority, 'P1+');
  assert.equal(kev.reason, 'Listed in CISA KEV: attackers are known to use it');
  const attacked = prioritize(false, true, null, null, 6.0, 0.2);
  assert.equal(attacked.priority, 'P1+');
  assert.equal(attacked.reason, 'CVSS vector shows active exploitation (E:A)');
});

test('a missing score names what is missing', () => {
  assert.deepEqual(prioritize(false, false, null, null, 6.0, 0.2), {
    priority: 'Unscored',
    reason: 'CVSS and EPSS score missing',
  });
  assert.deepEqual(prioritize(false, false, null, 0.5, 6.0, 0.2), {
    priority: 'Unscored',
    reason: 'CVSS score missing',
  });
  assert.deepEqual(prioritize(false, false, 8.0, null, 6.0, 0.2), {
    priority: 'Unscored',
    reason: 'EPSS score missing',
  });
});

test('a score that is not a number is an error, never a wrong priority', () => {
  for (const bad of [NaN, Infinity, '9.8', {}]) {
    assert.throws(
      () => prioritize(false, false, bad, 0.5, 6.0, 0.2),
      (err) => err instanceof LocalError && err.code === 'validation'
    );
    assert.throws(
      () => prioritize(false, false, 8.0, bad, 6.0, 0.2),
      (err) => err instanceof LocalError && err.code === 'validation'
    );
  }
  assert.throws(
    () => prioritize(false, false, 8.0, 0.5, NaN, 0.2),
    (err) => err instanceof LocalError && err.code === 'validation'
  );
  assert.throws(
    () => prioritize(false, false, 8.0, 0.5, 6.0, 'x'),
    (err) => err instanceof LocalError && err.code === 'validation'
  );
});

test('the code tables are the ones the description gives', () => {
  assert.deepEqual({ ...PRIORITY_BY_CODE }, { 0: 'P1+', 1: 'P1', 2: 'P2', 3: 'P3', 4: 'P4', 255: 'Unscored' });
  assert.deepEqual({ ...VERSION_BY_CODE }, { 0: null, 2: '2.0', 30: '3.0', 31: '3.1', 40: '4.0' });
  for (const [name, code] of Object.entries(CODE_BY_PRIORITY)) {
    assert.equal(PRIORITY_BY_CODE[code], name);
  }
});
