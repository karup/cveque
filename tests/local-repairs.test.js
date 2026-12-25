// repairs.js only saves work: at every candidate it must say what judge()
// says when it is asked for every row.

import test from 'node:test';
import assert from 'node:assert/strict';
import { openAt, namedVersionTexts, repairCandidates, repairFromRows } from '../site/local/repairs.js';
import { bestOf, compareVersions, judge } from '../site/local/versions.js';

// a small generator with a fixed start, so a failure can be repeated
function dice(seed) {
  let x = seed;
  return (n) => {
    x = (x * 1103515245 + 12345) % 2147483648;
    return x % n;
  };
}

// The texts of the random test: plain versions, versions of another numbering
// (a build of 1000 or more against a small-numbered version), letter case in
// the middle and odd kinds, so the shortcuts of the count meet every rule.
const TEXTS = [
  '1', '1.0', '1.2', '1.2.0', '1.2.3', '1.2.3.4', '1.10', '1.02', '2', '2.0-rc1',
  '2.0.1', '2.1a', '2.1.0', '3.0(1)', 'r5', 'r12', 'zz', '10.0',
  '11305', '11.3', '10509', '2023.1', '0.77', '1000', '999', '999.1',
  '2.0-RC1', 'R5', 'ZZ', 'A', 'a', '1.02C',
];

test('the quick count equals asking every row at every candidate', () => {
  const roll = dice(20261222);
  const text = () => TEXTS[roll(TEXTS.length)];
  for (let round = 0; round < 400; round++) {
    const candidates = Array.from({ length: 1 + roll(12) }, () => ({ text: text(), laterThan: roll(2) === 1 }));
    const cves = Array.from({ length: 1 + roll(5) }, () => {
      const rows = Array.from({ length: 1 + roll(4) }, () => {
        const range = roll(3) > 0;
        return {
          version: range ? '' : ['*', '-', text()][roll(3)],
          version_update: '',
          start: range && roll(2) ? text() : '',
          start_incl: roll(2) === 1,
          end: range && roll(3) ? text() : '',
          end_incl: roll(2) === 1,
          platform: roll(6) === 0,
        };
      });
      const exacts = new Set(rows.filter((r) => !r.start && !r.end && r.version > '-').map((r) => r.version));
      return rows.map((row) => ({ row, exacts }));
    });
    const want = candidates.map(
      (c) => cves.filter((rows) => bestOf(rows.map((e) => judge(e.row, c.text, e.exacts, c.laterThan))).verdict !== 'no').length
    );
    assert.deepEqual([...openAt(candidates, cves)], want, JSON.stringify({ candidates, cves }));
  }
});

// The cases the first comparison with 150,000 real rows found (2026-12-22).
test('a version that may be the whole line is never "not affected"', () => {
  const row = (more) => ({ version: '', start: '', end: '', start_incl: false, end_incl: false, platform: false, ...more });
  assert.equal(judge(row({ end: '1.2.0' }), '1.2').verdict, 'maybe');
  assert.equal(judge(row({ end: '4.0' }), '4').verdict, 'maybe');
  assert.equal(judge(row({ end: '200.001.00.p027' }), '200.001.00.P025').verdict, 'affected');
  assert.equal(judge(row({ version: '1.03c' }), '1.').verdict, 'no');
  assert.equal(compareVersions('rc1', 'RC1'), 0);
});

test('the quick count keeps the candidates of another numbering open', () => {
  // A build number against a small-numbered range: judge keeps it a maybe,
  // and the stretch of the range must not say "no" to it.
  const row = { version: '', version_update: '', start: '1.2', start_incl: false, end: '1.3', end_incl: false, platform: false };
  const candidates = [
    { text: '1.2.5', laterThan: false }, // inside the range
    { text: '11305', laterThan: false }, // another numbering: not "no"
    { text: '1.3', laterThan: false },   // equal to an excluding end: "no"
    { text: '2', laterThan: false },     // above the range: "no"
  ];
  const cves = [[{ row, exacts: null }]];
  const want = candidates.map((c) => (judge(row, c.text).verdict !== 'no' ? 1 : 0));
  assert.deepEqual(want, [1, 1, 0, 0], 'the manual answers');
  assert.deepEqual([...openAt(candidates, cves)], want);
  // the other way round: a small version against a build limit
  const row2 = { version: '10509', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  const cands2 = [
    { text: '11.3', laterThan: false },  // another numbering: not "no"
    { text: '11305', laterThan: false }, // above the exact: "no"
  ];
  const cves2 = [[{ row: row2, exacts: null }]];
  const want2 = cands2.map((c) => (judge(row2, c.text).verdict !== 'no' ? 1 : 0));
  assert.deepEqual(want2, [1, 0], 'the manual answers');
  assert.deepEqual([...openAt(cands2, cves2)], want2);
});

test('the quick count judges the letter-case candidates one by one', () => {
  // The shortcuts know nothing of letter case; the count must still agree
  // with judge, which lower-cases the tokens.
  const row = { version: 'rc1', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  const candidates = [
    { text: 'RC1', laterThan: false }, // equal in lower case: affected
    { text: 'rc2', laterThan: false }, // above the exact: "no"
    { text: 'A', laterThan: false },   // not comparable: unknown, not "no"
  ];
  const cves = [[{ row, exacts: null }]];
  const want = candidates.map((c) => (judge(row, c.text).verdict !== 'no' ? 1 : 0));
  assert.deepEqual(want, [1, 0, 1], 'the manual answers');
  assert.deepEqual([...openAt(candidates, cves)], want);
});

test('two spellings of one version are read in text order, as the library reads them', () => {
  const row = (cve, more) => ({ cve, version: '*', version_update: null, start: null, start_incl: 0, end: null, end_incl: 0, platform: null, ...more });
  const rows = [
    row('CVE-A', { end: '4.24.11m', end_incl: 1 }),
    row('CVE-B', { end: '4.24.11M', end_incl: 1 }),
    row('CVE-C', { version: '4.24.10' }),
  ];
  for (const given of [rows, [...rows].reverse()]) {
    const byCve = new Map(given.map((r) => [r.cve, [r]]));
    assert.deepEqual([...namedVersionTexts(given)], ['4.24.10', '4.24.11M', '4.24.11m']);
    assert.deepEqual(repairCandidates(byCve, '4.24.9').inclusive, ['4.24.11M', '4.24.11m']);
    assert.equal(repairFromRows(byCve, 3, '4.24.9').update.version, '4.24.11M');
  }
});
