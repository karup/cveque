// repairs.js only saves work: at every candidate it must say what judge()
// says when it is asked for every row.

import test from 'node:test';
import assert from 'node:assert/strict';
import { openAt } from '../site/local/repairs.js';
import { bestOf, compareVersions, judge } from '../site/local/versions.js';

// a small generator with a fixed start, so a failure can be repeated
function dice(seed) {
  let x = seed;
  return (n) => {
    x = (x * 1103515245 + 12345) % 2147483648;
    return x % n;
  };
}

const TEXTS = ['1', '1.0', '1.2', '1.2.0', '1.2.3', '1.2.3.4', '1.10', '1.02', '2', '2.0-rc1', '2.0.1', '2.1a', '2.1.0', '3.0(1)', 'r5', 'r12', 'zz', '10.0'];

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
