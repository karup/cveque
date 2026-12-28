// The update advice of repairs.js, and the judging cases it rests on.

import test from 'node:test';
import assert from 'node:assert/strict';
import { namedVersionTexts, repairCandidates, repairFromRows } from '../site/local/repairs.js';
import { compareVersions, judge } from '../site/local/versions.js';

// The cases the first comparison with 150,000 real rows found (2026-12-22).
test('a version that may be the whole line is never "not affected"', () => {
  const row = (more) => ({ version: '', start: '', end: '', start_incl: false, end_incl: false, platform: false, ...more });
  assert.equal(judge(row({ end: '1.2.0' }), '1.2').verdict, 'maybe');
  assert.equal(judge(row({ end: '4.0' }), '4').verdict, 'maybe');
  assert.equal(judge(row({ end: '200.001.00.p027' }), '200.001.00.P025').verdict, 'affected');
  assert.equal(judge(row({ version: '1.03c' }), '1.').verdict, 'no');
  assert.equal(compareVersions('rc1', 'RC1'), 0);
});

test('two spellings of one version are read in text order, as the library reads them', () => {
  const row = (cve, more) => ({ cve, version: '*', version_update: null, start: null, start_incl: 0, end: null, end_incl: 0, platform: null, ...more });
  const rows = [
    row('CVE-A', { end: '4.24.11m', end_incl: 1 }),
    row('CVE-B', { end: '4.24.11M', end_incl: 1 }),
    row('CVE-C', { version: '4.24.10' }),
  ];
  // The rows carry no product name, so every row of a CVE falls into one
  // exact-version set, as the update cases of cases.json hold them.
  for (const given of [rows, [...rows].reverse()]) {
    const byCve = new Map(given.map((r) => [r.cve, [{ row: r, key: null }]]));
    assert.deepEqual([...namedVersionTexts(given)], ['4.24.10', '4.24.11M', '4.24.11m']);
    assert.deepEqual(repairCandidates(byCve, '4.24.9').inclusive, ['4.24.11M', '4.24.11m']);
    assert.equal(repairFromRows(byCve, 3, '4.24.9').update.version, '4.24.11M');
  }
});
