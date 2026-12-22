import test from 'node:test';
import assert from 'node:assert/strict';
import { patchedText, goneCount, countLabel, specialReason } from '../site/queue/model.js';

// Task 46, points 3 and 6: the patched line of the queue and the words the
// screen reader gets for its counts, as pure strings.

test('the patched line is one sentence with the count of the gone CVEs', () => {
  assert.equal(patchedText('Jenkins', '2.588', 57), 'Jenkins set to 2.588. 57 CVEs are gone.');
  assert.equal(patchedText('Jenkins', '2.588', 1), 'Jenkins set to 2.588. 1 CVE is gone.');
  assert.equal(patchedText('Jenkins', '2.588', 0), 'Jenkins set to 2.588.');
});

test('while the new version is being checked the line promises nothing', () => {
  assert.equal(patchedText('Jenkins', '2.588', null), 'Jenkins set to 2.588. Checking what is left.');
});

test('gone is counted from the answer for the version that runs now', () => {
  const st = (state, findings, unsure) => ({
    systemInfo: new Map([['t2', { state }]]),
    findings: findings.map((cve) => ({ system: 't2', cve })),
    unsure: unsure.map((cve) => ({ system: 't2', cve })),
  });
  const before = ['CVE-1', 'CVE-2', 'CVE-3'];
  assert.equal(goneCount(before, st('waiting', [], []), 't2'), null);
  assert.equal(goneCount(before, st('ok', [], []), 't2'), 3);
  // the smaller update leaves one, and one is not known
  assert.equal(goneCount(before, st('ok', ['CVE-2'], ['CVE-3']), 't2'), 1);
  // no answer is no repair
  assert.equal(goneCount(before, st('failed', [], []), 't2'), 0);
  // another system's CVE counts for that system only
  const other = st('ok', [], []);
  other.findings.push({ system: 't3', cve: 'CVE-1' });
  assert.equal(goneCount(before, other, 't2'), 3);
});

test('the counts of the queue speak in words, never in tier keys', () => {
  assert.equal(countLabel(2, 'p1plus'), '2 attacked');
  assert.equal(countLabel(3, 'p1'), '3 severe and likely');
  assert.equal(countLabel(22, 'p2'), '22 severe');
  assert.equal(countLabel(1, 'p3'), '1 likely');
  assert.equal(countLabel(31, 'p4'), '31 can wait');
  assert.equal(countLabel(4, 'unscored'), '4 not rated yet');
});

test('the reason of a row is one word for one thing', () => {
  assert.equal(specialReason({ attacked: true }), 'attackers use it');
  assert.equal(specialReason({ reasons: [{ code: 'automation_yes' }] }), 'can be automated');
  assert.equal(specialReason({ reasons: [{ code: 'impact_total' }] }), 'gives full control');
  assert.equal(specialReason({ held: true }), 'a guard holds it');
  assert.equal(specialReason({}), 'no known attacks');
});