// The length of the bar of a queue row: the square root of the number of CVEs
// of the system, and never less than 60 px, so a single CVE still has a bar to
// look at. Task 48, point 6.
import test from 'node:test';
import assert from 'node:assert/strict';
import { barWidth } from '../site/queue/model.js';

test('the bar follows the square root of the CVEs, at least 60 px', () => {
  assert.equal(barWidth(0), 60, 'no CVEs, still a bar');
  assert.equal(barWidth(1), 60, 'one CVE, the floor');
  assert.equal(barWidth(4), 60, 'the root of four is under the floor');
  assert.equal(barWidth(16), 64, 'the root of sixteen, times sixteen');
  assert.equal(barWidth(59), 123, 'the example company');
  assert.equal(barWidth(350), 299, 'the biggest row of the data');
  assert.ok(barWidth(350) > barWidth(59), 'more CVEs, longer bar');
  assert.ok(barWidth(59) > barWidth(16), 'more CVEs, longer bar');
  assert.ok(barWidth(16) > barWidth(4), 'more CVEs, longer bar');
});