import test from 'node:test';
import assert from 'node:assert/strict';
import { updateText, repairsText, otherText } from '../site/version-text.js';

test('updateText says "Update to X", and "later than X" when the fix is above it', () => {
  assert.equal(updateText({ version: '8.4.8' }), 'Update to 8.4.8');
  // 8.4.8 itself is still affected, so "or later" would be wrong
  assert.equal(updateText({ version: '8.4.8', later_than: true }), 'Update to later than 8.4.8');
  assert.equal(updateText(null), '');
  assert.equal(updateText({}), '');
  assert.equal(updateText({ version: '' }), '');
});

test('updateText never says "or later"', () => {
  const text = updateText({ version: '8.4.8', later_than: true });
  assert.ok(!/or later/.test(text), text);
  assert.ok(/later than/.test(text), text);
});

test('repairsText is the number of repairs, "repairs all" only when they equal the total', () => {
  assert.equal(repairsText({ repairs: 343, of: 350 }), 'repairs 343 of 350');
  assert.equal(repairsText({ repairs: 350, of: 350 }), 'repairs all 350');
  assert.equal(repairsText({ repairs: 29, of: 30 }), 'repairs 29 of 30');
  assert.equal(repairsText({ repairs: 1, of: 37, maybe: 35 }), 'repairs 1 of 37, 35 to check by hand');
  assert.equal(repairsText(null), '');
  assert.equal(repairsText({ version: '1.0' }), '');
});

test('the queue re-exports the same text', async () => {
  const queue = await import('../site/queue/model.js');
  assert.equal(queue.updateText({ version: '8.4.8', later_than: true }), 'Update to later than 8.4.8');
  assert.equal(queue.repairsText({ repairs: 1, of: 2 }), 'repairs 1 of 2');
});

test('the second answer never shortens "later than X" to X', () => {
  const near = { version: '8.0.45', later_than: true, repairs: 219, of: 220 };
  assert.equal(otherText(near), 'later than 8.0.45: repairs 219 of 220');
  assert.equal(otherText({ version: '8.1.34', later_than: false, repairs: 27, of: 30 }), '8.1.34: repairs 27 of 30');
  assert.equal(otherText({ version: '9.1.0', later_than: false }), '', 'no counts, nothing to say');
});
