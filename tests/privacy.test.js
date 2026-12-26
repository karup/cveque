import test from 'node:test';
import assert from 'node:assert/strict';
import { PRIVACY_NOTE } from '../site/privacy.js';

test('the privacy note is one constant and says what is true now', () => {
  assert.equal(
    PRIVACY_NOTE,
    'Your list, your systems and your searches stay in this browser. Only "Check repos" asks others: GitHub and OSV.'
  );
});

test('the privacy note names the one thing that asks others', () => {
  // the list, the systems and the searches stay; only "Check repos" goes out
  assert.ok(PRIVACY_NOTE.includes('stay in this browser'), 'the note still keeps the list in the browser');
  assert.ok(/Only "Check repos" asks others: GitHub and OSV/.test(PRIVACY_NOTE), 'the note names the one ask');
});