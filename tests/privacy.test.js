import test from 'node:test';
import assert from 'node:assert/strict';
import { PRIVACY_NOTE } from '../site/privacy.js';

test('the privacy note is one constant and says what is true now', () => {
  assert.equal(
    PRIVACY_NOTE,
    'Your list, your systems and your searches stay in this browser. The page only loads public data files.'
  );
});

test('the privacy note no longer claims anything is sent', () => {
  assert.ok(!/sent/.test(PRIVACY_NOTE), 'the note still speaks of sending');
});