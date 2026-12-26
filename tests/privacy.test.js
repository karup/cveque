import test from 'node:test';
import assert from 'node:assert/strict';
import { PRIVACY_NOTE } from '../site/privacy.js';

test('the privacy note is one constant and says what is true now', () => {
  assert.equal(
    PRIVACY_NOTE,
    'Your list, your systems and your searches stay in this browser. Only the buttons that check repos ask others: GitHub and OSV.'
  );
});

test('the privacy note names the one thing that asks others', () => {
  // the list, the systems and the searches stay; only the buttons that check
  // repos go out ("Check repos" on the list, "Check" on the environment)
  assert.ok(PRIVACY_NOTE.includes('stay in this browser'), 'the note still keeps the list in the browser');
  assert.ok(
    /Only the buttons that check repos ask others: GitHub and OSV/.test(PRIVACY_NOTE),
    'the note names the one ask'
  );
});