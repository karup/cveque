import test from 'node:test';
import assert from 'node:assert/strict';
import { PRIVACY_NOTE } from '../site/privacy.js';

test('the privacy note is one constant and says what is true now', () => {
  assert.equal(
    PRIVACY_NOTE,
    'Your list, your systems and your searches stay in this browser. Only adding or checking a repo asks others: GitHub and OSV.'
  );
});

test('the privacy note names the one thing that asks others', () => {
  // the list, the systems and the searches stay; a repo goes out when it is
  // added ("+ Add") or checked ("Check repos" on the list, "Check" on a card)
  assert.ok(PRIVACY_NOTE.includes('stay in this browser'), 'the note still keeps the list in the browser');
  assert.ok(
    /Only adding or checking a repo asks others: GitHub and OSV/.test(PRIVACY_NOTE),
    'the note names the one ask'
  );
});