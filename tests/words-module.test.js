// The words that more than one view uses, from site/words.js. The reason of a
// row (task 46) lived in the queue's model and moved here when the fix queue
// went away (task 65): the compare and the environment read it from this
// file. The offline line of the same module keeps its pin in
// local-worker.test.js, with the one sentence of a failed load.
import test from 'node:test';
import assert from 'node:assert/strict';
import { specialReason } from '../site/words.js';

test('the reason of a row is one word for one thing', () => {
  assert.equal(specialReason({ attacked: true }), 'attackers use it');
  assert.equal(specialReason({ reasons: [{ code: 'automation_yes' }] }), 'can be automated');
  assert.equal(specialReason({ reasons: [{ code: 'impact_total' }] }), 'gives full control');
  assert.equal(specialReason({ held: true }), 'a guard holds it');
  assert.equal(specialReason({}), 'no known attacks');
});