import test from 'node:test';
import assert from 'node:assert/strict';
import { firstWeakness, canSentence } from '../site/env/does.js';

test('the first CWE number comes from the weakness text', () => {
  assert.equal(firstWeakness({ weakness: 'CWE-20' }), '20');
  assert.equal(firstWeakness({ weakness: 'CWE-89 CWE-200' }), '89');
  assert.equal(firstWeakness({ weakness: '' }), null);
  assert.equal(firstWeakness(null), null);
});

test('the sentence is the library words, and an unknown number gives none', () => {
  const does = { 20: 'send input that is not checked' };
  assert.equal(
    canSentence({ weakness: 'CWE-20' }, does),
    'Attackers can send input that is not checked'
  );
  assert.equal(canSentence({ weakness: 'CWE-99999' }, does), '');
  assert.equal(canSentence({ weakness: 'CWE-20' }, null), '');
});