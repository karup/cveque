import test from 'node:test';
import assert from 'node:assert/strict';
import { readStored, writeStored, removeStored, OLD_PREFIX, NEW_PREFIX } from '../site/keys.js';

function fakeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    map,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

test('the new keys are read first and the old ones still work', () => {
  const s = fakeStorage({ [OLD_PREFIX + 'thresholds']: '{"a":1}' });
  assert.equal(readStored(s, NEW_PREFIX + 'thresholds'), '{"a":1}', 'the old key is read');
  const both = fakeStorage({ [OLD_PREFIX + 'thresholds']: 'old', [NEW_PREFIX + 'thresholds']: 'new' });
  assert.equal(readStored(both, NEW_PREFIX + 'thresholds'), 'new', 'the new key wins');
  assert.equal(readStored(fakeStorage(), NEW_PREFIX + 'thresholds'), null, 'nothing is null');
  const broken = fakeStorage();
  assert.equal(readStored(broken, 'cveque-env-form'), null);
  broken.setItem('cpv-env-form', 'drawing');
  assert.equal(readStored(broken, 'cveque-env-form'), 'drawing');
});

test('writes go to the new key only, and removals take both', () => {
  const s = fakeStorage({ [OLD_PREFIX + 'environment']: 'saved' });
  writeStored(s, NEW_PREFIX + 'environment', 'fresh');
  assert.equal(s.map.get(NEW_PREFIX + 'environment'), 'fresh');
  assert.equal(s.map.get(OLD_PREFIX + 'environment'), 'saved', 'the old is left alone');
  assert.equal(readStored(s, NEW_PREFIX + 'environment'), 'fresh');
  const broken = fakeStorage({
    [OLD_PREFIX + 'environment-broken']: 'x',
    [NEW_PREFIX + 'environment-broken']: 'y',
  });
  removeStored(broken, NEW_PREFIX + 'environment-broken');
  assert.equal(broken.map.has(NEW_PREFIX + 'environment-broken'), false);
  assert.equal(broken.map.has(OLD_PREFIX + 'environment-broken'), false);
  // a storage that throws is never fatal
  const bad = {
    getItem() {
      throw new Error('no');
    },
    setItem() {
      throw new Error('no');
    },
    removeItem() {
      throw new Error('no');
    },
  };
  assert.equal(readStored(bad, NEW_PREFIX + 'environment'), null);
  writeStored(bad, NEW_PREFIX + 'environment', 'x');
  removeStored(bad, NEW_PREFIX + 'environment');
});