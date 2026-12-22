// The search of the product names: the order of the library, so the product
// people mean stands before the hundred that only hold the word.
import test from 'node:test';
import assert from 'node:assert/strict';

import { parseProductNames, searchKey, searchProductNames } from '../site/local/product-names.js';

const TEXT = [
  'aaa:my_java_tool\t1',
  'java:other\t4',
  'oracle:java\t9',
  'oracle:java_se\t120',
  'sun:java-web\t300',
  'x:big-ip\t7',
  'y:c++\t3',
  '',
].join('\n');
const find = (q, limit = 20) => searchProductNames(parseProductNames(TEXT), q, limit).map((p) => p.id);

test('the equal name first, then the names that start with it, then the rest', () => {
  assert.deepEqual(find('java'), ['oracle:java', 'sun:java-web', 'oracle:java_se', 'java:other', 'aaa:my_java_tool']);
  assert.deepEqual(find('java', 2), ['oracle:java', 'sun:java-web']);
});

test('space, "_" and "-" are the same, and no sign is a pattern', () => {
  assert.equal(searchKey(' BIG_IP '), 'big ip');
  for (const q of ['big ip', 'big_ip', 'BIG-IP']) assert.deepEqual(find(q), ['x:big-ip']);
  assert.deepEqual(find('c++'), ['y:c++']);
  assert.deepEqual(find('%'), []);
  assert.deepEqual(find('__'), []);
});
