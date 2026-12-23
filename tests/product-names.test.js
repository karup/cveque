// The search of the product names: the order of the library, so the product
// people mean stands before the hundred that only hold the word. The joined
// groups of task 63: the names of one `same` group are one hit.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { parseProductNames, searchKey, searchProductNames } from '../site/local/product-names.js';
import { parseJoined } from '../site/local/lookup.js';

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

// A small hand-made set with one `same` group: the group is one hit, with the
// group's own count and the other names.
const GROUP_TEXT = [
  'sudo_project:sudo\t9',
  'todd_miller:sudo\t3',
  'sudo:sudo\t4',
  'acme:widget\t2',
].join('\n');
const GROUP_JOINED = parseJoined({
  joined: {
    joined: [{ id: 'sudo_project:sudo', same: ['todd_miller:sudo', 'sudo:sudo'], cves: 12 }],
  },
});
const groupFind = (q, limit = 20) =>
  searchProductNames(parseProductNames(GROUP_TEXT), q, limit, GROUP_JOINED);

test('the names of one same group are one hit, at the best place of its names', () => {
  // every name of the group matches, but the group stands once, with the
  // count of the whole group from the file and the other names
  assert.deepEqual(groupFind('sudo'), [
    {
      id: 'sudo_project:sudo',
      vendor: 'sudo_project',
      product: 'sudo',
      cves: 12,
      also: ['todd_miller:sudo', 'sudo:sudo'],
    },
  ]);
  // also found by a name that is not the id: the vendor of a member
  assert.deepEqual(groupFind('todd miller').map((p) => p.id), ['sudo_project:sudo']);
  assert.deepEqual(groupFind('todd_miller').map((p) => p.id), ['sudo_project:sudo']);
  // the group hit stands where its best name would stand: the members sort
  // by their own counts, the first one sets the place
  const rows = parseProductNames('z:low\t1\na:high\t50\nsudo_project:sudo\t9\ntodd_miller:sudo\t3\n');
  const hit = searchProductNames(rows, 'sudo', 20, GROUP_JOINED);
  assert.deepEqual(hit.map((p) => p.id), ['sudo_project:sudo']);
  assert.equal(hit[0].cves, 12);
  // a group without a count in the file counts zero
  const noCount = parseJoined({ joined: { joined: [{ id: 'sudo_project:sudo', same: ['todd_miller:sudo'] }] } });
  const bare = searchProductNames(parseProductNames(GROUP_TEXT), 'sudo', 20, noCount);
  assert.equal(bare[0].cves, 0);
  // no joined, no groups: every name is its own hit, as before
  assert.deepEqual(groupFind('sudo').length, 1);
  assert.deepEqual(searchProductNames(parseProductNames(GROUP_TEXT), 'sudo', 20).map((p) => p.id), [
    'sudo_project:sudo',
    'sudo:sudo',
    'todd_miller:sudo',
  ]);
});

// The joined search cases of cases.json, cut whole with the groups and the
// product rows they need; the library recorded them with a limit of 10.
test('every joined search case of cases.json answers as the library', () => {
  const fixture = JSON.parse(
    readFileSync(new URL('./fixtures/local/cases-joined.json', import.meta.url), 'utf8')
  );
  const joined = parseJoined({ joined: { joined: fixture.groups } });
  const rows = parseProductNames(fixture.productRows.join('\n'));
  assert.equal(fixture.joined.search.length, 5);
  for (const cs of fixture.joined.search) {
    assert.deepEqual(searchProductNames(rows, cs.query, 10, joined), cs.hits, cs.query);
  }
});
