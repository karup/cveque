// The search of the product names: the order of the library, so the product
// people mean stands before the hundred that only hold the word, and a maker's
// name finds the maker's big products before a small product of another maker
// that only holds the word. The joined groups: the names of one `same` group
// are one hit.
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

// The five groups of the rule on one small file: the big product equal to the
// query (0), the three big products of the maker (1), the small product equal
// to the query (2), the product starting with it (3), the rest (4). The
// maker's fourth product keeps its place below, however big it is.
const ORDER_TEXT = [
  'big:acme\t15',
  'acme:pro\t120',
  'acme:kit\t90',
  'acme:hub\t60',
  'acme:fourth\t30',
  'small:acme\t9',
  'z:acme suite\t45',
  'q:about acme\t7',
  '',
].join('\n');
const orderFind = (q, limit = 20) =>
  searchProductNames(parseProductNames(ORDER_TEXT), q, limit).map((p) => p.id);

test('each group stands before the next, and only the three big products of the maker stand in its group', () => {
  assert.deepEqual(orderFind('acme'), [
    'big:acme', // 0: the product equal to the query, 15 CVEs
    'acme:pro', // 1: the maker's products, the most CVEs of their own first
    'acme:kit',
    'acme:hub',
    'small:acme', // 2: the product equal to the query, under 10 CVEs
    'z:acme suite', // 3: the product starting with the query
    'acme:fourth', // 4: the maker's fourth product, under the groups above
    'q:about acme', // 4: the rest, the most CVEs first
  ]);
});

// The count at the two thresholds: 9 stays behind, 10 stands before, for the
// product equal to the query and for the maker alike.
const EDGE_TEXT = [
  'ten:acme\t10',
  'nine:acme\t9',
  'acme:ten\t10',
  'acme:nine\t9',
  '',
].join('\n');

test('9 and 10 CVEs: the tenth stands in the first groups, the ninth below', () => {
  assert.deepEqual(
    searchProductNames(parseProductNames(EDGE_TEXT), 'acme', 20).map((p) => p.id),
    ['ten:acme', 'acme:ten', 'nine:acme', 'acme:nine']
  );
});

// Equal counts at the third place of the maker: the lower ids take the three
// places, and the fourth equal row stands below, under a product that only
// starts with the query.
const TIE_TEXT = [
  'acme:a\t50',
  'acme:b\t50',
  'acme:c\t50',
  'acme:d\t50',
  'z:acme x\t40',
  '',
].join('\n');

test('equal counts: the lower ids take the three places of the maker group', () => {
  assert.deepEqual(
    searchProductNames(parseProductNames(TIE_TEXT), 'acme', 20).map((p) => p.id),
    ['acme:a', 'acme:b', 'acme:c', 'z:acme x', 'acme:d']
  );
});

// The order is worked out over every row before the limit cuts: the first row
// of the file is cut, and the maker's three stand.
const LIMIT_TEXT = [
  'small:acme\t9',
  'acme:pro\t120',
  'acme:kit\t90',
  'acme:hub\t60',
  'acme:fourth\t30',
  '',
].join('\n');

test('the limit cuts the worked out order, not the file', () => {
  const find = (limit) =>
    searchProductNames(parseProductNames(LIMIT_TEXT), 'acme', limit).map((p) => p.id);
  assert.deepEqual(find(3), ['acme:pro', 'acme:kit', 'acme:hub']);
  assert.deepEqual(find(5), ['acme:pro', 'acme:kit', 'acme:hub', 'small:acme', 'acme:fourth']);
});

// The mikrotik shape of the real data: the maker's product with 104 CVEs of
// its own leads the small product equal to the query, and the names of one
// `same` group are one hit at the best place any of its names would have, with
// the group's count from the file.
const JOIN_TEXT = [
  'mikrotik:routeros\t104',
  'mikrotik:winbox\t3',
  'tomtretbar:mikrotik\t1',
].join('\n');
const JOIN_JOINED = parseJoined({
  joined: {
    joined: [{ id: 'mikrotik:routeros', same: ['mikrotik:winbox'], cves: 109 }],
  },
});

test("a maker's big product leads a small product of another maker that only holds the word", () => {
  assert.deepEqual(searchProductNames(parseProductNames(JOIN_TEXT), 'mikrotik', 20, JOIN_JOINED), [
    {
      id: 'mikrotik:routeros',
      vendor: 'mikrotik',
      product: 'routeros',
      cves: 109, // the group's count from the file, not the row's 104
      also: ['mikrotik:winbox'],
    },
    { id: 'tomtretbar:mikrotik', vendor: 'tomtretbar', product: 'mikrotik', cves: 1 },
  ]);
});

// "Its own cves" is the number of the row, never the number of a joined
// group: the group of 99 CVEs stands where its small rows stand.
const OWN_TEXT = [
  'acme:pro\t10',
  'acme:pet\t2',
  'acme:petty\t1',
  'other:acme\t5',
].join('\n');
const OWN_JOINED = parseJoined({
  joined: {
    joined: [{ id: 'acme:pet', same: ['acme:petty'], cves: 99 }],
  },
});

test("the groups count the rows' own CVEs, never a joined group's count", () => {
  const hits = searchProductNames(parseProductNames(OWN_TEXT), 'acme', 20, OWN_JOINED);
  assert.deepEqual(
    hits.map((p) => [p.id, p.cves]),
    [
      ['acme:pro', 10], // 1: the maker's product with 10 CVEs of its own
      ['other:acme', 5], // 2: the product equal to the query, under 10
      ['acme:pet', 99], // 4: the group holds 99, but its rows hold 2 and 1
    ]
  );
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
