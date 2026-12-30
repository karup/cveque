// The search of the product names: the order of the library, so the product
// people mean stands before the hundred that only hold the word, and a maker's
// name finds the maker's big products before a small product of another maker
// that only holds the word. The joined groups: the names of one `same` group
// are one hit.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { parseProductNames, searchKey, searchProductNames, hitMatch } from '../site/local/product-names.js';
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

// The maker and product rule of the library, on small files of its shapes: the
// query cut where its first words glue into a form of the vendor, and the
// words after the cut, without their company words at the beginning, equal
// the product's words glued (exact) or every one of them is the beginning of
// some word of the product (part). The groups stand before the next.

test('the exact cut stands in the first group, the part cut below, and the rest below that', () => {
  const rows = parseProductNames(
    [
      'apache:struts\t109',
      'x:apache struts\t3',
      'apache:struts2\t40',
      'apache:struts lite\t2',
      'z:guide for apache struts\t7',
      '',
    ].join('\n')
  );
  assert.deepEqual(searchProductNames(rows, 'apache struts', 20).map((p) => p.id), [
    'apache:struts', // 0: exact by the rule, big
    'apache:struts2', // 2: part by the rule ("struts" begins "struts2"), big
    'x:apache struts', // 3: the product equal to the query, small
    'apache:struts lite', // 4: part by the rule, small
    'z:guide for apache struts', // 5: the rest, holds the text only
  ]);
});

test('9 and 10 CVEs stand at the constant also under the rule', () => {
  const rows = parseProductNames(['oracle:vm_virtualbox\t10', 'oracle:vm_virtualbox_x\t9', ''].join('\n'));
  assert.deepEqual(searchProductNames(rows, 'oracle virtualbox', 20).map((p) => p.id), [
    'oracle:vm_virtualbox', // 2: part by the rule, 10 CVEs
    'oracle:vm_virtualbox_x', // 4: part by the rule, 9 CVEs
  ]);
});

test('a vendor of two words and a company word at its end are the forms of the maker', () => {
  const rows = parseProductNames(
    [
      'trend micro:apex_one\t180',
      'trend micro incorporated:apex_one\t50',
      'trend micro:apex_one_x\t5',
      '',
    ].join('\n')
  );
  assert.deepEqual(searchProductNames(rows, 'trend micro apex one', 20).map((p) => p.id), [
    'trend micro:apex_one', // 0: exact; the vendor's two words glue to "trendmicro"
    'trend micro incorporated:apex_one', // 0: the company word at the end falls away
    'trend micro:apex_one_x', // 4: part by the rule, small
  ]);
});

test('a company word between the maker and the product falls away at the cut', () => {
  const rows = parseProductNames(['palo alto networks:firewall\t100', 'palo alto networks:firewall_x\t2', ''].join('\n'));
  assert.deepEqual(searchProductNames(rows, 'palo alto networks firewall', 20).map((p) => p.id), [
    'palo alto networks:firewall', // 0: exact; the cut glues over "networks"
    'palo alto networks:firewall_x', // 4: part by the rule, small
  ]);
});

test('a text of company words only makes no maker row', () => {
  const rows = parseProductNames(['acme systems software:widget\t50', 'x:software systems\t5', ''].join('\n'));
  assert.deepEqual(searchProductNames(rows, 'software systems', 20).map((p) => p.id), [
    'x:software systems', // the product holds the text; the vendor is no maker of it
  ]);
});

// Task 132: a cut after which only company words stand ("microsoft project",
// "juniper networks") stays, with all the words after it, and counts only for
// an exact product, never for a part.

test('a company word at the end of the text cuts to its exact product, not to the maker', () => {
  const rows = parseProductNames(
    [
      'microsoft:project\t30',
      'microsoft:windows_server_2019\t7499',
      'microsoft:windows_server_2016\t7305',
      'microsoft:project_server\t5',
      '',
    ].join('\n')
  );
  // the exact product of the maker stands first, before the maker's big ones
  assert.deepEqual(searchProductNames(rows, 'microsoft project', 20).map((p) => p.id), [
    'microsoft:project', // 0: exact by the cut that stays, big
    'microsoft:windows_server_2019', // 1: the maker's products
    'microsoft:windows_server_2016',
    'microsoft:project_server', // 5: the rest; the cut never counts for a part
  ]);
  // hitMatch goes through the same function and agrees
  assert.equal(hitMatch({ id: 'microsoft:project', vendor: 'microsoft', product: 'project', cves: 30 }, 'microsoft project'), 'exact');
  assert.equal(hitMatch({ id: 'microsoft:project_server', vendor: 'microsoft', product: 'project_server', cves: 5 }, 'microsoft project'), 'maker', 'the cut never counts for a part');
});

test('a maker with no such product keeps its maker answer', () => {
  const rows = parseProductNames(
    [
      'juniper:junos\t500',
      'juniper:junos_space\t30',
      'juniper:networks_tool\t8',
      'juniper:sdn_x\t9',
      '',
    ].join('\n')
  );
  // "juniper networks" is the maker; the cut stays for an exact product only,
  // and no juniper product glues to "networks", so the maker's answer stands
  assert.deepEqual(searchProductNames(rows, 'juniper networks', 20).map((p) => p.id), [
    'juniper:junos', // 1: the maker's products, the most CVEs first
    'juniper:junos_space',
    'juniper:sdn_x', // 5: the rest, the most CVEs first
    'juniper:networks_tool', // the cut never counts for a part, so no jump up
  ]);
  assert.equal(hitMatch({ id: 'juniper:junos', vendor: 'juniper', product: 'junos', cves: 500 }, 'juniper networks'), 'maker');
  assert.equal(hitMatch({ id: 'juniper:networks_tool', vendor: 'juniper', product: 'networks_tool', cves: 8 }, 'juniper networks'), 'maker');
});

test('"veeam software" and "red hat inc" keep the maker answers', () => {
  const rows = parseProductNames(
    [
      'veeam:veeam_backup_&_replication\t74',
      'veeam:veeam_agent\t20',
      'redhat:enterprise_linux\t500',
      'redhat:enterprise_linux_workstation\t30',
      '',
    ].join('\n')
  );
  // no such product exists under the makers, so the maker's big products lead
  assert.deepEqual(searchProductNames(rows, 'veeam software', 20).map((p) => p.id), [
    'veeam:veeam_backup_&_replication',
    'veeam:veeam_agent',
  ]);
  assert.deepEqual(searchProductNames(rows, 'red hat inc', 20).map((p) => p.id), [
    'redhat:enterprise_linux',
    'redhat:enterprise_linux_workstation',
  ]);
});

test('"&" and "and" are one word in the rule, in the query and in the product alike', () => {
  const rows = parseProductNames(
    ['veeam:veeam_backup_&_replication\t74', 'veeam:veeam_backup_and_replication\t10', ''].join('\n')
  );
  // the rule reads "&" as "and": every row stands for both writings of the query
  const byAnd = searchProductNames(rows, 'veeam backup and replication', 20).map((p) => p.id);
  const bySign = searchProductNames(rows, 'veeam backup & replication', 20).map((p) => p.id);
  assert.deepEqual([...byAnd].sort(), [...bySign].sort());
  // the row written as the query is typed stands in the first group (its own
  // key equals the query), the other by the rule below it
  assert.deepEqual(byAnd, ['veeam:veeam_backup_and_replication', 'veeam:veeam_backup_&_replication']);
  assert.deepEqual(bySign, ['veeam:veeam_backup_&_replication', 'veeam:veeam_backup_and_replication']);
});

test('the limit cuts the worked out order of the rule, not the file', () => {
  const rows = parseProductNames(['apache:struts2\t40', 'apache:struts\t109', ''].join('\n'));
  assert.deepEqual(searchProductNames(rows, 'apache struts', 2).map((p) => p.id), [
    'apache:struts', // 0: exact by the rule
    'apache:struts2', // 2: part by the rule, though the file names it first
  ]);
});

test('a joined group found by the rule is one hit at the best place of its names', () => {
  const rows = parseProductNames(['oracle:vm_virtualbox\t504', 'oracle:virtualbox_x\t96', ''].join('\n'));
  const joined = parseJoined({
    joined: { joined: [{ id: 'oracle:vm_virtualbox', same: ['oracle:virtualbox_x'], cves: 600 }] },
  });
  assert.deepEqual(searchProductNames(rows, 'oracle virtualbox', 20, joined), [
    {
      id: 'oracle:vm_virtualbox',
      vendor: 'oracle',
      product: 'vm_virtualbox',
      cves: 600, // the group's count from the file, not the rows' own
      also: ['oracle:virtualbox_x'],
    },
  ]);
});

test('a text of 200 characters finds nothing', () => {
  const rows = parseProductNames(['oracle:vm_virtualbox\t504', ''].join('\n'));
  const long = 'oracle virtualbox ' + 'x'.repeat(182);
  assert.equal(long.length, 200);
  assert.deepEqual(searchProductNames(rows, long, 20), []);
});
