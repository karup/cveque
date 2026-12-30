import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractCves,
  createCveScanner,
  sortResults,
  filterResults,
  toCsv,
  chunk,
  createScoreGate,
  fmtInt,
  findMalformed,
  malformedCandidates,
  detectEncoding,
  mostUrgentWithin,
  vendorCell,
  listWithMore,
  firstDirection,
  finishSentence,
  malformedInChunk,
  epssPosition,
  epssFromPosition,
  versionWord,
  loneDigitTail,
  editionCut,
  fillerCut,
  cleanedName,
  modelDevice,
  priorityText,
  leadsP2,
  DEFAULT_OVERLAP,
  PRIORITY_ORDER,
  MAX_ID_LENGTH,
} from '../site/logic.js';

test('extractCves finds IDs in typed lists, CSV and XML alike', () => {
  const text = `
    cve-2021-44228, CVE-2024-3094
    <q:cve>CVE-2023-4863</q:cve>
    CVE-2021-44228 again
  `;
  assert.deepEqual(extractCves(text), [
    'CVE-2021-44228',
    'CVE-2024-3094',
    'CVE-2023-4863',
  ]);
});

test('extractCves uppercases and keeps first-seen order', () => {
  assert.deepEqual(extractCves('CVE-2020-1111 cve-2020-2222 CVE-2020-1111'), [
    'CVE-2020-1111',
    'CVE-2020-2222',
  ]);
});

test('extractCves accepts 4 to 19 digits, rejects more', () => {
  assert.deepEqual(extractCves('CVE-2020-1234'), ['CVE-2020-1234']);
  const max = 'CVE-2020-' + '1'.repeat(19);
  assert.deepEqual(extractCves(max), [max]);
  assert.deepEqual(extractCves('CVE-2020-' + '1'.repeat(20)), []);
  assert.deepEqual(extractCves('CVE-2020-123'), []);
  assert.deepEqual(extractCves('not-a-cve CVE-12345'), []);
});

test('extractCves handles empty and non-string input', () => {
  assert.deepEqual(extractCves(''), []);
  assert.deepEqual(extractCves(null), []);
  assert.deepEqual(extractCves(undefined), []);
});

test('scanner: an ID on a slice boundary is neither lost nor cut short', () => {
  const full =
    'header text CVE-2021-44228 more CVE-2020-1472 tail ' +
    'CVE-2019-0708 end CVE-2024-3094';
  const expected = extractCves(full);
  assert.ok(expected.length >= 4);
  // Split at every possible offset, including inside every ID.
  for (let cut = 1; cut < full.length; cut++) {
    for (const overlap of [MAX_ID_LENGTH, 64]) {
      const scan = createCveScanner(overlap);
      scan.push(full.slice(0, cut));
      scan.push(full.slice(cut), { final: true });
      assert.deepEqual(
        scan.result(),
        expected,
        `cut at ${cut} with overlap ${overlap}`
      );
    }
  }
});

test('scanner: many slices, IDs split across several boundaries', () => {
  const ids = [
    'CVE-2021-44228',
    'CVE-2024-3094',
    'CVE-2023-38545',
    'CVE-2014-0160',
    'CVE-2022-0001',
  ];
  const full = ids.join('\nvendor=CVE text,product=x\n') + ids.join(',');
  const expected = extractCves(full);
  const size = 17;
  const chunks = [];
  for (let i = 0; i < full.length; i += size) {
    chunks.push(full.slice(i, i + size));
  }
  const scan = createCveScanner();
  chunks.forEach((c, i) =>
    scan.push(c, { final: i === chunks.length - 1 })
  );
  assert.deepEqual(scan.result(), expected);
});

test('scanner: a truncated match is not emitted before the next slice', () => {
  const scan = createCveScanner();
  scan.push('text CVE-2021-123'); // would be a valid short match if kept
  assert.deepEqual(scan.result(), []);
  scan.push('456 rest', { final: true });
  assert.deepEqual(scan.result(), ['CVE-2021-123456']);
});

test('scanner: rejects an overlap shorter than an ID', () => {
  assert.throws(() => createCveScanner(MAX_ID_LENGTH - 1), RangeError);
});

const rows = [
  {
    cve: 'CVE-2022-0001',
    priority: 'P2',
    cvss: { score: 6.5 },
    epss: { score: 0.00508 },
    kev: null,
    vendor: 'Intel',
    product: 'Atom',
    status: 'ok',
    reason: 'r2',
  },
  {
    cve: 'CVE-2021-44228',
    priority: 'P1+',
    cvss: { score: 10 },
    epss: { score: 0.99999 },
    kev: { due: '2021-12-24' },
    vendor: 'Apache',
    product: 'Log4j2',
    status: 'ok',
    reason: 'r1',
  },
  {
    cve: 'CVE-2025-99999',
    priority: 'Unscored',
    cvss: null,
    epss: null,
    kev: null,
    vendor: null,
    product: null,
    status: 'not found',
    reason: '',
  },
  {
    cve: 'CVE-2024-3094',
    priority: 'P1',
    cvss: { score: 10 },
    epss: { score: 0.909 },
    kev: { due: '2024-05-11' },
    vendor: 'Tukaani',
    product: 'xz',
    status: 'ok',
    reason: 'r3',
  },
  {
    cve: 'CVE-2019-0708',
    priority: 'P4',
    cvss: { score: 9.8 },
    epss: null,
    kev: null,
    vendor: 'Microsoft',
    product: 'Windows 7',
    status: 'ok',
    reason: 'r4',
  },
];

test('sortResults default order is P1+, P1, P2, P3, P4, Unscored, then EPSS desc', () => {
  const sorted = sortResults(rows, null);
  assert.deepEqual(
    sorted.map((r) => r.priority),
    ['P1+', 'P1', 'P2', 'P4', 'Unscored']
  );
  // EPSS descending inside the default order: both P1 candidates keep order.
  const tie = [
    { cve: 'A', priority: 'P1', epss: { score: 0.1 } },
    { cve: 'B', priority: 'P1', epss: { score: 0.9 } },
    { cve: 'C', priority: 'P1', epss: null },
  ];
  assert.deepEqual(
    sortResults(tie).map((r) => r.cve),
    ['B', 'A', 'C']
  );
});

test('sortResults by column asc and desc', () => {
  assert.deepEqual(
    sortResults(rows, 'cve', 'asc').map((r) => r.cve),
    ['CVE-2019-0708', 'CVE-2021-44228', 'CVE-2022-0001', 'CVE-2024-3094', 'CVE-2025-99999']
  );
  assert.deepEqual(
    sortResults(rows, 'cve', 'desc').map((r) => r.cve),
    ['CVE-2025-99999', 'CVE-2024-3094', 'CVE-2022-0001', 'CVE-2021-44228', 'CVE-2019-0708']
  );
  assert.deepEqual(
    sortResults(rows, 'cvss', 'desc').map((r) => r.cve),
    ['CVE-2021-44228', 'CVE-2024-3094', 'CVE-2019-0708', 'CVE-2022-0001', 'CVE-2025-99999']
  );
  assert.deepEqual(
    // ties and missing values break by the default chain: rank, then EPSS
    // desc, then CVSS desc, then newest id
    sortResults(rows, 'epss', 'asc').map((r) => r.cve),
    ['CVE-2022-0001', 'CVE-2024-3094', 'CVE-2021-44228', 'CVE-2019-0708', 'CVE-2025-99999']
  );
});

test('sortResults missing values always last, whatever the direction', () => {
  for (const direction of ['asc', 'desc']) {
    // EPSS: the two nulls break by the chain (rank 4 before rank 5)
    const byEpss = sortResults(rows, 'epss', direction).map((r) => r.cve);
    assert.equal(byEpss.at(-1), 'CVE-2025-99999');
    assert.equal(byEpss.at(-2), 'CVE-2019-0708');
    const byCvss = sortResults(rows, 'cvss', direction).map((r) => r.cve);
    assert.equal(byCvss.at(-1), 'CVE-2025-99999');
    // KEV due date: dated rows first, undated break by the chain
    const byDue = sortResults(rows, 'due', direction).map((r) => r.cve);
    const dated =
      direction === 'asc'
        ? ['CVE-2021-44228', 'CVE-2024-3094']
        : ['CVE-2024-3094', 'CVE-2021-44228'];
    assert.deepEqual(byDue.slice(0, 2), dated);
    assert.deepEqual(byDue.slice(2), ['CVE-2022-0001', 'CVE-2019-0708', 'CVE-2025-99999']);
    const byVendor = sortResults(rows, 'vendor', direction).map((r) => r.cve);
    assert.equal(byVendor.at(-1), 'CVE-2025-99999');
  }
});

test('sortResults by priority uses the group order', () => {
  assert.deepEqual(
    sortResults(rows, 'priority', 'asc').map((r) => r.priority),
    ['P1+', 'P1', 'P2', 'P4', 'Unscored']
  );
  // desc reverses the ladder; Unscored is a rank, not a missing value
  assert.deepEqual(
    sortResults(rows, 'priority', 'desc').map((r) => r.priority),
    ['Unscored', 'P4', 'P2', 'P1', 'P1+']
  );
});

test('sortResults CVE numbers longer than 2^53 still sort by number', () => {
  const big = [
    { cve: 'CVE-2020-99999999999999999' },
    { cve: 'CVE-2020-100000000000000000' },
    { cve: 'CVE-2020-2' },
  ];
  assert.deepEqual(
    sortResults(big, 'cve', 'asc').map((r) => r.cve),
    ['CVE-2020-2', 'CVE-2020-99999999999999999', 'CVE-2020-100000000000000000']
  );
});

test('sortResults breaks exact ties by newest CVE id first', () => {
  const equal = [
    { cve: 'CVE-2020-0001', cvss: { score: 5 } },
    { cve: 'CVE-2020-0002', cvss: { score: 5 } },
    { cve: 'CVE-2020-0003', cvss: { score: 5 } },
  ];
  assert.deepEqual(
    sortResults(equal, 'cvss', 'asc').map((r) => r.cve),
    ['CVE-2020-0003', 'CVE-2020-0002', 'CVE-2020-0001']
  );
});

test('ties within one priority order by EPSS desc, missing last, then CVSS desc, then newest id', () => {
  const tied = [
    { cve: 'CVE-2020-0004', priority: 'P2', epss: { score: 0.5 }, cvss: { score: 5 } },
    { cve: 'CVE-2020-0001', priority: 'P2', epss: null, cvss: { score: 9 } },
    { cve: 'CVE-2020-0002', priority: 'P2', epss: { score: 0.9 }, cvss: { score: 5 } },
    { cve: 'CVE-2020-0003', priority: 'P2', epss: { score: 0.5 }, cvss: { score: 7 } },
    { cve: 'CVE-2021-0009', priority: 'P2', epss: null, cvss: null },
  ];
  assert.deepEqual(
    sortResults(tied, null).map((r) => r.cve),
    // EPSS desc first; the two 0.5s by CVSS desc; the two missing-EPSS rows
    // last, among themselves by CVSS desc
    ['CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0004', 'CVE-2020-0001', 'CVE-2021-0009']
  );
});

test('rows merged from several requests sort the same whatever the merge order', () => {
  const a = [
    { cve: 'CVE-2020-0002', priority: 'P2', epss: { score: 0.9 }, cvss: { score: 5 } },
    { cve: 'CVE-2020-0001', priority: 'P2', epss: { score: 0.1 }, cvss: { score: 5 } },
  ];
  const b = [
    { cve: 'CVE-2020-0004', priority: 'P2', epss: { score: 0.5 }, cvss: { score: 5 } },
    { cve: 'CVE-2020-0003', priority: 'P2', epss: null, cvss: { score: 5 } },
  ];
  const expected = ['CVE-2020-0002', 'CVE-2020-0004', 'CVE-2020-0001', 'CVE-2020-0003'];
  assert.deepEqual(sortResults([...a, ...b], null).map((r) => r.cve), expected);
  assert.deepEqual(sortResults([...b, ...a], null).map((r) => r.cve), expected);
  assert.deepEqual(sortResults([...b, ...a].reverse(), null).map((r) => r.cve), expected);
});

test('reversing the priority header reverses only the priority', () => {
  const tied = [
    { cve: 'CVE-2020-0002', priority: 'P2', epss: { score: 0.9 } },
    { cve: 'CVE-2020-0004', priority: 'P2', epss: { score: 0.5 } },
    { cve: 'CVE-2020-0001', priority: 'P1', epss: { score: 0.1 } },
  ];
  assert.deepEqual(
    sortResults(tied, 'priority', 'desc').map((r) => r.cve),
    // P2 group first (reversed ladder), and inside it EPSS still desc
    ['CVE-2020-0002', 'CVE-2020-0004', 'CVE-2020-0001']
  );
});

test('another column breaks its ties by the default order', () => {
  const tied = [
    { cve: 'CVE-2020-0001', priority: 'P2', cvss: { score: 5 }, epss: { score: 0.1 } },
    { cve: 'CVE-2020-0002', priority: 'P1', cvss: { score: 5 }, epss: { score: 0.9 } },
  ];
  assert.deepEqual(
    sortResults(tied, 'cvss', 'asc').map((r) => r.cve),
    ['CVE-2020-0002', 'CVE-2020-0001']
  );
});

// the order inside P2. The rule is the one pure leadsP2; these tests
// hold every combination of it and the order the list gives.
test('leadsP2 holds the rule, every combination', () => {
  const facts = (over) => ({ automatable: false, impact: 'partial', estimated: [], ...over });
  // the P2 row with both CISA answers known and neither worked out leads
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'total' }) }), true);
  // every other priority is no lead, even with both answers
  for (const priority of ['P1+', 'P1', 'P3', 'P4', 'Unscored', null, undefined]) {
    assert.equal(leadsP2({ priority, facts: facts({ automatable: true, impact: 'total' }) }), false, 'priority ' + priority);
  }
  // the two answers, each one missing
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'partial' }) }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: false, impact: 'total' }) }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: false, impact: 'partial' }) }), false);
  // worked out instead of known: no lead, whichever answer it names
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'total', estimated: ['automatable'] }) }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'total', estimated: ['impact'] }) }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'total', estimated: ['automatable', 'impact'] }) }), false);
  // another worked-out fact does not take the lead away
  assert.equal(leadsP2({ priority: 'P2', facts: facts({ automatable: true, impact: 'total', estimated: ['kev'] }) }), true);
  // anything missing or odd is false
  assert.equal(leadsP2(null), false);
  assert.equal(leadsP2(undefined), false);
  assert.equal(leadsP2({}), false);
  assert.equal(leadsP2({ priority: 'P2' }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: null }), false);
  // no estimated at all is missing, so false
  assert.equal(leadsP2({ priority: 'P2', facts: { automatable: true, impact: 'total' } }), false);
  // odd values are false, never a guess
  assert.equal(leadsP2({ priority: 'P2', facts: { automatable: 'true', impact: 'total', estimated: [] } }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: { automatable: true, impact: 'Total', estimated: [] } }), false);
  assert.equal(leadsP2({ priority: 'P2', facts: { automatable: true, impact: 'total', estimated: 'automatable' } }), false);
  assert.equal(leadsP2({ priority: 'p2', facts: facts({ automatable: true, impact: 'total' }) }), false);
});

test('sortResults puts the leading P2 rows first, then as today', () => {
  const lead = { cve: 'A', priority: 'P2', epss: { score: 0.1 }, facts: { automatable: true, impact: 'total', estimated: [] } };
  const high = { cve: 'B', priority: 'P2', epss: { score: 0.9 }, facts: { automatable: false, impact: 'partial', estimated: [] } };
  const est = { cve: 'C', priority: 'P2', epss: { score: 0.5 }, facts: { automatable: true, impact: 'total', estimated: ['automatable'] } };
  // the lead stands above the higher EPSS; the rest keep the EPSS order
  assert.deepEqual(sortResults([high, est, lead], null).map((r) => r.cve), ['A', 'B', 'C']);
  // the priority still leads: a P1 stands above every P2, lead or not
  const p1 = { cve: 'D', priority: 'P1', epss: { score: 0.01 } };
  assert.deepEqual(sortResults([lead, p1], null).map((r) => r.cve), ['D', 'A']);
  // a P3 stands below every P2, lead or not
  const p3 = { cve: 'E', priority: 'P3', epss: { score: 0.99 } };
  assert.deepEqual(sortResults([lead, p3], null).map((r) => r.cve), ['A', 'E']);
  // no facts at all: the old order stands, EPSS descending
  assert.deepEqual(
    sortResults([high, { cve: 'F', priority: 'P2', epss: { score: 0.2 } }], null).map((r) => r.cve),
    ['B', 'F']
  );
  // the lead breaks the ties of another column too, and reversing the
  // priority header keeps it (the priority alone reverses)
  assert.deepEqual(sortResults([high, lead], 'cvss', 'asc').map((r) => r.cve), ['A', 'B']);
  assert.deepEqual(sortResults([high, lead, p1], 'priority', 'desc').map((r) => r.cve), ['A', 'B', 'D']);
});

test('fmtInt adds thousands separators', () => {
  assert.equal(fmtInt(999), '999');
  assert.equal(fmtInt(1000), '1,000');
  assert.equal(fmtInt(25001), '25,001');
});

test('findMalformed reports broken-looking ids and leaves ordinary words alone', () => {
  // "CVE 2021 44228" is an id (a space stands for the dash),
  // so it leaves the list of the broken ones
  assert.deepEqual(
    findMalformed(
      'CVE-2021-44228 cve-21-1234 CVE 2021 44228 CVE-2021-44228123456789012345 ' +
        'see the CVE list and the save-the-CVE note, CVE-2021-44228 again'
    ),
    ['CVE-21-1234', 'CVE-2021-44228123456789012345']
  );
  assert.deepEqual(findMalformed('no identifiers here'), []);
  assert.deepEqual(findMalformed(''), []);
  assert.deepEqual(findMalformed(null), []);
});

test('malformed candidates survive a chunk boundary with the carry trick', () => {
  const full = 'ok CVE-2021-44228 then CVE-21-1234 and CVE 2021 44228 done';
  const expected = findMalformed(full);
  for (let cut = 1; cut < full.length; cut++) {
    const carrySize = 64;
    let carry = '';
    const seen = new Set();
    const got = [];
    const chunks = [full.slice(0, cut), full.slice(cut)];
    chunks.forEach((chunkText, index) => {
      const combined = carry + chunkText;
      const final = index === chunks.length - 1;
      for (const candidate of malformedCandidates(combined, { final })) {
        if (!seen.has(candidate)) {
          seen.add(candidate);
          got.push(candidate);
        }
      }
      carry = combined.slice(-carrySize);
    });
    assert.deepEqual(got, expected, 'cut at ' + cut);
  }
});

test('malformedInChunk carries across a slice boundary', () => {
  // a candidate at the chunk end is held back, and the carry completes it;
  // "CVE 2014 0160" would be an id, so the broken one here is
  // a short year split across the boundary
  const first = 'x'.repeat(70) + ' CVE-21-12';
  const a = malformedInChunk('', first, { final: false });
  assert.equal(a.carry, first.slice(-DEFAULT_OVERLAP));
  assert.deepEqual(a.candidates, [], 'a candidate at the chunk end is held back');
  const b = malformedInChunk(a.carry, '34 done', { final: true });
  assert.ok(b.candidates.includes('CVE-21-1234'), b.candidates.join(','));
  // a whole chunk finds the same malformed ids as one pass over the text
  const whole = 'ok CVE-2021-44228 CVE-21-1234';
  const c = malformedInChunk('', whole, { final: true });
  assert.deepEqual(c.candidates, findMalformed(whole));
  assert.ok(c.carry.length <= DEFAULT_OVERLAP);
});

test('the EPSS axis is a cube-root scale with a way back', () => {
  assert.equal(epssPosition(1), 0);
  assert.equal(epssPosition(0), 1);
  assert.ok(Math.abs(epssPosition(0.001) - 0.9) < 1e-9);
  assert.ok(Math.abs(epssPosition(0.2) - (1 - Math.cbrt(0.2))) < 1e-12);
  assert.ok(epssPosition(0.001) > epssPosition(0.2) && epssPosition(0.2) > epssPosition(0.5));
  assert.ok(Math.abs(epssFromPosition(epssPosition(0.001)) - 0.001) < 1e-12);
  assert.ok(Math.abs(epssFromPosition(epssPosition(0.2)) - 0.2) < 1e-12);
  assert.equal(epssFromPosition(0), 1);
  assert.equal(epssFromPosition(1), 0);
});

test('finishSentence strips trailing full stops', () => {
  assert.equal(finishSentence('unknown CVE.'), 'unknown CVE');
  assert.equal(finishSentence('bad value.  '), 'bad value');
  assert.equal(finishSentence('no stop'), 'no stop');
  assert.equal(finishSentence(''), '');
});

test('firstDirection picks the useful first click', () => {
  assert.equal(firstDirection('cvss'), 'desc');
  assert.equal(firstDirection('epss'), 'desc');
  assert.equal(firstDirection('due'), 'asc');
  assert.equal(firstDirection('priority'), 'asc');
  assert.equal(firstDirection('cve'), 'asc');
});

test('listWithMore shows the first ten and keeps the exact count', () => {
  const items = Array.from({ length: 3000 }, (_, i) => 'CVE-2021-' + i);
  const out = listWithMore(items);
  assert.equal(out.shown.length, 10);
  assert.equal(out.more, 2990);
  assert.equal(listWithMore(['a', 'b']).more, 0);
  assert.equal(listWithMore([]).more, 0);
});

test('vendorCell styles vendor and product from their own fields', () => {
  assert.deepEqual(vendorCell({ vendor: 'palo alto networks', product: 'pan-os', status: 'ok' }), [
    { text: 'palo alto networks', sub: false },
    { text: 'pan-os', sub: true },
  ]);
  assert.deepEqual(vendorCell({ vendor: null, product: 'xz', status: 'ok' }), [{ text: 'xz', sub: true }]);
  assert.deepEqual(vendorCell({ vendor: 'windows_7', product: null, status: 'ok' }), [
    { text: 'windows 7', sub: false },
  ]);
});

test('vendorCell says the one name of a row that has only a product id', () => {
  // the product begins with the vendor's name: the product on its own, never
  // the raw id twice
  assert.deepEqual(vendorCell({ vendor: 'linux', product: 'linux_kernel', status: 'ok' }), [
    { text: 'Linux Kernel', sub: false },
  ]);
  // it does not: the vendor in brackets, as the search writes it
  assert.deepEqual(vendorCell({ vendor: 'gnu', product: 'glibc', status: 'ok' }), [
    { text: 'Glibc (GNU)', sub: false },
  ]);
  // a name the data gives in words stays as it is, vendor and product apart
  assert.deepEqual(vendorCell({ vendor: 'Linux', product: 'Kernel', status: 'ok' }), [
    { text: 'Linux', sub: false },
    { text: 'Kernel', sub: true },
  ]);
  assert.deepEqual(vendorCell({ vendor: 'Red Hat', product: 'Polkit', status: 'ok' }), [
    { text: 'Red Hat', sub: false },
    { text: 'Polkit', sub: true },
  ]);
});

test('versionWord finds the version at the end of a field text', () => {
  // the version in one text: the last word reads as a version and
  // something stands before it
  assert.deepEqual(versionWord('linux kernel 6.12.100'), { word: '6.12.100', rest: 'linux kernel' });
  assert.deepEqual(versionWord('nginx 1.25.3'), { word: '1.25.3', rest: 'nginx' });
  assert.deepEqual(versionWord('postgres 16'), { word: '16', rest: 'postgres' });
  assert.deepEqual(versionWord('linux kernel v6.12'), { word: 'v6.12', rest: 'linux kernel' });
  // a lone digit is no version here: "log4j 2" is a product name, and the
  // whole text always comes first
  assert.equal(versionWord('log4j 2'), null);
  assert.equal(versionWord('apache tomcat 9'), null);
  // no version at the end, or nothing stands before it
  assert.equal(versionWord('linux kernel'), null);
  assert.equal(versionWord('6.12.100'), null);
  assert.equal(versionWord(''), null);
  assert.equal(versionWord(null), null);
});

test('loneDigitTail finds the single digit at the end of a field text', () => {
  // "log4j 2" ends in a lone digit, which is no version (versionWord
  // wants a separator or two or more digits) and no part of a product name, so
  // the search offers the hits of the text without it. The tail is that digit
  // and the text before it.
  assert.deepEqual(loneDigitTail('log4j 2'), { word: '2', rest: 'log4j' });
  assert.deepEqual(loneDigitTail('apache tomcat 9'), { word: '9', rest: 'apache tomcat' });
  // two or more digits are a version, not a lone digit: versionWord takes
  // those, and loneDigitTail stays out of the way
  assert.equal(loneDigitTail('postgres 16'), null);
  assert.equal(loneDigitTail('nginx 1.25.3'), null);
  // "Windows 11" and "Office 2019" end in more than one digit, so they never
  // reach the lone-digit path; versionWord takes their tail, and the field
  // works their version out as it does every version
  assert.equal(loneDigitTail('Windows 11'), null);
  assert.equal(loneDigitTail('Office 2019'), null);
  // no digit at the end, a lone digit with nothing before it, or nothing
  assert.equal(loneDigitTail('log4j'), null);
  assert.equal(loneDigitTail('2'), null);
  assert.equal(loneDigitTail(''), null);
  assert.equal(loneDigitTail(null), null);
  // a last word that is not one digit: no tail
  assert.equal(loneDigitTail('log4j 2a'), null);
  assert.equal(loneDigitTail('tomcat nine'), null);
});

// Task 127, part 2: the edition words at the end of a text fall away, but only
// when the word that then stands last holds a digit.
test('editionCut takes the edition words off the end, only behind a digit', () => {
  // the edition words and the release names fall away behind a version
  assert.deepEqual(editionCut('ubuntu 22.04 lts'), { rest: 'ubuntu 22.04' });
  assert.deepEqual(editionCut('ubuntu 24.04 LTS'), { rest: 'ubuntu 24.04' });
  assert.deepEqual(editionCut('windows 11 pro'), { rest: 'windows 11' });
  assert.deepEqual(editionCut('windows server 2022 datacenter'), { rest: 'windows server 2022' });
  assert.deepEqual(editionCut('sql server 2019 standard'), { rest: 'sql server 2019' });
  assert.deepEqual(editionCut('debian 12 bookworm'), { rest: 'debian 12' });
  assert.deepEqual(editionCut('ubuntu 20.04 focal'), { rest: 'ubuntu 20.04' });
  assert.deepEqual(editionCut('windows server 2019 (64-bit)'), { rest: 'windows server 2019' });
  // more than one at the end: they all fall away
  assert.deepEqual(editionCut('ubuntu 22.04 lts x64'), { rest: 'ubuntu 22.04' });
  // the word that then stands last holds no digit: nothing falls away
  assert.equal(editionCut('gitlab enterprise'), null);
  // the word does not stand at the end
  assert.equal(editionCut('red hat enterprise linux'), null);
  // the last word is no edition word
  assert.equal(editionCut('windows 10 pro 22h2'), null);
  // no edition word at the end, one word, nothing: null
  assert.equal(editionCut('office 2019'), null);
  assert.equal(editionCut('lts'), null);
  assert.equal(editionCut(''), null);
  assert.equal(editionCut(null), null);
});

// The filler words at the end of a text fall away, and at least one
// word stays. The field asks the text without them only when the whole text
// finds nothing at all; here the pure cut itself.
test('fillerCut takes the filler words off the end, and one word stays', () => {
  // the names people type that find nothing: the filler word falls away
  assert.deepEqual(fillerCut('nginx server'), { rest: 'nginx' });
  assert.deepEqual(fillerCut('android os'), { rest: 'android' });
  assert.deepEqual(fillerCut('wordpress core'), { rest: 'wordpress' });
  assert.deepEqual(fillerCut('d-link dir-820 router'), { rest: 'd-link dir-820' });
  assert.deepEqual(fillerCut('apache activemq classic'), { rest: 'apache activemq' });
  assert.deepEqual(fillerCut('hp printer'), { rest: 'hp' });
  assert.deepEqual(fillerCut('fortigate firewall'), { rest: 'fortigate' });
  // more than one at the end: they all fall away
  assert.deepEqual(fillerCut('sonarqube community build'), { rest: 'sonarqube' });
  assert.deepEqual(fillerCut('nginx server router'), { rest: 'nginx' });
  assert.deepEqual(fillerCut('device appliance switch'), { rest: 'device' });
  // case does not matter, and the rest keeps the typing
  assert.deepEqual(fillerCut('NGINX SERVER'), { rest: 'NGINX' });
  assert.deepEqual(fillerCut('WordPress Core'), { rest: 'WordPress' });
  // a version at the end is no filler word: the whole text stands
  assert.equal(fillerCut('wordpress core 6.4.2'), null);
  // a filler word in the middle is no cut: only the end falls away
  assert.equal(fillerCut('server core nginx'), null);
  // the edition words are filler words too, with no digit before them
  assert.deepEqual(fillerCut('gitlab enterprise'), { rest: 'gitlab' });
  assert.deepEqual(fillerCut('office professional plus'), { rest: 'office' });
  // the last word is no filler word
  assert.equal(fillerCut('red hat enterprise linux'), null);
  // one word that is a filler word: no cut, at least one word stays
  assert.equal(fillerCut('server'), null);
  assert.equal(fillerCut('os'), null);
  assert.equal(fillerCut('build'), null);
  // no filler word at the end, one word, nothing: null
  assert.equal(fillerCut('nginx'), null);
  assert.equal(fillerCut('mysql server 26.12'), null);
  assert.equal(fillerCut(''), null);
  assert.equal(fillerCut(null), null);
});

// Names copied from a command, a banner or a label. The marks a
// tool leaves fall away, and the text a person would have typed stands; when
// nothing changes, null, so the whole text always comes first.
test('cleanedName reads the marks a command, a banner or a label leaves', () => {
  // the brackets with what is in them fall away, nested ones too
  assert.equal(cleanedName('Mozilla Firefox (x64 en-US) 115.0'), 'Mozilla Firefox 115.0');
  assert.equal(cleanedName('7-Zip 23.01 (x64)'), '7-Zip 23.01');
  assert.equal(cleanedName('Apache httpd 2.4.41 ((Ubuntu))'), 'Apache httpd 2.4.41');
  // a "/" or ":" directly before a digit, or before a "v" and a digit,
  // becomes a space; behind a ":" the text is an image tag, and its ending of
  // "-" and letters falls away
  assert.equal(cleanedName('nginx/1.18.0'), 'nginx 1.18.0');
  assert.equal(cleanedName('nginx:1.25-alpine'), 'nginx 1.25');
  assert.equal(cleanedName('redis:7.2'), 'redis 7.2');
  assert.equal(cleanedName('postgres:15.3'), 'postgres 15.3');
  assert.equal(cleanedName('nginx:v1.25'), 'nginx v1.25');
  // a word of three or more letters with a number glued behind it is taken
  // apart when it is the last word
  assert.equal(cleanedName('php7.4'), 'php 7.4');
  assert.equal(cleanedName('python3.11'), 'python 3.11');
  assert.equal(cleanedName('python3'), 'python 3');
  assert.equal(cleanedName('struts2'), 'struts 2');
  // a "-" or "_" between two letters, or between a letter and a digit,
  // becomes a space
  assert.equal(cleanedName('openssh-server'), 'openssh server');
  assert.equal(cleanedName('mariadb-server-10.6'), 'mariadb server 10.6');
  assert.equal(cleanedName('log4j-core 2.14.1'), 'log4j core 2.14.1');
  // but never inside a version
  assert.equal(cleanedName('1.0-rc1'), null);
  assert.equal(cleanedName('2.4.52-1ubuntu4'), null);
  // everything behind the first version word falls away, but an update "U"
  // with its number stays glued to it; the first word is never a version word
  assert.equal(cleanedName('OpenSSH 8.9p1 Ubuntu 3ubuntu0.6'), 'OpenSSH 8.9p1');
  assert.equal(cleanedName('Exchange 2016 CU23'), 'Exchange 2016');
  assert.equal(cleanedName('VMware ESXi 7.0 U3'), 'VMware ESXi 7.0u3');
  // the small words and the edition words are not this step's: the filler cut
  // takes them, and the text stands here
  assert.equal(cleanedName('macOS Ventura 13.4'), null);
  assert.equal(cleanedName('PuTTY release 0.78'), null);
  assert.equal(cleanedName('Nextcloud Hub 27'), null);
  // a text a person already types: nothing changes
  assert.equal(cleanedName('ubuntu 22.04'), null);
  assert.equal(cleanedName('nginx'), null);
  assert.equal(cleanedName('log4j2'), null);
  assert.equal(cleanedName('7zip'), null);
  assert.equal(cleanedName('c++'), null);
  assert.equal(cleanedName(''), null);
  assert.equal(cleanedName(null), null);
});

test('cleanedName leaves a model number and a very long text alone', () => {
  assert.equal(cleanedName('QNAP TS-453'), null);
  assert.equal(cleanedName('D-Link DIR-820'), 'D Link DIR-820');
  assert.equal(cleanedName('-a'.repeat(50000) + ':1!'), null);
});

// The number of an iPhone or an iPad is the model of the device, not
// a version; "ios" and "ipados" keep their version.
test('modelDevice reads the two devices whose number is the model', () => {
  for (const text of ['iPhone 13', 'iPad 9', 'apple iphone 16']) assert.equal(modelDevice(text), true, text);
  for (const text of ['iphone 17.4', 'iphone', '13', 'ios 17', 'ipados 17', 'cisco ios 15', '', null]) {
    assert.equal(modelDevice(text), false, String(text));
  }
});

test('priorityText says "Not rated yet" on the screen and keeps the rest', () => {
  // the inner value stays "Unscored" in the data, the exports and the
  // group filters, but the screen says "Not rated yet". Every other priority
  // stands as it is, and so does a row with no priority at all.
  assert.equal(priorityText('Unscored'), 'Not rated yet');
  assert.equal(priorityText(null), 'Not rated yet');
  assert.equal(priorityText(undefined), 'Not rated yet');
  assert.equal(priorityText(''), 'Not rated yet');
  assert.equal(priorityText('P1+'), 'P1+');
  assert.equal(priorityText('P1'), 'P1');
  assert.equal(priorityText('P2'), 'P2');
  assert.equal(priorityText('P3'), 'P3');
  assert.equal(priorityText('P4'), 'P4');
});

test('vendorCell says why there is no vendor', () => {
  assert.deepEqual(vendorCell({ vendor: null, product: null, status: 'ok' }), [
    { text: 'Vendor not listed', sub: true },
  ]);
  assert.deepEqual(vendorCell({ vendor: null, product: null, status: 'awaiting analysis' }), [
    { text: 'Awaiting analysis', sub: true },
  ]);
  assert.deepEqual(vendorCell({ vendor: null, product: null, status: 'rejected' }), [
    { text: 'Rejected', sub: true },
  ]);
  assert.deepEqual(vendorCell({ vendor: null, product: null, status: 'not found' }), [
    { text: 'Not found in NVD', sub: true },
  ]);
});

test('detectEncoding finds byte order marks', () => {
  assert.deepEqual(detectEncoding([0xef, 0xbb, 0xbf, 0x41]), { encoding: 'utf-8', offset: 3 });
  assert.deepEqual(detectEncoding([0xff, 0xfe, 0x41, 0x00]), { encoding: 'utf-16le', offset: 2 });
  assert.deepEqual(detectEncoding([0xfe, 0xff, 0x00, 0x41]), { encoding: 'utf-16be', offset: 2 });
  assert.deepEqual(detectEncoding([0x41, 0x42]), { encoding: 'utf-8', offset: 0 });
  assert.deepEqual(detectEncoding([]), { encoding: 'utf-8', offset: 0 });
  assert.deepEqual(detectEncoding([0xff]), { encoding: 'utf-8', offset: 0 });
});

test('mostUrgentWithin picks the most urgent point in a crowded spot', () => {
  const calm = { cve: 'CVE-2020-0001', priority: 'P4', epss: { score: 0.01 }, cvss: { score: 2 } };
  const exploited = { cve: 'CVE-2021-44228', priority: 'P1+', epss: { score: 0.99 }, cvss: { score: 10 } };
  const severe = { cve: 'CVE-2020-0002', priority: 'P1', epss: { score: 0.9 }, cvss: { score: 9 } };
  const points = [
    { row: calm, dist: 3 },
    { row: exploited, dist: 12 },
    { row: severe, dist: 5 },
  ];
  assert.equal(mostUrgentWithin(points, 16), exploited);
  assert.equal(mostUrgentWithin(points, 4), calm);
  assert.equal(mostUrgentWithin(points, 0), null);
  assert.equal(mostUrgentWithin([], 16), null);
});

test('filterResults by priorities and text', () => {
  assert.deepEqual(
    filterResults(rows, { priorities: ['P1+', 'P1'] }).map((r) => r.priority),
    ['P1+', 'P1']
  );
  assert.equal(filterResults(rows, { priorities: [] }).length, rows.length);
  assert.equal(filterResults(rows, {}).length, rows.length);
  assert.deepEqual(
    filterResults(rows, { text: 'apache' }).map((r) => r.cve),
    ['CVE-2021-44228']
  );
  assert.deepEqual(
    filterResults(rows, { text: 'cve-2022' }).map((r) => r.cve),
    ['CVE-2022-0001']
  );
  assert.deepEqual(
    filterResults(rows, { text: 'atom' }).map((r) => r.cve),
    ['CVE-2022-0001']
  );
  assert.deepEqual(
    filterResults(rows, { text: 'no_such' }),
    []
  );
});

test('filterResults finds the not-rated rows by the search text "unscored"', () => {
  // the screen says "Not rated yet" but the inner value stays
  // "Unscored", and the priority is now part of the search, so the search text
  // "unscored" still finds the CVEs the data has not rated. A priority is
  // searchable by its own word too.
  assert.deepEqual(
    filterResults(rows, { text: 'unscored' }).map((r) => r.cve),
    ['CVE-2025-99999']
  );
  assert.deepEqual(
    filterResults(rows, { text: 'p2' }).map((r) => r.cve),
    ['CVE-2022-0001']
  );
});

test('filterResults treats underscore as space on both sides', () => {
  const data = [{ cve: 'CVE-2020-0001', vendor: 'log', product: 'log_4j' }];
  assert.equal(filterResults(data, { text: 'log 4j' }).length, 1);
  assert.equal(filterResults(data, { text: 'log_4j' }).length, 1);
});

test('toCsv writes RFC 4180 with a header row', () => {
  const csv = toCsv([
    {
      cve: 'CVE-2021-44228',
      priority: 'P1+',
      vendor: 'Apache',
      product: 'Log4j2',
      cvss: { score: 10, severity: 'CRITICAL', version: '3.1' },
      epss: { score: 0.99999, percentile: 1 },
      kev: { added: '2021-12-10', due: '2021-12-24', ransomware: true },
      status: 'ok',
      reason: 'Known attacks, fix first',
    },
  ]);
  const lines = csv.split('\r\n');
  assert.equal(lines.at(-1), '');
  assert.equal(lines.length, 3); // header + row + trailing empty
  assert.equal(lines[0], 'Priority,CVE,Vendor,Product,CVSS score,CVSS severity,CVSS version,EPSS,EPSS percentile,KEV added,KEV due,Ransomware use,Status,Reason');
  assert.ok(lines[1].startsWith('P1+,CVE-2021-44228,Apache,Log4j2,10,CRITICAL,3.1,0.99999,1,2021-12-10,2021-12-24,yes,ok,'));
});

test('toCsv quotes fields with commas, quotes or newlines', () => {
  const csv = toCsv([
    { cve: 'CVE-2020-0001', reason: 'a, b "quoted"\nsecond line' },
  ]);
  assert.ok(csv.includes('"a, b ""quoted""\nsecond line"'));
});

test('toCsv guards formula injection in text cells only', () => {
  const csv = toCsv([
    {
      cve: 'CVE-2020-0001',
      vendor: '=cmd|calc',
      product: '+1+1',
      reason: '-2 -3',
      status: '@SUM(A1)',
    },
    { cve: 'CVE-2020-0002', cvss: { score: -1 } },
  ]);
  const lines = csv.split('\r\n');
  assert.ok(lines[1].includes("'=cmd|calc"));
  assert.ok(lines[1].includes("'+1+1"));
  assert.ok(lines[1].includes("'-2 -3"));
  assert.ok(lines[1].includes("'@SUM(A1)"));
  // numbers are not guarded
  assert.ok(lines[2].includes(',-1,'));
  assert.ok(!lines[2].includes("'-1"));
});

test('chunk splits above the limit and keeps order', () => {
  const ids = Array.from({ length: 10 }, (_, i) => 'CVE-2020-' + i);
  assert.deepEqual(chunk(ids, 4), [ids.slice(0, 4), ids.slice(4, 8), ids.slice(8)]);
  assert.deepEqual(chunk(ids, 10), [ids]);
  assert.deepEqual(chunk([], 5), []);
  assert.throws(() => chunk(ids, 0), RangeError);
});

test('score gate ignores a late old answer', () => {
  const gate = createScoreGate();
  const first = gate.begin();
  const second = gate.begin();
  assert.equal(gate.isCurrent(first), false);
  assert.equal(gate.isCurrent(second), true);
  // an answer that arrives after a newer request never applies
  const applied = [];
  if (gate.isCurrent(first)) applied.push('first');
  if (gate.isCurrent(second)) applied.push('second');
  assert.deepEqual(applied, ['second']);
});

test('PRIORITY_ORDER is the documented ladder', () => {
  assert.deepEqual(PRIORITY_ORDER, ['P1+', 'P1', 'P2', 'P3', 'P4', 'Unscored']);
});
