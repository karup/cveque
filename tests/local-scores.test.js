// scores.bin, format 2: the small table the tests build by hand, the lookup,
// the ranking, the /score answer in its exact form, the facts, the names and
// the broken files the reader must refuse with a sentence. Every broken shape
// here is a wrong or cut version of the real format; none may raise anything
// but a LocalError and none may run forever.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseScores,
  parseWeakness,
  parseNames,
  parseNamesText,
  scoreList,
  normalizeIds,
  idAt,
  ScoreTable,
  NameTable,
  FLAGS,
  leadsRow,
} from '../site/local/scores.js';
import { prioritize, severityOf } from '../site/local/rules.js';
import { LocalError } from '../site/local/errors.js';
import { buildScores, buildWeakness, buildNames, NO_EPSS, NO_PERCENTILE, NO_NAME } from './fixtures/local/bins.mjs';

function validation(err) {
  return err instanceof LocalError && err.code === 'validation';
}

// A small table with the edges the description names, in the order of the id
// as text. Every stored code agrees with what the rules give at the default
// thresholds (6.0 and 0.2), as the real file does. epss100000 is exact.
//   0 CVE-2025-0500  KEV, 10.0/4.0, epss 0.0,   P1+
//   1 CVE-2025-0501  7.0/3.1,  epss 0.01,       P2
//   2 CVE-2026-0999  5.5/3.1,  epss 0.3,        P3   (a number below 10000)
//   3 CVE-2026-10000 KEV, 9.8/3.1, no epss,     P1+
//   4 CVE-2026-10001 no scores,                 Unscored
//   5 CVE-2026-10002 rejected, no scores,       Unscored, status rejected
//   6 CVE-2026-10003 awaiting, a real 0.0,      P4,   status awaiting analysis
const ROWS = [
  { year: 2025, number: 500, priority: 0, cvss10: 100, cvssVersion: 40, epss100000: 0, percentile10000: 0, flags: FLAGS.KEV | FLAGS.IMPACT_TOTAL },
  { year: 2025, number: 501, priority: 2, cvss10: 70, cvssVersion: 31, epss100000: 1000, percentile10000: 500, flags: 0 },
  { year: 2026, number: 999, priority: 3, cvss10: 55, cvssVersion: 31, epss100000: 30000, percentile10000: 2500, flags: 0 },
  { year: 2026, number: 10000, priority: 0, cvss10: 98, cvssVersion: 31, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.KEV | FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL | FLAGS.NETWORK | FLAGS.EST_AUTOMATABLE | FLAGS.EST_IMPACT },
  { year: 2026, number: 10001, priority: 255, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.NO_SCORE },
  { year: 2026, number: 10002, priority: 255, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.REJECTED | FLAGS.NO_SCORE },
  { year: 2026, number: 10003, priority: 4, cvss10: 0, cvssVersion: 31, epss100000: 5000, percentile10000: 1000, flags: FLAGS.AWAITING },
];

const IDS = ROWS.map((r) => idAt(r.year, r.number));
const SORTED_IDS = [...IDS].sort();

function sortedRows() {
  const rows = ROWS.map((r, i) => ({ ...r, id: IDS[i] }));
  rows.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return rows;
}

function table() {
  return parseScores(buildScores(sortedRows()));
}

// names.txt: three pairs, sorted; names.bin points each row at a line.
const NAMES_TEXT = 'apache\tlog4j\nf5\tbig-ip\nmicrosoft\twindows\n';
const NAME_LINES = [
  { vendor: 'apache', product: 'log4j' },
  { vendor: 'f5', product: 'big-ip' },
  { vendor: 'microsoft', product: 'windows' },
];
// row 0 microsoft, row 1 apache, row 3 f5, the rest unknown
const NAME_INDEX = [2, 0, NO_NAME, 1, NO_NAME, NO_NAME, NO_NAME];
// weakness per row: 89, 20, none, 787, none, none, 22
const WEAKNESS = [89, 20, 0, 787, 0, 0, 22];

const KEV = {
  'CVE-2025-0500': { added: '2025-01-01', due: '2025-01-15', ransomware: false, name: 'Microsoft Windows' },
  'CVE-2026-10000': { added: '2026-08-11', due: null, ransomware: true, name: 'F5 BIG-IP' },
};

function names() {
  return parseNames(buildNames(NAME_INDEX), parseNamesText(NAMES_TEXT));
}

test('the id is rebuilt the way the description says', () => {
  assert.equal(idAt(2026, 999), 'CVE-2026-0999');
  assert.equal(idAt(2026, 10000), 'CVE-2026-10000');
  assert.equal(idAt(999, 42), 'CVE-0999-0042');
  assert.equal(idAt(2026, 0), 'CVE-2026-0000');
  assert.deepEqual(SORTED_IDS, [
    'CVE-2025-0500',
    'CVE-2025-0501',
    'CVE-2026-0999',
    'CVE-2026-10000',
    'CVE-2026-10001',
    'CVE-2026-10002',
    'CVE-2026-10003',
  ]);
});

test('the table decodes every row, flags and all', () => {
  const t = table();
  assert.equal(t.count, ROWS.length);
  assert.equal(t.idAt(0), SORTED_IDS[0]);
  assert.equal(t.idAt(99), null);
  assert.equal(t.idAt(-1), null);
  assert.equal(t.idAt(1.5), null);
  // the KEV row of 2025: a real 0.0 EPSS, a CVSS 4.0 at 10.0
  const f = t.findById('CVE-2025-0500');
  assert.equal(f.priority, 'P1+');
  assert.equal(f.kev, true);
  assert.equal(f.impactTotal, true);
  assert.deepEqual(f.cvss, { score: 10, version: '4.0' });
  assert.equal(f.epss, 0);
  assert.equal(f.epss100000, 0);
  assert.equal(f.percentile, 0);
  assert.equal(f.status, 'ok');
  // the exact EPSS of the P3 row
  const a = t.findById('CVE-2026-0999');
  assert.equal(a.epss, 0.3);
  assert.equal(a.epss100000, 30000);
  assert.equal(a.percentile, 0.25);
  assert.deepEqual(a.cvss, { score: 5.5, version: '3.1' });
  // the KEV row with no EPSS: null, not the "none" value
  const b = t.findById('CVE-2026-10000');
  assert.equal(b.epss, null);
  assert.equal(b.epss100000, NO_EPSS);
  assert.equal(b.percentile, null);
  assert.equal(b.percentile10000, NO_PERCENTILE);
  assert.equal(b.priority, 'P1+');
  // no score
  const c = t.findById('CVE-2026-10001');
  assert.equal(c.cvss, null);
  assert.equal(c.noScore, true);
  assert.equal(c.priority, 'Unscored');
  assert.equal(c.status, 'ok');
  // rejected
  const d = t.findById('CVE-2026-10002');
  assert.equal(d.status, 'rejected');
  assert.equal(d.rejected, true);
  assert.equal(d.cvss, null);
  // a real 0.0 score keeps its version code, and the awaiting bit
  const e = t.findById('CVE-2026-10003');
  assert.deepEqual(e.cvss, { score: 0, version: '3.1' });
  assert.equal(e.noScore, false);
  assert.equal(e.awaiting, true);
  assert.equal(e.status, 'awaiting analysis');
  assert.equal(e.priority, 'P4');
});

test('the lookup finds every row and nothing else', () => {
  const t = table();
  for (const id of SORTED_IDS) assert.ok(t.findById(id), 'found: ' + id);
  assert.equal(t.findById('CVE-2026-0998'), null);
  assert.equal(t.findById('CVE-2027-0000'), null);
  assert.equal(t.findById('CVE-2026-9999'), null);
  assert.equal(t.findById('not-a-cve'), null);
  assert.equal(t.findById('cve-2026-0999'), null, 'the lookup takes the id as it stands');
  assert.equal(t.findById(''), null);
  assert.equal(t.findById(null), null);
  assert.equal(t.findById(42), null);
});

test('rankRows is a function of its own: priority, then likelihood, then id', () => {
  const t = table();
  const rows = SORTED_IDS.map((id) => t.findById(id));
  const ranked = t.rankRows(rows);
  assert.deepEqual(
    ranked.map((r) => r.cve),
    [
      'CVE-2025-0500', // P1+, epss 0.0
      'CVE-2026-10000', // P1+, no epss, last of the P1+
      'CVE-2025-0501', // P2
      'CVE-2026-0999', // P3, epss 0.3
      'CVE-2026-10003', // P4
      'CVE-2026-10001', // Unscored, no epss, by id
      'CVE-2026-10002', // Unscored, no epss, by id
    ]
  );
  // the input list is not mutated
  assert.deepEqual(rows.map((r) => r.cve), SORTED_IDS);
  // with other thresholds the priority is worked out from the row's inputs:
  // CVE-2026-0999 (5.5) now meets 5.0, so it is P1 and climbs above the P2
  // row, where at the default 6.0 it was P3 and stood below it
  const lowered = t.rankRows(rows, { cvss_threshold: 5.0, epss_threshold: 0.2 });
  assert.deepEqual(
    lowered.map((r) => r.cve),
    [
      'CVE-2025-0500', // P1+
      'CVE-2026-10000', // P1+, no epss
      'CVE-2026-0999', // now P1
      'CVE-2025-0501', // P2
      'CVE-2026-10003', // P4
      'CVE-2026-10001', // Unscored
      'CVE-2026-10002', // Unscored
    ]
  );
});

// Task 78: the order inside P2. leadsRow holds the same rule as leadsP2 in
// site/logic.js, on a decoded row, at the priority of the request's limits.
test('leadsRow holds the rule of task 78 on the decoded row', () => {
  const rows = [
    // P2, both CISA answers known, neither worked out: a lead
    { year: 2026, number: 100, priority: 2, cvss10: 70, cvssVersion: 31, epss100000: 15000, percentile10000: 5000, flags: FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL },
    // P2, no answers: no lead
    { year: 2026, number: 200, priority: 2, cvss10: 90, cvssVersion: 31, epss100000: 10000, percentile10000: 6000, flags: 0 },
    // P2, both answers but worked out: no lead
    { year: 2026, number: 300, priority: 2, cvss10: 75, cvssVersion: 31, epss100000: 18000, percentile10000: 5500, flags: FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL | FLAGS.EST_AUTOMATABLE | FLAGS.EST_IMPACT },
    // P1 with both answers: at its own code (P1) it is no lead
    { year: 2026, number: 400, priority: 1, cvss10: 80, cvssVersion: 31, epss100000: 30000, percentile10000: 5000, flags: FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL },
  ];
  const t = parseScores(buildScores(rows));
  const a = t.findById('CVE-2026-0100');
  const b = t.findById('CVE-2026-0200');
  const est = t.findById('CVE-2026-0300');
  const p1 = t.findById('CVE-2026-0400');
  assert.equal(leadsRow(a, 2), true); // code 2 is P2
  assert.equal(leadsRow(a, 1), false); // not P2 at that code
  assert.equal(leadsRow(a, 0), false);
  assert.equal(leadsRow(a, 255), false);
  assert.equal(leadsRow(b, 2), false); // no answers
  assert.equal(leadsRow(est, 2), false); // worked out
  // leadsRow keys on the code it is given, the priority of the request's
  // limits, not the row's stored priority: the P1 row has the answers, so it
  // would lead at P2, and it is no lead at its own P1 code. The rankRows test
  // below holds that at its real priority the P1 row is no lead.
  assert.equal(leadsRow(p1, 2), true);
  assert.equal(leadsRow(p1, 1), false); // P1 is no P2
  assert.equal(leadsRow(null, 2), false);
});

test('rankRows puts the leading P2 rows first, at the priority of the request', () => {
  // 7.0 / 0.25 with both CISA answers known: P1 at the default 6.0/0.2 (both
  // meet), a leading P2 at 6.0/0.5 (EPSS below the limit); the other two are
  // P2 with no answers at 6.0/0.5 and P1 at the default
  const rows = [
    { year: 2026, number: 100, priority: 1, cvss10: 70, cvssVersion: 31, epss100000: 25000, percentile10000: 4000, flags: FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL },
    { year: 2026, number: 200, priority: 1, cvss10: 90, cvssVersion: 31, epss100000: 40000, percentile10000: 5000, flags: 0 },
    { year: 2026, number: 300, priority: 1, cvss10: 95, cvssVersion: 31, epss100000: 45000, percentile10000: 6000, flags: 0 },
  ];
  const t = parseScores(buildScores(rows));
  const all = [t.findById('CVE-2026-0100'), t.findById('CVE-2026-0200'), t.findById('CVE-2026-0300')];
  // at the file's own priorities all three are P1: EPSS descending, so the
  // lead row (0.25) stands last
  assert.deepEqual(t.rankRows(all).map((r) => r.number), [300, 200, 100]);
  // at 6.0/0.5 all three are P2; the lead (0100) comes first although its
  // EPSS is the lowest, then EPSS descending
  assert.deepEqual(
    t.rankRows(all, { cvss_threshold: 6.0, epss_threshold: 0.5 }).map((r) => r.number),
    [100, 300, 200]
  );
  // back at the file's own priorities: the P1 order stands again
  assert.deepEqual(t.rankRows(all).map((r) => r.number), [300, 200, 100]);
});

test('normalizeIds trims, uppercases, deduplicates and cuts, invalid included', () => {
  const { valid, invalid } = normalizeIds([
    ' CVE-2026-0999 ',
    'cve-2026-0999',
    'CVE-2026-10000',
    'nonsense',
    'NONSENSE',
    'x'.repeat(100),
    null,
    42,
  ]);
  assert.deepEqual(valid, ['CVE-2026-0999', 'CVE-2026-10000']);
  // the library uppercases the wrongly written texts too, and cuts to 64
  assert.deepEqual(invalid, ['NONSENSE', 'X'.repeat(64), '', '42']);
  assert.throws(() => normalizeIds('no list'), validation);
});

test('the severity bands are the ones format 2 gives', () => {
  assert.equal(severityOf(0, '3.1'), 'NONE');
  assert.equal(severityOf(0, '4.0'), 'NONE');
  assert.equal(severityOf(3.9, '3.0'), 'LOW');
  assert.equal(severityOf(6.9, '3.1'), 'MEDIUM');
  assert.equal(severityOf(8.9, '3.1'), 'HIGH');
  assert.equal(severityOf(9.0, '3.1'), 'CRITICAL');
  assert.equal(severityOf(10, '4.0'), 'CRITICAL');
  // version 2 has no NONE
  assert.equal(severityOf(0, '2.0'), 'LOW');
  assert.equal(severityOf(3.9, '2.0'), 'LOW');
  assert.equal(severityOf(6.9, '2.0'), 'MEDIUM');
  assert.equal(severityOf(7.0, '2.0'), 'HIGH');
  assert.equal(severityOf(null, '3.1'), null);
});

test('scoreList answers in the exact form of POST /score', () => {
  const t = table();
  const answer = scoreList(t, ['CVE-2026-10000', 'CVE-2026-0999', 'CVE-2030-0001', 'nonsense', 'CVE-2026-10000'], {
    names: names(),
    kev: KEV,
    weakness: parseWeakness(buildWeakness(WEAKNESS)),
    facts: true,
    index: { built_at: '2026-12-22T09:31:45Z', epss_date: '2026-12-21', defaults: { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 } },
  });
  // the four keys, in the order the API gives them
  assert.deepEqual(Object.keys(answer), ['meta', 'summary', 'invalid', 'results']);
  assert.deepEqual(answer.meta, {
    built_at: '2026-12-22T09:31:45Z',
    epss_date: '2026-12-21',
    cvss_threshold: 6,
    epss_threshold: 0.2,
    cvss_version: 3,
  });
  // one entry per different valid id, in REQUEST order; the wrongly written
  // text is only in invalid, the page shows it there
  assert.deepEqual(answer.results.map((r) => r.cve), [
    'CVE-2026-10000',
    'CVE-2026-0999',
    'CVE-2030-0001',
  ]);
  assert.deepEqual(answer.invalid, ['NONSENSE']);
  // summary counts the results, submitted is their number
  assert.equal(answer.summary.submitted, 3);
  assert.equal(answer.summary['P1+'], 1);
  assert.equal(answer.summary.P3, 1);
  assert.equal(answer.summary.Unscored, 1);
  // the KEV row, with its names, kev, facts
  const b = answer.results[0];
  assert.equal(b.priority, 'P1+');
  assert.equal(b.reason, 'Listed in CISA KEV: attackers are known to use it');
  assert.equal(b.status, 'ok');
  assert.deepEqual(b.cvss, { score: 9.8, version: '3.1', severity: 'CRITICAL', vector: null, source: null });
  assert.equal(b.epss, null);
  assert.deepEqual(b.kev, { added: '2026-08-11', due: null, ransomware: true, name: 'F5 BIG-IP' });
  assert.equal(b.vendor, 'f5');
  assert.equal(b.product, 'big-ip');
  assert.equal(b.published, null);
  assert.deepEqual(b.facts, {
    kev: true,
    automatable: true,
    impact: 'total',
    estimated: ['automatable', 'impact'],
    network: true,
    weakness: 'CWE-787',
    exploit: null,
  });
  // the P3 row, with its names and exact epss
  const a = answer.results[1];
  assert.equal(a.priority, 'P3');
  assert.equal(a.reason, 'CVSS 5.5 is below 6.0, but EPSS 30% meets 20%');
  assert.deepEqual(a.epss, { score: 0.3, percentile: 0.25 });
  assert.equal(a.vendor, null); // row 2 has no name
  assert.equal(a.product, null);
  assert.deepEqual(a.facts, { kev: false, automatable: false, impact: 'partial', estimated: [], network: false, weakness: null, exploit: null });
  // the unknown one, word for word as the library gives it
  const unknown = answer.results[2];
  assert.deepEqual(unknown, {
    cve: 'CVE-2030-0001',
    priority: 'Unscored',
    reason: 'CVSS and EPSS score missing',
    status: 'not found',
    cvss: null,
    epss: null,
    kev: null,
    vendor: null,
    product: null,
    published: null,
    facts: null,
  });
});

test('a rejected row keeps no vendor, product or facts', () => {
  const t = table();
  const answer = scoreList(t, ['CVE-2026-10002'], { names: names(), kev: KEV, facts: true });
  const r = answer.results[0];
  assert.equal(r.status, 'rejected');
  assert.equal(r.priority, 'Unscored');
  assert.equal(r.reason, 'CVSS and EPSS score missing');
  assert.equal(r.cvss, null);
  assert.equal(r.epss, null);
  assert.equal(r.kev, null);
  assert.equal(r.vendor, null);
  assert.equal(r.product, null);
  assert.equal(r.facts, null);
});

test('the facts are null for rejected and unknown, and the weakness comes from the file', () => {
  const t = table();
  const answer = scoreList(t, ['CVE-2025-0500', 'CVE-2026-10001', 'CVE-2030-0001'], {
    weakness: parseWeakness(buildWeakness(WEAKNESS)),
    facts: true,
  });
  // the KEV row: facts worked out, weakness from the file
  assert.deepEqual(answer.results[0].facts, {
    kev: true,
    automatable: false,
    impact: 'total',
    estimated: [],
    network: false,
    weakness: 'CWE-89',
    exploit: null,
  });
  // the no-score row is not rejected, so it gets facts too; its weakness is 0
  assert.deepEqual(answer.results[1].facts, {
    kev: false,
    automatable: false,
    impact: 'partial',
    estimated: [],
    network: false,
    weakness: null,
    exploit: null,
  });
  // the unknown one gets null facts
  assert.equal(answer.results[2].facts, null);
});

test('the public exploit bit reads as a fact, alone and with others (task 69)', () => {
  assert.equal(FLAGS.EXPLOIT, 512, 'the bit the task names');
  const rows = [
    // the bit alone, on a P2 row: severe, not likely
    { year: 2026, number: 1, priority: 2, cvss10: 65, cvssVersion: 31, epss100000: 508, percentile10000: 100, flags: FLAGS.EXPLOIT },
    // the bit with every other fact bit: it stands with all of them
    { year: 2026, number: 2, priority: 0, cvss10: 98, cvssVersion: 31, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.KEV | FLAGS.AUTOMATABLE | FLAGS.IMPACT_TOTAL | FLAGS.NETWORK | FLAGS.EXPLOIT },
    // an old file without the bit: false, never an error
    { year: 2026, number: 3, priority: 2, cvss10: 70, cvssVersion: 31, epss100000: 1000, percentile10000: 200, flags: 0 },
    // a rejected row with the bit: it keeps no facts, as today
    { year: 2026, number: 4, priority: 255, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.REJECTED | FLAGS.NO_SCORE | FLAGS.EXPLOIT },
  ];
  const t = parseScores(buildScores(rows));
  // the row field reads the bit
  assert.equal(t.findById('CVE-2026-0001').exploit, true);
  assert.equal(t.findById('CVE-2026-0002').exploit, true);
  assert.equal(t.findById('CVE-2026-0003').exploit, false);
  // the facts carry it as their last key: true, or null when the bit does not
  // stand; never false, and never a rule
  const answer = scoreList(t, ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0004'], { facts: true });
  assert.equal(answer.results[0].facts.exploit, true);
  assert.equal(answer.results[1].facts.exploit, true);
  assert.equal(answer.results[2].facts.exploit, null);
  assert.equal(answer.results[3].facts, null, 'a rejected row keeps no facts');
  assert.equal(Object.keys(answer.results[0].facts).at(-1), 'exploit', 'the last key, as the task says');
  // estimated never names the exploit
  assert.ok(!answer.results[0].facts.estimated.includes('exploit'));
  assert.ok(!answer.results[1].facts.estimated.includes('exploit'));
});

test('the bit changes no order and no count (task 69)', () => {
  const base = [
    { year: 2026, number: 1, priority: 2, cvss10: 65, cvssVersion: 31, epss100000: 508, percentile10000: 100, flags: 0 },
    { year: 2026, number: 2, priority: 0, cvss10: 98, cvssVersion: 31, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: FLAGS.KEV },
    { year: 2026, number: 3, priority: 3, cvss10: 55, cvssVersion: 31, epss100000: 30000, percentile10000: 2500, flags: 0 },
  ];
  const ids = base.map((r) => idAt(r.year, r.number));
  const withBit = base.map((r, i) => (i === 0 ? { ...r, flags: r.flags | FLAGS.EXPLOIT } : r));
  const tPlain = parseScores(buildScores(base));
  const tBit = parseScores(buildScores(withBit));
  // the rank order is the same with and without the bit
  const rankedPlain = tPlain.rankRows(ids.map((id) => tPlain.findById(id)));
  const rankedBit = tBit.rankRows(ids.map((id) => tBit.findById(id)));
  assert.deepEqual(
    rankedBit.map((r) => r.cve),
    rankedPlain.map((r) => r.cve)
  );
  // the /score answer counts the same and answers the same: the facts key is
  // the one difference the bit makes
  const aPlain = scoreList(tPlain, [...ids].sort(), { facts: true });
  const aBit = scoreList(tBit, [...ids].sort(), { facts: true });
  assert.deepEqual(aBit.summary, aPlain.summary);
  assert.deepEqual(aBit.invalid, aPlain.invalid);
  const strip = (results) =>
    results.map((r) => {
      const facts = r.facts ? { ...r.facts } : null;
      if (facts) delete facts.exploit;
      return { ...r, facts };
    });
  assert.deepEqual(strip(aBit.results), strip(aPlain.results));
});

test('the list limit is the API limit', () => {
  const t = table();
  const many = Array.from({ length: 11 }, (_, i) => 'CVE-2026-1000' + i);
  let err = null;
  try {
    scoreList(t, many, { maxCves: 10 });
  } catch (e) {
    err = e;
  }
  assert.ok(err instanceof LocalError);
  assert.equal(err.code, 'too_many_cves');
  assert.equal(scoreList(t, many.slice(0, 10), { maxCves: 10 }).results.length, 10);
  assert.throws(() => scoreList(t, ['CVE-2026-0999'], { maxCves: 0 }), validation);
});

test('a cut, empty, wrong or huge file is an error with a sentence, never a table', () => {
  const good = buildScores(sortedRows());
  const poke = (offset, value) => {
    const b = new Uint8Array(good);
    new DataView(b.buffer).setUint32(offset, value, true);
    return b;
  };
  const broken = [
    ['empty', new Uint8Array(0)],
    ['a few bytes', good.slice(0, 4)],
    ['header cut', good.slice(0, 12)],
    ['offset table cut', good.slice(0, 12 + 8 * 8 - 8)],
    ['body cut into a column', good.slice(0, good.length - 20)],
    ['format 1', poke(0, 1)],
    ['format 3', poke(0, 3)],
    ['header size wrong', poke(8, 12 + 8 * 9)],
    ['row count huge', poke(4, 0xffffffff)],
    ['column past the end', poke(12, good.length)],
    ['columns not one after another', poke(12 + 8, 70)],
    ['priority code 250', buildScores(sortedRows().map((r, i) => (i === 2 ? { ...r, priority: 250 } : r)))],
    ['version code 7', buildScores(sortedRows().map((r, i) => (i === 3 ? { ...r, cvssVersion: 7 } : r)))],
    [
      'rows not in id order',
      buildScores([
        { year: 2026, number: 10001, priority: 4, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 0 },
        { year: 2026, number: 999, priority: 4, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 0 },
      ]),
    ],
  ];
  for (const [what, bytes] of broken) {
    assert.throws(() => parseScores(bytes), validation, 'refused: ' + what);
  }
  assert.equal(parseScores(good).count, ROWS.length);
  assert.throws(() => parseScores('not bytes'), validation);
  assert.throws(() => parseScores(null), validation);
});

test('weakness.bin and names.bin are the columnar format with one column', () => {
  assert.deepEqual([...parseWeakness(buildWeakness([502, 0, 89]))], [502, 0, 89]);
  assert.throws(() => parseWeakness(buildScores(sortedRows())), validation, 'a scores file is not a weakness file');
  assert.throws(() => parseWeakness(new Uint8Array(0)), validation);
  const n = names();
  assert.ok(n instanceof NameTable);
  assert.deepEqual(n.of(0), { vendor: 'microsoft', product: 'windows' });
  assert.deepEqual(n.of(1), { vendor: 'apache', product: 'log4j' });
  assert.deepEqual(n.of(2), { vendor: null, product: null });
  assert.deepEqual(n.of(3), { vendor: 'f5', product: 'big-ip' });
  assert.deepEqual(n.of(99), { vendor: null, product: null });
  // names.txt: an empty side means null
  assert.deepEqual(parseNamesText('vendor\n\tproduct\na\tb\n'), [
    { vendor: 'vendor', product: null },
    { vendor: null, product: 'product' },
    { vendor: 'a', product: 'b' },
  ]);
  assert.throws(() => parseNames(buildScores(sortedRows()), []), validation);
});

test('the inputs of a row are the ones the ranking rule names', () => {
  const t = table();
  const b = t.findById('CVE-2026-10000');
  assert.deepEqual(t.inputsOf(b), { kev: true, attacked: false, cvss: 9.8, epss: null });
  const c = t.findById('CVE-2026-10001');
  assert.deepEqual(t.inputsOf(c), { kev: false, attacked: false, cvss: null, epss: null });
  // and the priority worked out from them agrees with the stored code
  for (const id of SORTED_IDS) {
    const r = t.findById(id);
    const inputs = t.inputsOf(r);
    const named = prioritize(inputs.kev, inputs.attacked, inputs.cvss, inputs.epss, 6.0, 0.2);
    assert.equal(named.priority, r.priority, 'the code and the rules agree for ' + id);
  }
});

test('scoreList needs a table', () => {
  assert.throws(() => scoreList(null, ['CVE-2026-0999']), validation);
  assert.throws(() => scoreList({ count: 3 }, ['CVE-2026-0999']), validation);
  assert.equal(typeof ScoreTable, 'function');
});
