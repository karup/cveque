// scores.bin: the small table the tests build by hand, the lookup, the
// ranking, the row every asked-for CVE gets, and the broken files the reader
// must refuse with a sentence. Every broken shape here is a wrong or cut
// version of the real format; none may raise anything but a LocalError and
// none may run forever.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseScores,
  parseWeakness,
  scoreList,
  normalizeIds,
  idAt,
  ScoreTable,
  FLAGS,
} from '../site/local/scores.js';
import { prioritize } from '../site/local/rules.js';
import { LocalError } from '../site/local/errors.js';
import { buildScores, buildWeakness } from './fixtures/local/bins.mjs';

function validation(err) {
  return err instanceof LocalError && err.code === 'validation';
}

// A small table with the edges the description names: a number below 10000
// (padded), a number above (natural), a year change, KEV, rejected, no score,
// a real 0.0 score, a missing EPSS. Every stored code agrees with what the
// rules give at the default thresholds (6.0 and 0.2), as the real file does.
const ROWS = [
  // id, stored code: 2026-0999 5.5/0.3 P3; 2026-10000 KEV P1+; 2026-10001 no
  // scores Unscored; 2026-10002 rejected, a real 0.0 score, 0.05 P4;
  // 2026-10003 4.0/0.9 P3; 2025-0500 KEV P1+; 2025-0501 7.0/0.01 P2.
  { year: 2026, number: 999, priority: 3, cvss10: 55, cvssVersion: 31, epss10000: 3000, flags: 0 },
  { year: 2026, number: 10000, priority: 0, cvss10: 98, cvssVersion: 31, epss10000: 0xffff, flags: FLAGS.KEV | FLAGS.AUTOMATABLE | FLAGS.NETWORK },
  { year: 2026, number: 10001, priority: 255, cvss10: 0, cvssVersion: 0, epss10000: 0xffff, flags: FLAGS.NO_SCORE },
  { year: 2026, number: 10002, priority: 4, cvss10: 0, cvssVersion: 2, epss10000: 500, flags: FLAGS.REJECTED },
  { year: 2026, number: 10003, priority: 3, cvss10: 40, cvssVersion: 30, epss10000: 9000, flags: FLAGS.EST_AUTOMATABLE | FLAGS.EST_IMPACT },
  { year: 2025, number: 500, priority: 0, cvss10: 100, cvssVersion: 40, epss10000: 0, flags: FLAGS.KEV | FLAGS.IMPACT_TOTAL },
  { year: 2025, number: 501, priority: 2, cvss10: 70, cvssVersion: 31, epss10000: 100, flags: 0 },
];

const IDS = ROWS.map((r) => idAt(r.year, r.number));
// The rows must stand in ascending id order for the lookup to search them,
// and the order is the text order: "CVE-2026-0999" before "CVE-2026-10000".
const SORTED_IDS = [...IDS].sort();

function sortedRows() {
  const rows = ROWS.map((r, i) => ({ ...r, id: IDS[i] }));
  rows.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return rows;
}

function table() {
  return parseScores(buildScores(sortedRows()));
}

test('the id is rebuilt the way the description says', () => {
  assert.equal(idAt(2026, 999), 'CVE-2026-0999');
  assert.equal(idAt(2026, 10000), 'CVE-2026-10000');
  assert.equal(idAt(999, 42), 'CVE-0999-0042');
  assert.equal(idAt(2026, 0), 'CVE-2026-0000');
  // and the text order really is the order the rows stand in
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
  // the first row: a KEV one of 2025, with a real 0.0 EPSS and a CVSS 4.0
  const first = t.findById(SORTED_IDS[0]);
  assert.equal(first.cve, 'CVE-2025-0500');
  assert.equal(first.year, 2025);
  assert.equal(first.number, 500);
  assert.equal(first.priority, 'P1+');
  assert.equal(first.kev, true);
  assert.equal(first.impactTotal, true);
  assert.deepEqual(first.cvss, { score: 10, version: '4.0' });
  assert.equal(first.epss, 0);
  assert.equal(first.status, 'ok');
  // the padded row: below 10000, and its own priority
  const a = t.findById('CVE-2026-0999');
  assert.equal(a.priority, 'P3');
  assert.deepEqual(a.cvss, { score: 5.5, version: '3.1' });
  assert.equal(a.epss, 0.3);
  assert.equal(a.noScore, false);
  // the KEV row: the bits, and the missing EPSS is null, not 6.55
  const kevRow = t.findById('CVE-2026-10000');
  assert.equal(kevRow.kev, true);
  assert.equal(kevRow.automatable, true);
  assert.equal(kevRow.network, true);
  assert.equal(kevRow.epss, null);
  assert.equal(kevRow.epss10000, 0xffff);
  assert.equal(kevRow.priority, 'P1+');
  // no score: version code 0, cvss null, the flag set
  const none = t.findById('CVE-2026-10001');
  assert.equal(none.cvss, null);
  assert.equal(none.noScore, true);
  assert.equal(none.priority, 'Unscored');
  // a real 0.0 score keeps its version code and no no_score flag
  const zero = t.findById('CVE-2026-10002');
  assert.deepEqual(zero.cvss, { score: 0, version: '2.0' });
  assert.equal(zero.noScore, false);
  // rejected
  assert.equal(zero.status, 'rejected');
  assert.equal(zero.rejected, true);
  // the estimated bits
  const est = t.findById('CVE-2026-10003');
  assert.equal(est.estimatedAutomatable, true);
  assert.equal(est.estimatedImpact, true);
  assert.equal(est.automatable, false);
});

test('the lookup finds every row and nothing else', () => {
  const t = table();
  for (const id of SORTED_IDS) {
    assert.ok(t.findById(id), 'found: ' + id);
  }
  assert.equal(t.findById('CVE-2026-0998'), null, 'one below the first');
  assert.equal(t.findById('CVE-2027-0000'), null, 'beyond the last');
  assert.equal(t.findById('CVE-2026-9999'), null, 'in the year, not a row');
  assert.equal(t.findById('not-a-cve'), null);
  assert.equal(t.findById('CVE-2026'), null);
  assert.equal(t.findById('cve-2026-0999'), null, 'the lookup takes the id as it stands');
  assert.equal(t.findById(''), null);
  assert.equal(t.findById(null), null);
  assert.equal(t.findById(42), null);
});

test('a whole list ranks by priority, then EPSS, then id', () => {
  const t = table();
  const rows = SORTED_IDS.map((id) => t.findById(id));
  const ranked = t.rankRows(rows);
  // priority code ascending: the two P1+ (2025-0500 with its 0.0 EPSS, then
  // 2026-10000 with none), P2, the two P3 by EPSS descending (0.9 then 0.3),
  // P4, then the Unscored one.
  assert.deepEqual(
    ranked.map((r) => r.cve),
    [
      'CVE-2025-0500',
      'CVE-2026-10000',
      'CVE-2025-0501',
      'CVE-2026-10003',
      'CVE-2026-0999',
      'CVE-2026-10002',
      'CVE-2026-10001',
    ]
  );
  // the rejected row (code 4, some EPSS) stands before the Unscored one
  assert.equal(ranked[5].status, 'rejected');
  assert.equal(ranked[6].priority, 'Unscored');
  // the input list is not mutated
  assert.deepEqual(rows.map((r) => r.cve), SORTED_IDS);
  // with other thresholds the priority is worked out from the row's inputs
  const strict = t.rankRows(rows, { cvss_threshold: 9.0, epss_threshold: 0.5 });
  assert.equal(strict[0].cve, 'CVE-2025-0500', 'the KEV rows lead');
  assert.equal(strict[1].cve, 'CVE-2026-10000');
  assert.equal(strict.find((r) => r.cve === 'CVE-2026-10000').priority, 'P1+');
  // 5.5 against a threshold of 5.0 now meets it: the row is P1, and the two
  // P1+ rows (KEV) still lead it
  const lowered = t.rankRows(rows, { cvss_threshold: 5.0, epss_threshold: 0.2 });
  assert.equal(lowered[0].cve, 'CVE-2025-0500');
  assert.equal(lowered[1].cve, 'CVE-2026-10000');
  assert.equal(lowered[2].cve, 'CVE-2026-0999');
});

test('normalizeIds trims, uppercases, deduplicates and cuts', () => {
  const { valid, invalid } = normalizeIds([
    ' CVE-2026-0999 ',
    'cve-2026-0999',
    'CVE-2026-10000',
    'not-a-cve',
    'x'.repeat(100),
    null,
    42,
  ]);
  assert.deepEqual(valid, ['CVE-2026-0999', 'CVE-2026-10000']);
  assert.deepEqual(invalid, ['not-a-cve', 'x'.repeat(64), '', '42']);
  assert.throws(() => normalizeIds('no list'), validation);
});

test('every asked-for CVE gets a row, also the unknown and the wrongly written', () => {
  const t = table();
  const { results, invalid, summary } = scoreList(t, [
    'CVE-2026-10000', // found, KEV, P1+
    'CVE-2026-10002', // found, rejected
    'CVE-2030-0001', // valid, unknown
    'oops', // wrongly written
    'CVE-2026-10000', // the same again
  ]);
  const byCve = Object.fromEntries(results.map((r) => [r.cve, r]));
  assert.equal(results.length, 4, 'one row each, the duplicate counted once');
  assert.deepEqual(invalid, ['oops']);
  assert.equal(byCve['CVE-2026-10000'].status, 'ok');
  assert.equal(byCve['CVE-2026-10000'].priority, 'P1+');
  assert.equal(byCve['CVE-2026-10000'].reason, 'Listed in CISA KEV: attackers are known to use it');
  assert.equal(byCve['CVE-2026-10002'].status, 'rejected');
  assert.equal(byCve['CVE-2030-0001'].status, 'not found');
  assert.equal(byCve['CVE-2030-0001'].priority, 'Unscored');
  assert.equal(byCve['oops'].status, 'not found');
  assert.equal(byCve['oops'].cve, 'oops');
  // the found rows stand first in rank order (P1+ then P4), the unknown and
  // the wrongly written follow, in ask order
  assert.equal(results[0].cve, 'CVE-2026-10000');
  assert.equal(results[1].cve, 'CVE-2026-10002');
  assert.equal(results[2].cve, 'CVE-2030-0001');
  assert.equal(results[3].cve, 'oops');
  // the summary counts every row returned
  assert.equal(summary.submitted, 4);
  assert.equal(summary['P1+'], 1);
  assert.equal(summary.P4, 1);
  assert.equal(summary.Unscored, 2);
  // the thresholds change the answer, and the reason with it
  const strict = scoreList(t, ['CVE-2026-0999'], { thresholds: { cvss_threshold: 5.0, epss_threshold: 0.2 } });
  assert.equal(strict.results[0].priority, 'P1');
  assert.equal(strict.results[0].reason, 'CVSS 5.5 meets 5.0 and EPSS 30% meets 20%');
});

test('the list limit is the API limit', () => {
  const t = table();
  const many = Array.from({ length: 11 }, (_, i) => 'CVE-2026-1000' + i);
  const err = (() => {
    try {
      scoreList(t, many, { maxCves: 10 });
      return null;
    } catch (e) {
      return e;
    }
  })();
  assert.ok(err instanceof LocalError);
  assert.equal(err.code, 'too_many_cves');
  // at the limit it goes through
  const ok = scoreList(t, many.slice(0, 10), { maxCves: 10 });
  assert.equal(ok.results.length, 10);
  // a wrong limit is refused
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
    ['offset table cut', good.slice(0, 60)],
    ['body cut into a column', good.slice(0, good.length - 20)],
    ['format 2', poke(0, 2)],
    ['header size wrong', poke(8, 12 + 8 * 8)],
    ['row count huge', poke(4, 0xffffffff)],
    ['column past the end', poke(12, good.length)],
    ['columns not one after another', poke(12 + 8, 70)],
    [
      'priority code 250',
      buildScores(sortedRows().map((r, i) => (i === 2 ? { ...r, priority: 250 } : r))),
    ],
    [
      'version code 7',
      buildScores(sortedRows().map((r, i) => (i === 3 ? { ...r, cvssVersion: 7 } : r))),
    ],
    [
      'rows not in id order',
      buildScores([
        { year: 2026, number: 10001, priority: 4, cvss10: 0, cvssVersion: 0, epss10000: 0, flags: 0 },
        { year: 2026, number: 999, priority: 4, cvss10: 0, cvssVersion: 0, epss10000: 0, flags: 0 },
      ]),
    ],
  ];
  for (const [what, bytes] of broken) {
    assert.throws(() => parseScores(bytes), validation, 'refused: ' + what);
  }
  // and the good file still parses
  assert.equal(parseScores(good).count, ROWS.length);
  // a table is not readable as one
  assert.throws(() => parseScores('not bytes'), validation);
  assert.throws(() => parseScores(null), validation);
});

test('weakness.bin is the same format with one column', () => {
  const bytes = buildWeakness([502, 0, 89]);
  const parsed = parseWeakness(bytes);
  assert.deepEqual([...parsed], [502, 0, 89]);
  // a scores file is not a weakness file, and neither is nothing
  assert.throws(() => parseWeakness(buildScores(sortedRows())), validation);
  assert.throws(() => parseWeakness(new Uint8Array(0)), validation);
});

test('the inputs of a row are the ones the ranking rule names', () => {
  const t = table();
  const row = t.findById('CVE-2026-10000');
  assert.deepEqual(t.inputsOf(row), { kev: true, attacked: false, cvss: 9.8, epss: null });
  const none = t.findById('CVE-2026-10001');
  assert.deepEqual(t.inputsOf(none), { kev: false, attacked: false, cvss: null, epss: null });
  // and the priority worked out from them agrees with the stored code, as it
  // does for every row of the real export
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
