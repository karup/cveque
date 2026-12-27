// The rows of the drawing's two lists (site/env-page/rows.js): the choice of
// the list beside the drawing - its rows, its title, its one line of why and
// the systems that wait for a version - and the order of one system's rows in
// its card. Pure functions, no DOM, no page, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { firstChoice, counterRows, cardRows, headingCount } from '../site/env-page/rows.js';

// One system of a drawing, in the shape the store keeps it.
function system(id, extra) {
  return Object.assign(
    { id, kind: 'webapp', name: id.toUpperCase(), version: null, products: null, uses: [], repo: null },
    extra || {}
  );
}

// A state with the systems, the findings and the unsure rows of the test.
function stateWith(systems, findings, unsure) {
  return { drawing: { systems, seq: systems.length }, findings: findings || [], unsure: unsure || [] };
}

// A finding row, certain or to check by hand.
const row = (sysId, cve, priority, extra) =>
  Object.assign({ system: sysId, cve, priority, sure: true }, extra || {});
const hand = (sysId, cve, priority, extra) =>
  Object.assign({ system: sysId, cve, priority, sure: false, why: 'version' }, extra || {});

const WHY_DRAWING = 'Attacked ones first, then the shortest deadline, then what most systems depend on.';
const WHY_HAND = 'These are attacked or urgent. Whether they hit you depends on your version.';

// --- the world: a drawing without systems -----------------------------------

test('a drawing without systems shows the world rows, whatever the counter', () => {
  const st = stateWith([system('internet', { kind: 'internet', name: 'Internet' })]);
  const world = [{ cve: 'CVE-2026-00001' }, { cve: 'CVE-2026-00002' }];
  const choice = firstChoice(st, { worldRows: world });
  assert.equal(choice.world, true);
  assert.deepEqual(choice.rows, world);
  assert.equal(choice.title, 'Worldwide this week');
  assert.equal(choice.why, 'Attacked ones first, then the most likely.');
  assert.deepEqual(choice.ask, []);
  // no world rows given: an empty list, and the filter changes nothing
  const empty = firstChoice(st, { filter: 'hand', worldRows: null });
  assert.deepEqual(empty.rows, []);
  assert.equal(empty.title, 'Worldwide this week');
});

// --- the certain urgent ones: "Fix first" ------------------------------------

test('certain P1+ or P1 stand first, and only they', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00002', 'P1'), row('t1', 'CVE-2026-00001', 'P1+'), row('t1', 'CVE-2026-00003', 'P2')],
    [hand('t1', 'CVE-2026-00004', 'P1+')]
  );
  const choice = firstChoice(st);
  assert.equal(choice.world, false);
  assert.deepEqual(
    choice.rows.map((r) => r.cve),
    ['CVE-2026-00002', 'CVE-2026-00001'],
    'the urgent findings in the order the store gives them'
  );
  assert.equal(choice.title, 'Fix first');
  assert.equal(choice.why, WHY_DRAWING);
  assert.deepEqual(choice.ask, []);
});

test('the head counts the CVEs once, the rows keep one per system', () => {
  // a CVE on two systems has two rows; the number beside the title counts the
  // CVEs once, as the counters and the menu count them
  const st = stateWith(
    [system('t1'), system('t2')],
    [row('t1', 'CVE-2026-00001', 'P1+'), row('t2', 'CVE-2026-00001', 'P1+'), row('t1', 'CVE-2026-00002', 'P1')],
    []
  );
  const choice = firstChoice(st);
  assert.equal(choice.rows.length, 3, 'the rows stay one per system');
  assert.equal(headingCount(choice.rows), 2, 'the head counts the CVEs once');
  // the rule on its own: empty, and rows without a cve field never throw
  assert.equal(headingCount([]), 0);
  assert.equal(headingCount(null), 0);
  assert.equal(headingCount([{ cve: 'a' }, { cve: 'a' }, { cve: 'b' }]), 2);
});

// --- the ones to check by hand: "Check by hand" ------------------------------

test('without certain urgent ones the P1+ and P1 to check by hand stand', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00003', 'P4')],
    [
      hand('t1', 'CVE-2026-00001', 'P1+'),
      hand('t1', 'CVE-2026-00002', 'P1'),
      hand('t1', 'CVE-2026-00005', 'P2'),
      hand('t1', 'CVE-2026-00004', 'P1+'),
    ]
  );
  const choice = firstChoice(st);
  assert.deepEqual(
    choice.rows.map((r) => r.cve),
    ['CVE-2026-00001', 'CVE-2026-00002', 'CVE-2026-00004'],
    'the P1+ and P1 hand rows in the order of the unsure list, the P2 left out'
  );
  assert.equal(choice.title, 'Check by hand');
  assert.equal(choice.why, WHY_HAND);
});

test('a CVE the certain findings hold is left out of the hand rows', () => {
  // the CVE stands certain as a P4 and to check by hand as a P1+: the
  // counters count it as certain only, so the hand list leaves it out
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00009', 'P4')],
    [hand('t1', 'CVE-2026-00009', 'P1+'), hand('t1', 'CVE-2026-00008', 'P1+')]
  );
  const choice = firstChoice(st);
  assert.equal(choice.title, 'Check by hand');
  assert.deepEqual(
    choice.rows.map((r) => r.cve),
    ['CVE-2026-00008']
  );
  // and when every hand CVE is held, the rest stands as today
  const all = stateWith([system('t1')], [row('t1', 'CVE-2026-00009', 'P4')], [hand('t1', 'CVE-2026-00009', 'P1+')]);
  const none = firstChoice(all);
  assert.equal(none.title, 'Nothing urgent, the rest');
  assert.deepEqual(
    none.rows.map((r) => r.cve),
    ['CVE-2026-00009'],
    'the certain findings'
  );
});

test('the systems that wait for a version get the buttons, at most three', () => {
  const st = stateWith(
    [
      system('t1'),
      system('t2', { version: '8.1.20' }),
      system('t3', { repo: { owner: 'p', name: 'php-src', ref: null } }),
      system('t4'),
      system('t5'),
      system('t6'),
    ],
    [],
    [
      hand('t2', 'CVE-2026-00001', 'P1+'),
      hand('t1', 'CVE-2026-00002', 'P1+'),
      hand('t3', 'CVE-2026-00003', 'P1+'),
      hand('t4', 'CVE-2026-00004', 'P1'),
      hand('t5', 'CVE-2026-00005', 'P1'),
      hand('t6', 'CVE-2026-00006', 'P1'),
      hand('t1', 'CVE-2026-00007', 'P1'),
    ]
  );
  const choice = firstChoice(st);
  assert.equal(choice.title, 'Check by hand');
  assert.deepEqual(
    choice.ask.map((s) => s.id),
    ['t1', 't4', 't5'],
    'the systems of the rows in row order, the one with a version and the repo left out, three at most, once each'
  );
  assert.equal(choice.ask[0].name, 'T1');
});

test('a repo that is a product without a version joins the ask for its tag', () => {
  const st = stateWith(
    [
      system('t1', { repo: { owner: 'php', name: 'php-src', ref: null } }),
      system('t2', { repo: { owner: 'php', name: 'php-src', ref: 'php-8.1.10' } }),
      system('t3', { repo: { owner: 'me', name: 'php-src', ref: null } }),
      system('t4'),
    ],
    [],
    [
      hand('t1', 'CVE-2026-00001', 'P1+'),
      hand('t2', 'CVE-2026-00002', 'P1+'),
      hand('t3', 'CVE-2026-00003', 'P1+'),
      hand('t4', 'CVE-2026-00004', 'P1'),
    ]
  );
  // the store's info: t1 is the product without a version, t2 the same product
  // with one, t3 is a fork and carries no product at all
  st.systemInfo = new Map([
    ['t1', { state: 'unchecked', repo: true, product: { id: 'php', name: 'PHP', version: null, state: 'ok' } }],
    ['t2', { state: 'unchecked', repo: true, product: { id: 'php', name: 'PHP', version: '8.1.10', state: 'ok' } }],
  ]);
  const choice = firstChoice(st);
  assert.equal(choice.title, 'Check by hand');
  assert.deepEqual(
    choice.ask.map((s) => s.id),
    ['t1', 't4'],
    'the product without a version joins the system without one, in row order; the product with a version and the fork stay out'
  );
});

// --- the rest ----------------------------------------------------------------

test('when no version is missing the line of why does not ask for one', () => {
  const s = stateWith(
    [system('t1', { version: '10.0.1' })],
    [],
    [hand('t1', 'CVE-2026-00001', 'P1+')]
  );
  const choice = firstChoice(s, {});
  assert.deepEqual(choice.ask, []);
  assert.equal(choice.why, 'These are attacked or urgent. The data cannot say whether they hit you.');
});

test('without urgent ones of either kind the certain rest stands', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00003', 'P4'), row('t1', 'CVE-2026-00004', 'P2')],
    [hand('t1', 'CVE-2026-00005', 'P2')]
  );
  const choice = firstChoice(st);
  assert.equal(choice.title, 'Nothing urgent, the rest');
  assert.equal(choice.why, WHY_DRAWING);
  assert.deepEqual(
    choice.rows.map((r) => r.cve),
    ['CVE-2026-00003', 'CVE-2026-00004']
  );
  assert.deepEqual(choice.ask, []);
  // nothing at all: no rows, and the same quiet title
  const empty = firstChoice(stateWith([system('t1')]));
  assert.equal(empty.title, 'Nothing urgent, the rest');
  assert.deepEqual(empty.rows, []);
});

// --- a pressed counter --------------------------------------------------------

test('a pressed counter narrows the list to its rows', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00001', 'P1+'), row('t1', 'CVE-2026-00002', 'P2'), row('t1', 'CVE-2026-00003', null)],
    [hand('t1', 'CVE-2026-00004', 'P1+')]
  );
  const p2 = firstChoice(st, { filter: 'p2' });
  assert.equal(p2.title, 'P2');
  assert.equal(p2.why, WHY_DRAWING);
  assert.deepEqual(
    p2.rows.map((r) => r.cve),
    ['CVE-2026-00002']
  );
  const uns = firstChoice(st, { filter: 'unscored' });
  assert.equal(uns.title, 'Not rated yet');
  assert.deepEqual(
    uns.rows.map((r) => r.cve),
    ['CVE-2026-00003']
  );
  const handRows = firstChoice(st, { filter: 'hand' });
  assert.equal(handRows.title, 'Check by hand');
  assert.deepEqual(
    handRows.rows.map((r) => r.cve),
    ['CVE-2026-00004']
  );
  assert.deepEqual(handRows.ask, [], 'a pressed counter asks no version');
});

test('counterRows keeps the three shapes of the counters', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00001', 'P1+'), row('t1', 'CVE-2026-00002', 'Unscored'), row('t1', 'CVE-2026-00003', null)],
    [hand('t1', 'CVE-2026-00004', 'P1+')]
  );
  assert.deepEqual(
    counterRows(st, 'hand').map((r) => r.cve),
    ['CVE-2026-00004']
  );
  assert.deepEqual(
    counterRows(st, 'unscored').map((r) => r.cve),
    ['CVE-2026-00002', 'CVE-2026-00003'],
    'no priority and "Unscored" both stand for not rated yet'
  );
  assert.deepEqual(
    counterRows(st, 'p1plus').map((r) => r.cve),
    ['CVE-2026-00001']
  );
});

// --- the card's rows ----------------------------------------------------------

test('the card puts the priority first, the certain before the hand', () => {
  const st = stateWith([system('t1'), system('t2')], [row('t1', 'CVE-2026-00004', 'P4'), row('t1', 'CVE-2026-00002', 'P2'), row('t2', 'CVE-2026-00009', 'P1+')], [hand('t1', 'CVE-2026-00001', 'P1+'), hand('t1', 'CVE-2026-00003', 'P1'), hand('t1', 'CVE-2026-00005', 'P2')]);
  const ids = cardRows(st, 't1').map((r) => r.cve);
  assert.deepEqual(
    ids,
    ['CVE-2026-00001', 'CVE-2026-00003', 'CVE-2026-00002', 'CVE-2026-00005', 'CVE-2026-00004'],
    'P1+ and P1 hand rows above the certain P4, the certain P2 above the hand P2'
  );
  // the rows of another system stay out
  assert.ok(!ids.includes('CVE-2026-00009'));
});

test('inside one priority and one certainty the store order stays, and the not rated stand last', () => {
  const st = stateWith(
    [system('t1')],
    [row('t1', 'CVE-2026-00006', 'P4'), row('t1', 'CVE-2026-00001', null), row('t1', 'CVE-2026-00002', 'Unscored')],
    [hand('t1', 'CVE-2026-00003', 'P1+'), hand('t1', 'CVE-2026-00004', 'P1+')]
  );
  const before = st.unsure.slice();
  const ids = cardRows(st, 't1').map((r) => r.cve);
  assert.deepEqual(
    ids,
    ['CVE-2026-00003', 'CVE-2026-00004', 'CVE-2026-00006', 'CVE-2026-00001', 'CVE-2026-00002'],
    'the two P1+ hand rows keep their order, the P4, then the not rated'
  );
  assert.deepEqual(st.unsure, before, 'the input is not changed');
});

test('the card of a system without rows is empty', () => {
  assert.deepEqual(cardRows(stateWith([system('t1')]), 't1'), []);
  assert.deepEqual(cardRows({}, 't1'), []);
});
