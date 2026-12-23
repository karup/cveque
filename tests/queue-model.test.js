import test from 'node:test';
import assert from 'node:assert/strict';
import {
  queueRows,
  handRows,
  attackedTier,
  startBudget,
  queueTotals,
  queueHeadline,
  updateText,
  repairsText,
  queueCsv,
  queueText,
  deadlineText,
  kevDueNote,
  cveKey,
} from '../site/queue/model.js';

function finding(system, cve, over = {}) {
  return Object.assign(
    {
      system,
      cve,
      priority: 'P1+',
      days: 3,
      attacked: true,
      reasons: [],
      triage: false,
    },
    over
  );
}

// Two dotted numbers compared part by part, as the library does when it works
// out which version repairs a CVE. The test helper stands in for the library:
// the page never compares versions, it reads repaired_by.
function cmp(a, b) {
  const pa = String(a ?? '').split('.').map(Number);
  const pb = String(b ?? '').split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function store(systems) {
  const findings = systems.flatMap((s) => s.findings);
  // the library's repaired_by, worked out here from the fix and the versions
  const repairedBy = new Map();
  for (const s of systems) {
    for (const f of s.findings || []) {
      repairedBy.set(cveKey(s.system.id, f.cve), {
        update: !!(s.update && f.fixed != null && cmp(f.fixed, s.update.version) <= 0),
        near: !!(s.near && f.fixed != null && cmp(f.fixed, s.near.version) <= 0),
      });
    }
  }
  return {
    findings,
    drawing: { systems: systems.map((s) => s.system), seq: 1 },
    systemInfo: new Map(systems.map((s) => [s.system.id, s])),
    byCve: new Map(systems.flatMap((s) => (s.findings || []).map((f) => [f.cve, s.result || null]))),
    repairedBy,
  };
}

const SAMPLE = [
  {
    system: { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
    result: null,
    findings: [finding('t1', 'CVE-2026-0001', { fixed: '9.0.20' }), finding('t1', 'CVE-2026-0002', { fixed: null, priority: 'P1', days: null })],
    update: { version: '9.0.20', repairs: 1, of: 2 },
  },
  {
    system: { id: 't2', kind: 'server', name: 'Jenkins', version: '2.40' },
    result: { kev: { due: '2021-12-24' } },
    findings: [finding('t2', 'CVE-2021-44228', { priority: 'P1', days: 14, fixed: null })],
    update: null,
  },
];

test('the queue puts one row per system with its priority shares', () => {
  const rows = queueRows(store(SAMPLE));
  assert.deepEqual(rows.map((r) => r.system), ['t1', 't2']);
  assert.equal(rows[0].update.version, '9.0.20');
  assert.equal(rows[0].counts.p1plus, 1);
  assert.equal(rows[0].counts.p1, 1);
  assert.equal(rows[1].update, null, 'a system without a named fix keeps its place');
  assert.equal(rows[0].cves[0].byUpdate, true, 'the library says the update repairs it');
  assert.equal(rows[0].cves[0].tier, 'p1plus');
});

test('the attacked tier is P1+ when the view has any, else P1', () => {
  const rows = queueRows(store(SAMPLE));
  assert.equal(attackedTier(rows), 'p1plus');
  const noPlus = queueRows(store([{ ...SAMPLE[1] }]));
  assert.equal(attackedTier(noPlus), 'p1');
});

test('the start budget is the smallest that removes every repairable attacked', () => {
  const rows = queueRows(store(SAMPLE));
  assert.equal(startBudget(rows, 'p1plus'), 1, 'one system removes the single repairable P1+');
  const totals = queueTotals(rows, 'p1plus');
  assert.equal(totals.attacked, 1);
  assert.equal(totals.repaired, 1);
  assert.equal(totals.noFix, 0);
});

test('the headline is the answer for the position of the line', () => {
  const rows = queueRows(store(SAMPLE));
  const head = queueHeadline(rows, 1);
  assert.equal(head.line1, 'Patch 1 system');
  assert.equal(head.line2, 'and the attacked CVE is gone.');
  assert.deepEqual(head.noFixSystems, []);
  assert.ok(head.subline.includes('P1 are left'));
  assert.ok(!head.subline.includes('no fix'));
});

test('the second line counts the attacked CVEs that have no fix', () => {
  const st = store([
    {
      system: { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
      result: null,
      findings: [finding('t1', 'CVE-1', { fixed: '9.0.20' }), finding('t1', 'CVE-2', { fixed: null, priority: 'P1' })],
      update: { version: '9.0.20', repairs: 1, of: 2 },
    },
    {
      system: { id: 't2', kind: 'server', name: 'Jenkins', version: '2.40' },
      result: null,
      findings: [finding('t2', 'CVE-3', { fixed: null })],
      update: null,
    },
  ]);
  const rows = queueRows(st);
  const head = queueHeadline(rows, 1);
  assert.equal(head.attacked, 2, 'two attacked (P1+) CVEs');
  assert.equal(head.line2, 'and 1 of 2 attacked CVEs are gone.');
  assert.equal(head.noFix, 1);
  assert.deepEqual(head.noFixSystems.map((s) => s.name), ['Jenkins']);
  assert.ok(head.subline.includes('1 attacked CVE has no fix yet: '));
});

test('the queue says attacked only when something is', () => {
  const one = (priority, fixed) =>
    queueRows(
      store([
        {
          system: { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
          result: null,
          findings: [finding('t1', 'CVE-1', { fixed, priority })],
          update: fixed ? { version: fixed, repairs: 1, of: 1 } : null,
        },
      ])
    );
  assert.equal(queueHeadline(one('P1', '9.0.20'), 1).line2, 'and the urgent CVE is gone.');
  const none = queueHeadline(one('P1+', null), 1);
  assert.equal(none.line1 + ' ' + none.line2, 'No named update repairs the attacked CVEs yet.');
  assert.equal(queueHeadline(one('P2', '9.0.20'), 1).line1, 'Nothing urgent to patch.');
  assert.equal(queueHeadline([], 0).line1, 'Nothing to patch.');
});

test('near leads when it repairs every attacked CVE that update repairs', () => {
  const st = store([
    {
      system: { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
      result: null,
      findings: [finding('t1', 'CVE-1', { fixed: '9.0.20' }), finding('t1', 'CVE-2', { fixed: null })],
      update: { version: '9.0.20', repairs: 1, of: 2 },
      near: { version: '9.1.0', repairs: 1, of: 2 },
    },
  ]);
  const rows = queueRows(st);
  assert.equal(rows[0].lead.version, '9.1.0', 'near covers the attacked CVE');
  assert.equal(rows[0].alt.version, '9.0.20');
  const head = queueHeadline(rows, 1);
  assert.equal(head.gone, 1, 'the headline counts with the leading version');
});

test('update leads when near does not repair every attacked CVE', () => {
  const st = store([
    {
      system: { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
      result: null,
      findings: [finding('t1', 'CVE-1', { fixed: '9.0.20' })],
      update: { version: '9.0.20', repairs: 1, of: 1 },
      near: { version: '8.0.0', repairs: 0, of: 1 },
    },
  ]);
  const rows = queueRows(st);
  assert.equal(rows[0].lead.version, '9.0.20', 'update stays the lead');
  assert.equal(rows[0].alt.version, '8.0.0');
});

test('without repaired_by nothing counts as repaired, the row says no number, and the headline promises nothing', () => {
  const st = {
    findings: [finding('t1', 'CVE-1', { priority: 'P1+' })],
    drawing: { systems: [{ id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' }], seq: 1 },
    systemInfo: new Map([['t1', { update: { version: '9.0.20', repairs: 1, of: 1 } }]]),
    byCve: new Map(),
    repairedBy: new Map(), // the library said nothing about repairs
  };
  const rows = queueRows(st);
  assert.equal(rows[0].cves[0].repaired, false, 'no repaired_by: nothing is repaired');
  assert.equal(rows[0].hasRepairedData, false);
  assert.equal(rows[0].lead.version, '9.0.20', 'without repaired_by the named update leads');
  const head = queueHeadline(rows, 1);
  assert.equal(head.line1, 'Patch this system first.', 'the headline makes no promise');
  assert.equal(head.line2, '', 'no sentence about missing fixes');
  assert.equal(head.subline, 'Move the line to the number you have time for.');
});

test('the start budget without repaired_by is every system with an attacked CVE', () => {
  const st = {
    findings: [
      finding('t1', 'CVE-1', { priority: 'P1+' }),
      finding('t2', 'CVE-2', { priority: 'P1+' }),
      finding('t3', 'CVE-3', { priority: 'P3', days: null }),
    ],
    drawing: {
      systems: [
        { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
        { id: 't2', kind: 'server', name: 'Jenkins', version: '2.40' },
        { id: 't3', kind: 'db', name: 'MySQL', version: '8.0' },
      ],
      seq: 3,
    },
    systemInfo: new Map([
      ['t1', { update: { version: '9.0.20', repairs: 1, of: 1 } }],
      ['t2', { update: { version: '2.426', repairs: 1, of: 1 } }],
      ['t3', { update: null }],
    ]),
    byCve: new Map(),
    repairedBy: new Map(),
  };
  const rows = queueRows(st);
  assert.equal(startBudget(rows, 'p1plus'), 2, 'the two systems with a P1+ come first');
});

test('the number is the repairs, and "repairs all" only when the repairs equal the total', () => {
  // repairs of 343 of 350 must never say "all 350"
  const rows = queueRows(store([
    {
      system: { id: 't1', kind: 'web', name: 'GitLab', version: '19.4.9' },
      result: null,
      findings: [finding('t1', 'CVE-1', { fixed: '19.4.12' })],
      update: { version: '19.4.12', repairs: 343, of: 350 },
      near: { version: '19.5.0', repairs: 350, of: 350 },
    },
  ]));
  const rep = repairsText(rows[0].update);
  assert.equal(rep, 'repairs 343 of 350', 'a partial repair is named, never "all"');
  assert.equal(repairsText({ repairs: 350, of: 350 }), 'repairs all 350', '"repairs all" only when equal');
  assert.equal(repairsText({ repairs: 30, of: 30, maybe: 0 }), 'repairs all 30');
  assert.equal(repairsText({ repairs: 29, of: 30 }), 'repairs 29 of 30', 'PHP: 29 of 30, not all');
  assert.equal(repairsText({ repairs: 1, of: 5 }), 'repairs 1 of 5');
  assert.equal(repairsText(null), '', 'no counts, no text');
});

test('maybe adds ", K to check by hand"', () => {
  assert.equal(
    repairsText({ repairs: 1, of: 37, maybe: 35 }),
    'repairs 1 of 37, 35 to check by hand'
  );
});

test('the version form reaches the row, so the page can show it and hold the tick', () => {
  const st = store([
    {
      system: { id: 't1', kind: 'web', name: 'Tomcat', version: '10.0.22631.4037' },
      result: null,
      findings: [finding('t1', 'CVE-1', { fixed: '9.0.20' })],
      update: { version: '9.0.20', repairs: 1, of: 1 },
      version_form: 'unknown',
      version_example: '10.0.22631.4037',
      version_where: 'Settings, About, OS build',
    },
  ]);
  const rows = queueRows(st);
  assert.equal(rows[0].versionForm, 'unknown');
  assert.equal(rows[0].versionExample, '10.0.22631.4037');
  assert.equal(rows[0].versionWhere, 'Settings, About, OS build');
});

test('the update text says later than when the library only knows a floor', () => {
  assert.equal(updateText({ version: '8.0.45' }), 'Update to 8.0.45');
  assert.equal(updateText({ version: '8.0.45', later_than: true }), 'Update to later than 8.0.45');
  assert.equal(updateText(null), '');
});

test('the CSV keeps its header, its rows and the formula guard', () => {
  const rows = queueRows(store(SAMPLE));
  const csv = queueCsv(rows);
  const lines = csv.split('\r\n');
  assert.equal(lines[0], 'System,Version,Update to,CVE,Deadline,Triage,Priority,Reason,Certain');
  assert.ok(lines[1].includes('Tomcat'));
  assert.ok(lines[1].includes('Update to 9.0.20'));
  // the certain rows say how certain they are (task 60)
  assert.ok(lines[1].endsWith(',Yes'));
  const guarded = queueCsv([
    { name: '=cmd', version: null, update: null, cves: [{ cve: 'CVE-1', priority: 'P1', days: 3, triage: false, reason: '@x' }] },
  ]);
  assert.ok(guarded.includes("'=cmd"), 'the leading = gets an apostrophe');
  assert.ok(guarded.includes("'@x"), 'the leading @ gets an apostrophe');
  const text = queueText(rows);
  assert.ok(text.split('\n')[0].split('\t').length === 9);
});

test('handRows puts one entry per system with rows to check, most urgent first', () => {
  const st = store(SAMPLE);
  st.unsure = [
    { system: 't2', cve: 'CVE-A', priority: 'P1+', days: 3, triage: true, attacked: true, reasons: [], sure: false, why: 'update' },
    { system: 't1', cve: 'CVE-B', priority: 'P2', days: null, triage: false, attacked: false, reasons: [], sure: false, why: 'version' },
    { system: 't1', cve: 'CVE-C', priority: 'P1', days: 14, triage: false, attacked: false, reasons: [], sure: false, why: 'platform' },
  ];
  const hand = handRows(st);
  // the order of st.unsure, which the store keeps most urgent first
  assert.deepEqual(hand.map((r) => r.system), ['t2', 't1']);
  assert.equal(hand[0].name, 'Jenkins');
  assert.equal(hand[0].version, '2.40');
  assert.equal(hand[0].p1plus, 1);
  assert.equal(hand[0].p1, 0);
  assert.equal(hand[0].total, 1);
  assert.equal(hand[1].p1, 1, 'the P1 among them is counted');
  assert.equal(hand[1].rest, 1);
  assert.equal(hand[1].total, 2);
});

test('the export carries the rows to check by hand with their certainty', () => {
  const st = store(SAMPLE);
  st.unsure = [
    { system: 't1', cve: 'CVE-2026-0003', priority: 'P1+', days: 3, triage: true, attacked: true, reasons: [], sure: false, why: 'update' },
  ];
  // a system with rows to check but no certain ones stands at the end
  st.drawing.systems.push({ id: 't3', kind: 'web', name: 'WordPress', version: '6.4' });
  st.unsure.push({ system: 't3', cve: 'CVE-2026-0004', priority: 'P2', days: null, triage: false, attacked: false, reasons: [], sure: false, why: 'version' });
  const rows = queueRows(st);
  const csv = queueCsv(rows, st);
  const lines = csv.split('\r\n');
  assert.equal(lines[0], 'System,Version,Update to,CVE,Deadline,Triage,Priority,Reason,Certain');
  // the hand row of a system in the queue stands after its certain ones,
  // with its priority, its deadline and "check by hand" (task 60)
  const handLine = lines.find((l) => l.includes('CVE-2026-0003'));
  assert.ok(handLine, 'the hand row is in the export');
  assert.ok(handLine.includes('Tomcat'));
  assert.ok(handLine.includes('fix within 3 days'));
  assert.ok(handLine.includes('P1+'));
  assert.ok(handLine.includes('attackers use it'));
  assert.ok(handLine.endsWith(',check by hand'));
  // the system without certain rows stands at the end
  const onlyHand = lines.find((l) => l.includes('CVE-2026-0004'));
  assert.ok(onlyHand.includes('WordPress'));
  assert.ok(onlyHand.endsWith(',check by hand'));
  assert.ok(lines.indexOf(onlyHand) > lines.indexOf(handLine));
  // the text export carries the same rows
  const text = queueText(rows, st);
  assert.ok(text.split('\n').some((l) => l.includes('CVE-2026-0003') && l.endsWith('\tcheck by hand')));
});

test('the deadline and the old CISA date read as words', () => {
  assert.equal(deadlineText(3), 'fix within 3 days');
  assert.equal(deadlineText(null), 'at the next upgrade');
  assert.equal(kevDueNote({ kev: { due: '2021-12-24' } }, new Date('2026-12-22')), "CISA's deadline was 24 Dec 2021");
  assert.equal(kevDueNote({ kev: { due: '2030-01-01' } }, new Date('2026-12-22')), '');
  assert.equal(kevDueNote(null, new Date()), '');
});