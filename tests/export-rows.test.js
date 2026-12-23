import test from 'node:test';
import assert from 'node:assert/strict';
import { findingsTable, deadlineReason, certainText, FINDINGS_HEADER } from '../site/export.js';

// Task 61, finding 4: the CSV of Compare contradicted the one of the
// environment: every row said "Reachable: No" and "not reachable from the
// internet", and "Priority general" and "Reason" were empty, because the
// compare built its export from its own display rows and not from the
// findings. Now one function builds the rows of both files (site/export.js),
// and for the same drawing the two files are equal row by row.

function state0() {
  return {
    drawing: {
      systems: [
        { id: 'internet', kind: 'internet', name: 'Internet', version: null },
        { id: 't1', kind: 'web', name: 'Tomcat', version: '9.0.1' },
        { id: 't2', kind: 'server', name: 'Jenkins', version: '2.40' },
      ],
      seq: 3,
    },
    systemInfo: new Map([
      ['t1', { state: 'ok', products: ['tomcat'], version: '9.0.1', update: { version: '9.0.20' } }],
      ['t2', { state: 'ok', products: ['jenkins'], version: '2.40', update: null }],
    ]),
    byCve: new Map([
      [
        'CVE-2021-44228',
        { cvss: { score: 10 }, epss: { score: 0.99 }, kev: { added: '2021-12-10' }, published: '2021-12-10' },
      ],
      [
        'CVE-2024-3094',
        { cvss: { score: 9.8 }, epss: { score: 0.9 }, kev: null, published: '2024-03-29' },
      ],
    ]),
    fixedIn: new Map([['t1\u0000CVE-2021-44228', '9.0.20']]),
    meta: { built_at: '2026-12-22' },
    findings: [
      {
        system: 't1',
        cve: 'CVE-2021-44228',
        priority: 'P1+',
        base: 'P1+',
        days: 3,
        triage: true,
        exposed: true,
        attacked: true,
        estimated: [],
        reasons: [{ code: 'kev', text: 'attackers use it' }],
      },
      {
        system: 't2',
        cve: 'CVE-2024-3094',
        priority: 'P1',
        base: 'P1',
        days: 14,
        triage: false,
        exposed: false,
        attacked: false,
        estimated: ['kev'],
        reasons: [{ code: 'exposure_controlled', text: 'not reachable from the internet' }],
      },
    ],
    unsure: [],
  };
}

test('the environment and the compare files are equal row by row for the same drawing', () => {
  const st = state0();
  // the environment export: the findings, with the hand rows after them
  const env = findingsTable(st, st.findings, st.unsure);
  // without rows to check by hand the two are the same
  const cmp = findingsTable(st, st.findings);
  assert.deepEqual(env.header, FINDINGS_HEADER);
  assert.deepEqual(env.body, cmp.body, 'the two files are equal row by row');
  assert.equal(env.body.length, 2);
});

test('the rows carry the facts the compare export used to leave empty', () => {
  const st = state0();
  const { body } = findingsTable(st, st.findings);
  const attacked = body[0];
  const guarded = body[1];
  // "Priority general" and "Reason" come from the finding, never empty
  assert.equal(attacked[4], 'P1+');
  assert.equal(attacked[5], 'attackers use it');
  assert.equal(guarded[4], 'P1');
  assert.equal(guarded[5], 'not reachable from the internet');
  // "Reachable" and the deadline reason follow the finding, not a default No
  assert.equal(attacked[11], 'Yes');
  assert.ok(attacked[7].includes('reachable from the internet'));
  assert.ok(attacked[7].includes('attackers use it'));
  assert.equal(guarded[11], 'No');
  assert.ok(guarded[7].includes('not reachable from the internet'));
  // the rest of the columns of the attacked row
  assert.equal(attacked[0], 'Tomcat');
  assert.equal(attacked[1], '9.0.1');
  assert.equal(attacked[2], 'CVE-2021-44228');
  assert.equal(attacked[3], 'P1+');
  assert.equal(attacked[6], 3);
  assert.equal(attacked[8], 10);
  assert.equal(attacked[9], 0.99);
  assert.equal(attacked[10], '2021-12-10');
  assert.equal(attacked[12], '9.0.20');
  assert.equal(attacked[13], 'Update to 9.0.20');
  assert.equal(attacked[14], 'Yes');
  assert.equal(attacked[15], '');
  assert.equal(attacked[16], '2026-12-22');
  // and of the guarded row: no update named, the estimate named
  assert.equal(guarded[13], '');
  assert.equal(guarded[14], 'No: kev');
  assert.equal(guarded[15], 'kev');
});

test('the rows to check by hand stand after the certain ones', () => {
  const st = state0();
  st.unsure = [
    {
      system: 't2',
      cve: 'CVE-2019-0708',
      priority: 'P1',
      base: 'P1',
      days: null,
      exposed: false,
      attacked: false,
      estimated: ['kev'],
      reasons: [],
      why: 'version',
      sure: false,
    },
  ];
  const env = findingsTable(st, st.findings, st.unsure);
  const cmp = findingsTable(st, st.findings);
  assert.equal(env.body.length, 3);
  assert.equal(cmp.body.length, 2);
  // the hand row stands at the end, with certain = the reason
  const hand = env.body[2];
  assert.equal(hand[2], 'CVE-2019-0708');
  assert.equal(hand[14], 'version');
  // the certain rows of the two files are still the same, row by row
  assert.deepEqual(env.body.slice(0, 2), cmp.body);
});

test('the deadline reason and the certain text are read from the finding', () => {
  assert.equal(
    deadlineReason({ exposed: true, attacked: true, reasons: [{ code: 'automation_yes' }, { code: 'impact_total' }] }),
    'reachable from the internet; attackers use it; the attack can be automated; gives full control'
  );
  assert.equal(deadlineReason({ exposed: false, attacked: false, reasons: [] }), 'not reachable from the internet');
  assert.equal(certainText({ estimated: [] }), 'Yes');
  assert.equal(certainText({ estimated: ['kev', 'impact'] }), 'No: kev, impact');
  assert.equal(certainText(null), 'Yes');
});

// Task 64: the two columns at the end carry the own CVEs of the advised
// version, and are empty when there is no update or no own count.
test('the CSV carries the own CVEs of the advised version at the end', () => {
  const st = state0();
  st.systemInfo.get('t1').update = { version: '9.0.20', own: 13, own_urgent: 10 };
  const { header, body } = findingsTable(st, st.findings);
  assert.equal(header.length, 19);
  assert.equal(header[17], 'CVEs in that version');
  assert.equal(header[18], 'Urgent in that version');
  assert.equal(body[0][17], 13);
  assert.equal(body[0][18], 10);
  // the guarded row has no update, so the two columns are empty
  assert.equal(body[1][17], '');
  assert.equal(body[1][18], '');
  // an update without own counts leaves the two columns empty too
  st.systemInfo.get('t1').update = { version: '9.0.20' };
  const plain = findingsTable(st, st.findings).body;
  assert.equal(plain[0][17], '');
  assert.equal(plain[0][18], '');
});