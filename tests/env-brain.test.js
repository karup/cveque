import test from 'node:test';
import assert from 'node:assert/strict';
import { influence, inOrder, judge, whatWouldHelp } from '../site/env/brain.js';
import {
  addSystem,
  connect,
  dependents,
  emptyDrawing,
  putInFront,
  settle,
} from '../site/env/graph.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import {
  buildSample,
  loadEnvironment,
  makeFinding,
} from './fixtures/sample-environment.js';

const environment = loadEnvironment();
const knowledge = makeKnowledge(environment);

// addSystem gives a new drawing; this returns the drawing and the new id.
function add(drawing, kind) {
  const next = addSystem(drawing, kind);
  return { drawing: next, id: next.systems[next.systems.length - 1].id };
}

// A deadline as a number to compare, null ("at the next upgrade") longest.
function dayOf(days) {
  return days === null || days === undefined ? Infinity : days;
}

test('the deadline table of the environment holds all 16 rows once', () => {
  const rows = environment.decision.rows;
  assert.equal(rows.length, 16);
  const seen = new Set();
  for (const row of rows) {
    const key = [row.exposed, row.kev, row.automatable, row.impact].join('|');
    assert.ok(!seen.has(key), 'row twice: ' + key);
    seen.add(key);
    assert.ok(['total', 'partial'].includes(row.impact));
    assert.ok(row.days === null || [3, 14, 60].includes(row.days));
    assert.equal(typeof row.triage, 'boolean');
  }
  assert.equal(seen.size, 16);
});

test('every one of the 16 deadline rows comes out of judge the same way', () => {
  // The drawing sets the exposure, the finding sets kev, automatable and
  // impact. Nothing else may move the deadline.
  for (const row of environment.decision.rows) {
    let drawing;
    let target;
    if (row.exposed) {
      const net = add(emptyDrawing(), 'internet');
      target = add(net.drawing, 'postgres');
      drawing = connect(target.drawing, net.id, target.id).drawing;
    } else {
      target = add(emptyDrawing(), 'postgres');
      drawing = target.drawing; // alone: no way in from the internet
    }
    const finding = makeFinding(target.id, {
      kev: row.kev,
      automatable: row.automatable,
      impact: row.impact,
      network: true,
    });
    const label = `exposed=${row.exposed} kev=${row.kev} auto=${row.automatable} impact=${row.impact}`;
    const [result] = judge(drawing, [finding], knowledge);
    assert.equal(result.exposed, row.exposed, label);
    assert.equal(result.attacked, row.kev, label);
    assert.equal(result.days, row.days, label);
    assert.equal(result.triage, row.triage, label);
    assert.deepEqual(result.estimated, [], label); // nothing was filled in
  }
});

test('sighted instead of kev gives the same row', () => {
  const net = add(emptyDrawing(), 'internet');
  const target = add(net.drawing, 'postgres');
  const drawing = connect(target.drawing, net.id, target.id).drawing;
  for (const automatable of [false, true]) {
    for (const impact of ['total', 'partial']) {
      const byKev = judge(
        drawing,
        [makeFinding(target.id, { kev: true, automatable, impact })],
        knowledge
      )[0];
      const bySighted = judge(
        drawing,
        [makeFinding(target.id, { kev: false, sighted: true, automatable, impact })],
        knowledge
      )[0];
      assert.equal(bySighted.days, byKev.days);
      assert.equal(bySighted.triage, byKev.triage);
      assert.equal(bySighted.attacked, true);
    }
  }
});

test('the judge carries the public exploit through and never uses it', () => {
  const net = add(emptyDrawing(), 'internet');
  const target = add(net.drawing, 'postgres');
  const drawing = connect(target.drawing, net.id, target.id).drawing;
  const whole = { kev: true, automatable: true, impact: 'total', network: true };
  const plain = judge(drawing, [makeFinding(target.id, { ...whole })], knowledge)[0];
  const carried = judge(drawing, [makeFinding(target.id, { ...whole, exploit: true })], knowledge)[0];
  // the fact rides to the row: true when known, null when unknown, never
  // false; and no rule, deadline, count or reason moves beside it
  assert.equal(carried.exploit, true);
  assert.equal(plain.exploit, null, 'unknown stays null, never false');
  assert.equal(carried.days, plain.days);
  assert.equal(carried.triage, plain.triage);
  assert.equal(carried.priority, plain.priority);
  assert.equal(carried.attacked, plain.attacked);
  assert.deepEqual(carried.estimated, plain.estimated);
  assert.deepEqual(carried.reasons, plain.reasons);
  assert.ok(!carried.estimated.includes('exploit'), 'estimated never names it');
});

test('EPSS 0.99 changes no deadline', () => {
  const net = add(emptyDrawing(), 'internet');
  const target = add(net.drawing, 'postgres');
  const drawing = connect(target.drawing, net.id, target.id).drawing;
  for (const epss of [null, 0.01, 0.5, 0.99]) {
    const [row] = judge(drawing, [makeFinding(target.id, { kev: true, epss })], knowledge);
    assert.equal(row.days, 3); // exposed, attacked, no, total
    assert.equal(row.triage, true);
    assert.equal(row.epss, epss); // carried through, never used
  }
});

test('a guard never shortens a deadline, sighted never lengthens it, a web filter never changes days', () => {
  // An exposed system, so a guard can only close the way or leave it open.
  const net = add(emptyDrawing(), 'internet');
  const target = add(net.drawing, 'postgres');
  const drawing = connect(target.drawing, net.id, target.id).drawing;
  for (const automatable of [false, true]) {
    for (const impact of ['total', 'partial']) {
      for (const kev of [false, true]) {
        const base = judge(
          drawing,
          [makeFinding(target.id, { kev, automatable, impact })],
          knowledge
        )[0];
        for (const kind of ['firewall', 'signin', 'vpn', 'waf']) {
          const guard = add(drawing, kind);
          const guarded = putInFront(guard.drawing, guard.id, [target.id]);
          const [row] = judge(
            guarded,
            [makeFinding(target.id, { kev, automatable, impact })],
            knowledge
          );
          const label = `${kind} auto=${automatable} impact=${impact} kev=${kev}`;
          assert.ok(dayOf(row.days) >= dayOf(base.days), label);
          if (kind === 'waf') assert.equal(row.days, base.days, label);
        }
        const sighted = judge(
          drawing,
          [makeFinding(target.id, { kev: false, sighted: true, automatable, impact })],
          knowledge
        )[0];
        const plain = judge(
          drawing,
          [makeFinding(target.id, { kev: false, sighted: null, automatable, impact })],
          knowledge
        )[0];
        assert.ok(dayOf(sighted.days) <= dayOf(plain.days));
      }
    }
  }
});

test('a system behind firewall, sign-in or VPN is not exposed, for a flaw that needs an account and one that needs none', () => {
  for (const kind of ['firewall', 'signin', 'vpn']) {
    for (const account of ['none', 'high']) {
      let drawing = emptyDrawing();
      const net = add(drawing, 'internet');
      const guard = add(net.drawing, kind);
      const target = add(guard.drawing, 'postgres'); // not web: the firewall closes it
      drawing = connect(target.drawing, net.id, guard.id).drawing;
      drawing = connect(drawing, guard.id, target.id).drawing;
      const [row] = judge(drawing, [makeFinding(target.id, { account })], knowledge);
      assert.equal(row.exposed, false, `${kind} account=${account}`);
    }
  }
  // With a second, open way: exposed.
  let drawing = emptyDrawing();
  const net = add(drawing, 'internet');
  const guard = add(net.drawing, 'signin');
  const target = add(guard.drawing, 'postgres');
  drawing = connect(target.drawing, net.id, guard.id).drawing;
  drawing = connect(drawing, guard.id, target.id).drawing;
  drawing = connect(drawing, net.id, target.id).drawing; // a second, open way
  const [row] = judge(drawing, [makeFinding(target.id, {})], knowledge);
  assert.equal(row.exposed, true);
});

test('a web filter holds CWE-89 and not CWE-416 or no weakness', () => {
  let drawing = emptyDrawing();
  const net = add(drawing, 'internet');
  const waf = add(net.drawing, 'waf');
  const target = add(waf.drawing, 'tomcat'); // a web app
  drawing = connect(target.drawing, net.id, waf.id).drawing;
  drawing = connect(drawing, waf.id, target.id).drawing;
  const injection = judge(drawing, [makeFinding(target.id, { weakness: 'CWE-89' })], knowledge)[0];
  const useAfterFree = judge(drawing, [makeFinding(target.id, { weakness: 'CWE-416' })], knowledge)[0];
  const noWeakness = judge(drawing, [makeFinding(target.id, { weakness: null })], knowledge)[0];
  // The web filter never closes the way: the system stays exposed.
  assert.equal(injection.exposed, true);
  assert.equal(useAfterFree.exposed, true);
  assert.equal(noWeakness.exposed, true);
  // Held: only when the filter matches the weakness of this CVE.
  assert.equal(injection.held, true);
  assert.equal(useAfterFree.held, false);
  assert.equal(noWeakness.held, false);
  // A second way without a filter: not held.
  let both = emptyDrawing();
  const net2 = add(both, 'internet');
  const waf2 = add(net2.drawing, 'waf');
  const target2 = add(waf2.drawing, 'tomcat');
  both = connect(target2.drawing, net2.id, waf2.id).drawing;
  both = connect(both, waf2.id, target2.id).drawing;
  both = connect(both, net2.id, target2.id).drawing; // a second way, no filter
  const [row] = judge(both, [makeFinding(target2.id, { weakness: 'CWE-89' })], knowledge);
  assert.equal(row.exposed, true);
  assert.equal(row.held, false);
});

test('a local flaw in Linux under a public container is exposed, held, 14 days', () => {
  const { drawing, ids } = buildSample();
  // jenkins is reachable from the internet, docker (a container) runs in it,
  // and linux runs in docker. A local flaw in linux.
  const [row] = judge(
    drawing,
    [makeFinding(ids.linux, { network: false, impact: 'total', automatable: false, kev: false })],
    knowledge
  );
  assert.equal(row.exposed, true); // the container's system is public
  assert.equal(row.held, true); // the flaw needs someone already on the system
  assert.equal(row.days, 14); // exposed, no attacks, no automation, total control
});

test('unknown automatable and impact are filled the way CISA does and the result says so', () => {
  const { drawing, ids } = buildSample();
  // A finding with nothing but a system: automatable and impact unknown.
  const [guessed] = judge(
    drawing,
    [{ system: ids.postgres, cve: 'CVE-2024-0002' }],
    knowledge
  );
  assert.deepEqual(guessed.estimated, ['automatable', 'impact']);
  assert.equal(guessed.exposed, true); // postgres is reachable from the internet
  assert.ok(guessed.reasons.some((r) => r.code === 'estimated'));

  // The backend worked out impact itself and named it; automatable is still
  // unknown, so only automatable is added.
  const [byBackend] = judge(
    drawing,
    [{ system: ids.postgres, cve: 'CVE-2024-0003', impact: 'total', estimated: ['impact'] }],
    knowledge
  );
  assert.deepEqual(byBackend.estimated, ['impact', 'automatable']);

  // A whole finding fills nothing.
  const [whole] = judge(drawing, [makeFinding(ids.postgres, {})], knowledge);
  assert.deepEqual(whole.estimated, []);
  assert.ok(!whole.reasons.some((r) => r.code === 'estimated'));

  // network null and weakness null never make held true.
  const [nullNetwork] = judge(
    drawing,
    [{ system: ids.postgres, cve: 'CVE-2024-0004', network: null, weakness: null }],
    knowledge
  );
  assert.equal(nullNetwork.held, false);
});

test('inOrder sorts by each rule in turn and leaves the input alone', () => {
  const base = {
    system: 's1',
    cve: 'CVE-2024-0001',
    days: 14,
    triage: false,
    attacked: false,
    held: false,
    value: 1,
    epss: 0.1,
  };
  const mk = (over) => ({ ...base, ...over });

  // A shorter deadline first, null last.
  let list = inOrder([mk({ days: null }), mk({ days: 3 }), mk({ days: 60 })]);
  assert.deepEqual(list.map((r) => r.days), [3, 60, null]);

  // Triage first.
  list = inOrder([mk({ triage: false }), mk({ triage: true })]);
  assert.equal(list[0].triage, true);

  // Attacked first.
  list = inOrder([mk({ attacked: false }), mk({ attacked: true })]);
  assert.equal(list[0].attacked, true);

  // Not held before held.
  list = inOrder([mk({ held: true }), mk({ held: false })]);
  assert.equal(list[0].held, false);

  // Higher value first.
  list = inOrder([mk({ value: 1 }), mk({ value: 3 })]);
  assert.equal(list[0].value, 3);

  // Higher EPSS first, null last.
  list = inOrder([mk({ epss: null }), mk({ epss: 0.5 }), mk({ epss: 0.9 })]);
  assert.deepEqual(list.map((r) => r.epss), [0.9, 0.5, null]);

  // The CVE id by year and number: 9999 before 10000.
  list = inOrder([mk({ cve: 'CVE-2024-10000' }), mk({ cve: 'CVE-2024-9999' })]);
  assert.deepEqual(list.map((r) => r.cve), ['CVE-2024-9999', 'CVE-2024-10000']);

  // Then the system id.
  list = inOrder([mk({ system: 'b' }), mk({ system: 'a' })]);
  assert.deepEqual(list.map((r) => r.system), ['a', 'b']);

  // The input is not changed.
  const input = [mk({ days: 60 }), mk({ days: 3 })];
  const snapshot = JSON.parse(JSON.stringify(input));
  inOrder(input);
  assert.deepEqual(input, snapshot);
});

// the order inside P2. The judged row carries leads (from leadsP2);
// inOrder puts the leading ones after the deadline, triage and attacked, and
// before the rest of the P2 group.
test('inOrder puts the leading P2 rows after the deadline and the attacked, before the rest', () => {
  const base = {
    system: 's1',
    cve: 'CVE-2024-0001',
    days: 14,
    triage: false,
    attacked: false,
    held: false,
    value: 1,
    epss: 0.1,
  };
  const mk = (over) => ({ ...base, ...over });

  // The deadline wins over the lead: a shorter deadline stands first although
  // the other leads.
  let list = inOrder([
    mk({ priority: 'P2', leads: true, days: 60, epss: 0.9 }),
    mk({ priority: 'P2', leads: false, days: 3, epss: 0.1 }),
  ]);
  assert.deepEqual(list.map((r) => r.leads), [false, true]);

  // Triage and attacked stand before the lead too.
  list = inOrder([
    mk({ priority: 'P2', leads: true, triage: false }),
    mk({ priority: 'P2', leads: false, triage: true }),
  ]);
  assert.equal(list[0].triage, true);
  list = inOrder([
    mk({ priority: 'P2', leads: true, attacked: false }),
    mk({ priority: 'P2', leads: false, attacked: true }),
  ]);
  assert.equal(list[0].attacked, true);

  // The lead wins over EPSS: same deadline, triage and attacked, the lead with
  // the lower EPSS stands first.
  list = inOrder([
    mk({ priority: 'P2', leads: false, epss: 0.9 }),
    mk({ priority: 'P2', leads: true, epss: 0.1 }),
  ]);
  assert.deepEqual(list.map((r) => r.leads), [true, false]);

  // P1, P3, P4 unchanged: a lead flag on another priority changes nothing,
  // the EPSS order stands.
  for (const priority of ['P1', 'P3', 'P4']) {
    list = inOrder([
      mk({ priority, leads: false, epss: 0.1 }),
      mk({ priority, leads: true, epss: 0.9 }),
    ]);
    assert.deepEqual(list.map((r) => r.epss), [0.9, 0.1], priority + ' keeps the EPSS order');
  }
});

test('judge carries the lead on the findings', () => {
  const { drawing, ids } = buildSample();
  const lead = makeFinding(ids.tomcat, { priority: 'P2', automatable: true, impact: 'total', estimated: [] });
  const workedOut = makeFinding(ids.tomcat, { priority: 'P2', automatable: true, impact: 'total', estimated: ['automatable'] });
  const p1 = makeFinding(ids.tomcat, { priority: 'P1', automatable: true, impact: 'total', estimated: [] });
  // a finding with nothing known: the brain fills automatable no and impact
  // total, and names both in estimated, so it is no lead
  const unknown = makeFinding(ids.tomcat, { priority: 'P2', automatable: null, impact: null });
  const rows = judge(drawing, [lead, workedOut, p1, unknown], knowledge);
  assert.equal(rows[0].leads, true);
  assert.equal(rows[1].leads, false);
  assert.equal(rows[2].leads, false); // P1, not P2
  assert.equal(rows[3].leads, false); // worked out: estimated names both
});

test('a firewall helps postgres and not tomcat', () => {
  const { drawing, ids } = buildSample();
  const findings = [makeFinding(ids.postgres, {}), makeFinding(ids.tomcat, {})];
  const before = judge(drawing, findings, knowledge);
  const guard = add(drawing, 'firewall');
  const after = judge(settle(guard.drawing, guard.id, knowledge), findings, knowledge);
  // postgres was open to the internet and now stands behind the firewall.
  assert.equal(before[0].exposed, true);
  assert.equal(after[0].exposed, false);
  assert.ok(dayOf(after[0].days) > dayOf(before[0].days)); // it can wait longer
  // tomcat is a web app: the firewall lets web traffic through, so its
  // exposure and its deadline stay as they were.
  assert.equal(after[1].exposed, true);
  assert.equal(after[1].days, before[1].days);
});

test('a sign-in helps jenkins and not tomcat', () => {
  const { drawing, ids } = buildSample();
  const findings = [makeFinding(ids.jenkins, {}), makeFinding(ids.tomcat, {})];
  const before = judge(drawing, findings, knowledge);
  const guard = add(drawing, 'signin');
  const after = judge(settle(guard.drawing, guard.id, knowledge), findings, knowledge);
  assert.equal(before[0].exposed, true);
  assert.equal(after[0].exposed, false);
  assert.ok(dayOf(after[0].days) > dayOf(before[0].days));
  assert.equal(after[1].exposed, true);
  assert.equal(after[1].days, before[1].days);
});

test('an exposed system behind a guard that does not close the way names it', () => {
  // nginx behind a firewall: the firewall lets web traffic through, so it
  // does not close the way, and the reason names the firewall.
  let drawing = emptyDrawing();
  const net = add(drawing, 'internet');
  const fw = add(net.drawing, 'firewall');
  const nginx = add(fw.drawing, 'nginx');
  drawing = connect(nginx.drawing, net.id, fw.id).drawing;
  drawing = connect(drawing, fw.id, nginx.id).drawing;
  const [row] = judge(drawing, [makeFinding(nginx.id, {})], knowledge);
  assert.equal(row.exposed, true);
  assert.ok(
    row.reasons.some((r) => r.text === 'the firewall lets this traffic through'),
    JSON.stringify(row.reasons)
  );
});

test('the reason for not exposed is the first closed way, always the same', () => {
  // postgres behind a VPN and a firewall: not exposed, and the reason is the
  // first way in (the VPN), not the last one walked.
  let drawing = emptyDrawing();
  const net = add(drawing, 'internet');
  const vpn = add(net.drawing, 'vpn');
  const firewall = add(vpn.drawing, 'firewall');
  const pg = add(firewall.drawing, 'postgres');
  drawing = connect(pg.drawing, net.id, vpn.id).drawing;
  drawing = connect(drawing, net.id, firewall.id).drawing;
  drawing = connect(drawing, vpn.id, pg.id).drawing;
  drawing = connect(drawing, firewall.id, pg.id).drawing;
  const [row] = judge(drawing, [makeFinding(pg.id, {})], knowledge);
  assert.equal(row.exposed, false);
  assert.ok(
    row.reasons.some((r) => r.text === 'only people on the VPN get there'),
    JSON.stringify(row.reasons)
  );
});

test('a backup lowers the value for postgres', () => {
  const { drawing, ids } = buildSample();
  const finding = makeFinding(ids.postgres, {});
  const before = judge(drawing, [finding], knowledge)[0];
  const backup = add(drawing, 'backup');
  const after = judge(settle(backup.drawing, backup.id, knowledge), [finding], knowledge)[0];
  // postgres is high on its own and three systems depend on it, so its value
  // was 3; the backup takes one step off.
  assert.equal(before.value, 3);
  assert.equal(after.value, 2);
  assert.ok(after.reasons.some((r) => r.code === 'backup'));
  assert.ok(!before.reasons.some((r) => r.code === 'backup'));
});

test('monitoring, gateway and service mesh change nothing', () => {
  const { drawing, ids } = buildSample();
  const findings = [
    makeFinding(ids.postgres, {}),
    makeFinding(ids.tomcat, {}),
    makeFinding(ids.jenkins, {}),
    makeFinding(ids.nginx, {}),
  ];
  const before = judge(drawing, findings, knowledge);
  for (const kind of ['monitor', 'gateway', 'mesh']) {
    const extra = add(drawing, kind);
    const settled = settle(extra.drawing, extra.id, knowledge);
    const after = judge(settled, findings, knowledge);
    assert.deepEqual(
      after.map((r) => [r.days, r.exposed, r.value, r.held]),
      before.map((r) => [r.days, r.exposed, r.value, r.held]),
      kind
    );
  }
});

test('a settled guard is never counted as a dependent', () => {
  const { drawing, ids } = buildSample();
  const before = dependents(drawing, ids.postgres, knowledge);
  const guard = add(drawing, 'signin');
  const settled = settle(guard.drawing, guard.id, knowledge);
  const after = dependents(settled, ids.postgres, knowledge);
  assert.deepEqual(after.sort(), before.sort());
  assert.ok(!after.includes(guard.id));
});

test('a part answers like the system it runs in', () => {
  const { drawing, ids } = buildSample();
  const pairs = [
    ['php', 'wordpress'],
    ['log4j', 'tomcat'],
    ['docker', 'jenkins'],
  ];
  for (const [part, host] of pairs) {
    const onPart = judge(drawing, [makeFinding(ids[part], {})], knowledge)[0];
    const onHost = judge(drawing, [makeFinding(ids[host], {})], knowledge)[0];
    assert.equal(onPart.days, onHost.days, part);
    assert.equal(onPart.exposed, onHost.exposed, part);
  }
});

test('a part takes the value of the system it finally runs in, any number of levels up', () => {
  const { drawing, ids } = buildSample();
  // linux runs in docker, docker runs in jenkins: linux takes jenkins's value.
  const onLinux = judge(drawing, [makeFinding(ids.linux, {})], knowledge)[0];
  const onJenkins = judge(drawing, [makeFinding(ids.jenkins, {})], knowledge)[0];
  assert.equal(onLinux.value, onJenkins.value);
  assert.equal(onLinux.value, 2); // jenkins is the build role, high
});

test('a part with several users takes the highest of them', () => {
  // openssl (a library) runs in docker (which runs in jenkins, high) and in
  // nginx (medium): it takes the highest, jenkins's high.
  let drawing = emptyDrawing();
  const jenkins = add(drawing, 'jenkins');
  const docker = add(jenkins.drawing, 'docker');
  drawing = connect(docker.drawing, jenkins.id, docker.id).drawing;
  const nginx = add(drawing, 'nginx');
  const openssl = add(nginx.drawing, 'openssl');
  drawing = connect(openssl.drawing, docker.id, openssl.id).drawing;
  drawing = connect(drawing, nginx.id, openssl.id).drawing;
  const [onOpen] = judge(drawing, [makeFinding(openssl.id, {})], knowledge);
  assert.equal(onOpen.value, 2); // jenkins high, nginx medium: the highest
});

test('a finding on a system the drawing does not hold still gets a row', () => {
  const { drawing } = buildSample();
  const [row] = judge(drawing, [makeFinding('t99', {})], knowledge);
  assert.equal(row.system, 't99');
  assert.equal(row.exposed, false); // nothing reaches it
  assert.equal(row.days, null); // not exposed, no attacks, no, total
});

test('influence counts what a system lets wait and what it makes urgent', () => {
  const { drawing, ids } = buildSample();
  const findings = [makeFinding(ids.postgres, {}), makeFinding(ids.tomcat, {})];
  const guard = add(drawing, 'firewall');
  const settled = settle(guard.drawing, guard.id, knowledge);
  const help = influence(settled, guard.id, findings, knowledge);
  // Without the firewall, postgres is open again: with it, one finding can
  // wait longer, and nothing got more urgent.
  assert.ok(help.later >= 1);
  assert.equal(help.sooner, 0);
  assert.equal(help.moved, 0);
  // The findings of the system itself do not count, whoever stands there.
  const own = influence(settled, ids.postgres, findings, knowledge);
  assert.equal(own.later, 0);
  assert.equal(own.sooner, 0);
  assert.equal(own.moved, 0);
});

test('whatWouldHelp offers the guards that fit the system', () => {
  const { drawing, ids } = buildSample();
  // postgres has a finding of 14 days, so it gets an offer. The guards that
  // close it (firewall, sign-in, VPN) let it wait longer and come first; the
  // web filter does not help a database and stays out.
  const help = whatWouldHelp(drawing, ids.postgres, [makeFinding(ids.postgres, {})], knowledge);
  assert.equal(help.length, 2);
  assert.ok(help.every((h) => h.later >= 1));
  assert.ok(!help.map((h) => h.kind).includes('waf'));

  // tomcat is public and answers web: only a web filter fits, and for a
  // CWE-89 flaw it holds the flaw (moved) though the days stay (later 0).
  // The finding stays as it is: neither hidden nor dressed up.
  const web = whatWouldHelp(
    drawing,
    ids.tomcat,
    [makeFinding(ids.tomcat, { weakness: 'CWE-89' })],
    knowledge
  );
  assert.deepEqual(web, [{ kind: 'waf', later: 0, moved: 1, lowered: 0, lowFrom: null, lowTo: null }]);

  // A guard that closes the way lowers the priority, and the offer names the
  // real change ("from P1 to P2"), not "down a priority".
  const net = add(emptyDrawing(), 'internet');
  const db = add(net.drawing, 'postgres');
  const exposed = connect(db.drawing, net.id, db.id).drawing;
  const closing = whatWouldHelp(
    exposed,
    db.id,
    [makeFinding(db.id, { priority: 'P1' })],
    knowledge
  );
  const lowered = closing.find((h) => h.lowered > 0);
  assert.ok(lowered, 'a guard closes the way: ' + JSON.stringify(closing));
  assert.equal(lowered.lowFrom, 'P1');
  assert.equal(lowered.lowTo, 'P2');

  // A system without a finding of 14 days or less gets no offer.
  const calm = whatWouldHelp(
    drawing,
    ids.postgres,
    [makeFinding(ids.postgres, { impact: 'partial' })],
    knowledge
  );
  assert.deepEqual(calm, []);
});

test('whatWouldHelp counts the certain findings only, not the hand', () => {
  // The card promised "20 CVEs move from P1 to P2" for a system with 15 P1:
  // the rows to check by hand were counted as if they were certain. They are
  // no promise a guard can make, so the counts leave them out.
  const net = add(emptyDrawing(), 'internet');
  const db = add(net.drawing, 'postgres');
  const exposed = connect(db.drawing, net.id, db.id).drawing;
  const certain = makeFinding(db.id, { priority: 'P1' });
  const hand = Object.assign(makeFinding(db.id, { priority: 'P1', cve: 'CVE-2024-0002' }), {
    hand: true,
  });
  const closing = whatWouldHelp(exposed, db.id, [certain, hand], knowledge);
  const lowered = closing.find((h) => h.lowered > 0);
  assert.ok(lowered, 'a guard closes the way: ' + JSON.stringify(closing));
  assert.equal(lowered.lowered, 1, 'only the certain P1 moves, not the hand one');
});

test('whatWouldHelp names the levels only when every CVE makes the same move', () => {
  // OpenSSH 9.7p1 with one P1 read "2 CVEs move from P1 to P2".
  const net = add(emptyDrawing(), 'internet');
  const db = add(net.drawing, 'postgres');
  const exposed = connect(db.drawing, net.id, db.id).drawing;
  const offer = (...priorities) =>
    whatWouldHelp(
      exposed,
      db.id,
      priorities.map((priority, i) => makeFinding(db.id, { priority, cve: 'CVE-2024-000' + i })),
      knowledge
    ).find((h) => h.lowered === 2);
  const same = offer('P1', 'P1');
  assert.deepEqual([same.lowFrom, same.lowTo], ['P1', 'P2']);
  const mixed = offer('P1', 'P3');
  assert.deepEqual([mixed.lowFrom, mixed.lowTo], [null, null]);
});

test('an impact the table does not know counts as full control', () => {
  const drawing = { systems: [{ id: 'a', kind: 'tomcat', name: 'a', version: null, uses: [] }], seq: 1 };
  const [row] = judge(drawing, [{ system: 'a', cve: 'CVE-2024-1', kev: true, automatable: true, impact: 'odd' }], knowledge);
  assert.equal(row.days, 3);
  assert.deepEqual(row.estimated, ['impact']);
});

test('an open way names the system the internet reaches it through', () => {
  // The first hop is reached directly; anything behind it is reached through
  // the last system before it on the shortest open way, named in "via".
  const net = add(emptyDrawing(), 'internet');
  const hap = add(net.drawing, 'haproxy');
  const behind = connect(hap.drawing, net.id, hap.id);
  const tom = add(behind.drawing, 'tomcat');
  const wired = connect(tom.drawing, hap.id, tom.id);
  const finding = makeFinding(tom.id, {});

  const [firstHop] = judge(behind.drawing, [makeFinding(hap.id, {})], knowledge);
  const firstReason = firstHop.reasons.find((r) => r.code === 'exposure_open');
  assert.equal(firstReason.text, 'the internet reaches it directly');
  assert.equal(firstReason.via, null);

  const [deep] = judge(wired.drawing, [finding], knowledge);
  assert.equal(deep.exposed, true);
  const reason = deep.reasons.find((r) => r.code === 'exposure_open');
  assert.equal(reason.text, 'reachable from the internet through haproxy');
  assert.equal(reason.via, hap.id);

  // and the first hop of that same drawing is still "directly"
  const [hapRow] = judge(wired.drawing, [makeFinding(hap.id, {})], knowledge);
  const hapReason = hapRow.reasons.find((r) => r.code === 'exposure_open');
  assert.equal(hapReason.text, 'the internet reaches it directly');
});

test('the priority lowers one step when nobody reaches the system, and never up', () => {
  const bases = ['P1+', 'P1', 'P2', 'P3', 'P4', 'Unscored'];
  const lower = { P1: 'P2', P3: 'P4' };
  const rank = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4, Unscored: 5 };
  for (const base of bases) {
    // exposed: nothing changes, not even P1+
    const net = add(emptyDrawing(), 'internet');
    const t1 = add(net.drawing, 'postgres');
    const exposed = connect(t1.drawing, net.id, t1.id).drawing;
    const [e] = judge(exposed, [makeFinding(t1.id, { priority: base })], knowledge);
    assert.equal(e.base, base, 'exposed base ' + base);
    assert.equal(e.priority, base, 'exposed ' + base);
    // not exposed: P1 becomes P2, P3 becomes P4, the rest stay
    const t2 = add(emptyDrawing(), 'postgres');
    const [u] = judge(t2.drawing, [makeFinding(t2.id, { priority: base })], knowledge);
    assert.equal(u.base, base, 'alone base ' + base);
    assert.equal(u.priority, lower[base] || base, 'alone ' + base);
    assert.ok(rank[u.priority] >= rank[base], 'never up ' + base);
    if (u.priority !== base) {
      assert.equal(u.reasons[0].code, 'lowered');
      // short: "was P1. Nobody gets there without signing in."
      assert.ok(u.reasons[0].text.startsWith('was ' + base + '. '));
      assert.ok(!u.reasons[0].text.includes('in general'));
    }
  }
});

test('the order of 300 random findings never puts a lower priority first', () => {
  // a fixed seed, so the run is the same every time
  let s = 987654321;
  const rnd = () => {
    s = (s * 1103515245 + 12345) & 0x7fffffff;
    return s / 0x7fffffff;
  };
  const rank = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4, Unscored: 5 };
  const bases = Object.keys(rank);
  const net = add(emptyDrawing(), 'internet');
  const target = add(net.drawing, 'postgres');
  const drawing = connect(target.drawing, net.id, target.id).drawing;
  const findings = [];
  for (let i = 0; i < 300; i++) {
    findings.push(
      makeFinding(target.id, {
        cve: 'CVE-2024-' + String(i).padStart(4, '0'),
        priority: bases[Math.floor(rnd() * bases.length)],
        epss: rnd(),
      })
    );
  }
  const ordered = inOrder(judge(drawing, findings, knowledge));
  for (let i = 1; i < ordered.length; i++) {
    assert.ok(
      rank[ordered[i - 1].priority] <= rank[ordered[i].priority],
      'order broken at ' + i + ': ' + ordered[i - 1].priority + ' before ' + ordered[i].priority
    );
  }
});

test('inside one priority the deadline leads, then the EPSS', () => {
  const byDeadline = inOrder([
    { system: 'a', cve: 'CVE-2024-2', priority: 'P2', days: 60, epss: 0.9 },
    { system: 'b', cve: 'CVE-2024-1', priority: 'P2', days: 3, epss: 0.1 },
  ]);
  assert.equal(byDeadline[0].cve, 'CVE-2024-1');
  const byEpss = inOrder([
    { system: 'a', cve: 'CVE-2024-2', priority: 'P2', days: 14, epss: 0.1 },
    { system: 'b', cve: 'CVE-2024-1', priority: 'P2', days: 14, epss: 0.9 },
  ]);
  assert.equal(byEpss[0].cve, 'CVE-2024-1');
});
