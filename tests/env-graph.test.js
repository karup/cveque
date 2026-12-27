import test from 'node:test';
import assert from 'node:assert/strict';
import {
  addSystem,
  addRepoSystem,
  changeKind,
  connect,
  dependents,
  depths,
  disconnect,
  emptyRepo,
  entry,
  emptyDrawing,
  hostOf,
  hops,
  inside,
  place,
  putInFront,
  reaches,
  removeSystem,
  rename,
  restoreSystem,
  setProducts,
  setRepoCheck,
  setRepoRef,
  setVersion,
  settle,
  usersOf,
  MAX_REPO_SYSTEMS,
} from '../site/env/graph.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import {
  buildSample,
  deepFreeze,
  loadEnvironment,
} from './fixtures/sample-environment.js';

const knowledge = makeKnowledge(loadEnvironment());

// addSystem gives a new drawing; this returns the drawing and the new id.
function add(drawing, kind) {
  const next = addSystem(drawing, kind);
  return { drawing: next, id: next.systems[next.systems.length - 1].id };
}

// A small drawing to work on: internet uses lb, lb uses postgres.
function small() {
  const net = add(emptyDrawing(), 'internet');
  const lb = add(net.drawing, 'lb');
  const pg = add(lb.drawing, 'postgres');
  let drawing = connect(pg.drawing, net.id, lb.id).drawing;
  drawing = connect(drawing, lb.id, pg.id).drawing;
  return { drawing, ids: { net: net.id, lb: lb.id, pg: pg.id } };
}

test('addSystem gives the next id and a clean system', () => {
  const { drawing, id } = add(emptyDrawing(), 'nginx');
  const system = drawing.systems[0];
  assert.equal(id, 't1');
  assert.equal(system.id, 't1');
  assert.equal(system.kind, 'nginx');
  assert.equal(system.name, 'nginx'); // the name defaults to the kind
  assert.equal(system.version, null);
  assert.deepEqual(system.uses, []);
  assert.equal(drawing.seq, 1);
});

test('connect refuses itself and loops, and gives the reason', () => {
  const { drawing, ids } = small();
  const same = connect(drawing, ids.lb, ids.lb);
  assert.equal(same.drawing, null);
  assert.equal(same.reason, 'A system cannot use itself');
  // internet already leads to lb, so lb -> internet would make a loop.
  const loop = connect(drawing, ids.lb, ids.net);
  assert.equal(loop.drawing, null);
  assert.equal(loop.reason, 'That would make a loop');
  const unknown = connect(drawing, ids.lb, 't99');
  assert.equal(unknown.drawing, null);
  assert.equal(unknown.reason, 'No such system');
  const ok = connect(drawing, ids.net, ids.pg);
  assert.ok(ok.drawing);
  assert.equal(ok.reason, null);
});

test('disconnect removes one connection and nothing else', () => {
  const { drawing, ids } = small();
  const next = disconnect(drawing, ids.net, ids.lb);
  assert.deepEqual(next.systems[0].uses, []);
  assert.deepEqual(next.systems[1].uses, [ids.pg]);
  assert.equal(drawing.systems[0].uses.length, 1); // the input is untouched
});

test('changeKind, rename and setVersion give a new drawing', () => {
  const { drawing, ids } = small();
  const kinded = changeKind(drawing, ids.lb, 'nginx');
  assert.equal(kinded.systems[1].kind, 'nginx');
  assert.equal(kinded.systems[1].name, 'lb'); // the name stays
  const named = rename(kinded, ids.lb, 'My proxy');
  assert.equal(named.systems[1].name, 'My proxy');
  const versed = setVersion(named, ids.lb, '3-alpine');
  assert.equal(versed.systems[1].version, '3-alpine');
  assert.equal(drawing.systems[1].kind, 'lb');
});

test('setVersion refuses anything that is not text or null', () => {
  const { drawing, ids } = small();
  // the library's answer is an object; putting it in as a version is the bug
  // this guard exists for, so an object, a number or a boolean is refused
  assert.throws(() => setVersion(drawing, ids.lb, { version: '1.0' }), TypeError);
  assert.throws(() => setVersion(drawing, ids.lb, 1.0), TypeError);
  assert.throws(() => setVersion(drawing, ids.lb, true), TypeError);
  // text and null are fine
  assert.equal(setVersion(drawing, ids.lb, '2.0').systems[1].version, '2.0');
  assert.equal(setVersion(drawing, ids.lb, null).systems[1].version, null);
  // and the refusal leaves the drawing as it was
  const before = JSON.stringify(drawing);
  try {
    setVersion(drawing, ids.lb, { version: '1.0' });
  } catch {
    /* refused */
  }
  assert.equal(JSON.stringify(drawing), before);
});

test('setProducts gives a new drawing and defaults to null', () => {
  const { drawing, ids } = small();
  assert.equal(drawing.systems[1].products, null); // a system starts with none
  const named = setProducts(drawing, ids.lb, ['haproxy:haproxy']);
  assert.deepEqual(named.systems[1].products, ['haproxy:haproxy']);
  assert.equal(drawing.systems[1].products, null); // the input is untouched
  const cleared = setProducts(named, ids.lb, null);
  assert.equal(cleared.systems[1].products, null);
  // an unknown system changes nothing
  assert.deepEqual(setProducts(drawing, 'nope', ['x']).systems, drawing.systems);
});

test('reaches follows the connections', () => {
  const { drawing, ids } = small();
  assert.equal(reaches(drawing, ids.net, ids.pg), true);
  assert.equal(reaches(drawing, ids.lb, ids.pg), true);
  assert.equal(reaches(drawing, ids.pg, ids.net), false);
  assert.equal(reaches(drawing, ids.lb, ids.lb), true);
});

test('usersOf gives the systems that use this one', () => {
  const { drawing, ids } = small();
  assert.deepEqual(
    usersOf(drawing, ids.lb).map((s) => s.id),
    [ids.net]
  );
  assert.deepEqual(usersOf(drawing, ids.net), []);
});

test('hostOf walks a part up to the system it runs in', () => {
  const { drawing } = buildSample();
  const ids = Object.fromEntries(drawing.systems.map((s) => [s.name, s.id]));
  assert.equal(hostOf(drawing, ids.php, knowledge), ids.wordpress);
  assert.equal(hostOf(drawing, ids.log4j, knowledge), ids.tomcat);
  assert.equal(hostOf(drawing, ids.linux, knowledge), ids.jenkins); // part on part on part
  assert.equal(hostOf(drawing, ids.wordpress, knowledge), ids.wordpress); // no part
  assert.equal(hostOf(drawing, 'nope', knowledge), null);
  // A part that only the internet uses has no host of its own.
  const net = add(emptyDrawing(), 'internet');
  const php = add(net.drawing, 'php');
  const lone = connect(php.drawing, net.id, php.id).drawing;
  assert.equal(hostOf(lone, php.id, knowledge), php.id);
});

test('dependents counts what depends on a system, neither guards nor traffic passers', () => {
  const { drawing, ids } = buildSample();
  assert.deepEqual(
    dependents(drawing, ids.postgres, knowledge).sort(),
    [ids.confluence, ids.gitlab, ids.tomcat].sort()
  );
  // nginx is only used by the load balancer, which hands traffic on.
  assert.deepEqual(dependents(drawing, ids.nginx, knowledge), []);
  // A guard that uses a system is never counted, and neither is a passer.
  const jenkins = add(emptyDrawing(), 'jenkins');
  let target = jenkins.drawing;
  const monitor = add(target, 'monitor');
  const lb = add(monitor.drawing, 'lb');
  const signin = add(lb.drawing, 'signin');
  const firewall = add(signin.drawing, 'firewall');
  target = firewall.drawing;
  target = connect(target, monitor.id, jenkins.id).drawing;
  target = connect(target, lb.id, jenkins.id).drawing;
  target = connect(target, signin.id, jenkins.id).drawing;
  target = connect(target, firewall.id, jenkins.id).drawing;
  assert.deepEqual(dependents(target, jenkins.id, knowledge), [monitor.id]);
});

test('depths and hops measure the drawing', () => {
  const net = add(emptyDrawing(), 'internet');
  const a = add(net.drawing, 'server');
  const b = add(a.drawing, 'cache');
  let drawing = connect(b.drawing, net.id, a.id).drawing;
  drawing = connect(drawing, a.id, b.id).drawing;
  const alone = add(drawing, 'laptop'); // reached by nothing
  drawing = alone.drawing;
  const step = hops(drawing);
  assert.equal(step.get(net.id), 0);
  assert.equal(step.get(a.id), 1);
  assert.equal(step.get(b.id), 2);
  assert.equal(step.get(alone.id), null); // the internet has no way in
  const deep = depths(drawing);
  // Depth counts up from what is used: the leaf sits at 1, the internet
  // that nothing uses is at 0.
  assert.equal(deep.get(b.id), 2);
  assert.equal(deep.get(a.id), 1);
  assert.equal(deep.get(net.id), 0);
  // A system nothing reaches, that uses something but is used by nothing,
  // sits one step below what it uses.
  const extra = add(drawing, 'server');
  drawing = connect(extra.drawing, extra.id, b.id).drawing;
  const after = depths(drawing);
  assert.equal(after.get(extra.id), Math.max(1, after.get(b.id) - 1));
});

test('entry and inside sort the systems as the prototype does', () => {
  const { drawing, ids } = buildSample();
  const byId = new Map(drawing.systems.map((s) => [s.id, s]));
  assert.equal(entry(byId.get(ids.internet), knowledge), true);
  assert.equal(entry(byId.get(ids.lb), knowledge), true); // hands traffic on
  assert.equal(entry(byId.get(ids.nginx), knowledge), true);
  assert.equal(entry(byId.get(ids.jenkins), knowledge), false);
  assert.equal(inside(byId.get(ids.jenkins), knowledge), true); // made for staff
  assert.equal(inside(byId.get(ids.gitlab), knowledge), true);
  assert.equal(inside(byId.get(ids.nginx), knowledge), false); // answers web
  assert.equal(inside(byId.get(ids.postgres), knowledge), true);
  assert.equal(inside(byId.get(ids.internet), knowledge), false);
});

test('putInFront stands a guard between what used the targets and them', () => {
  const { drawing, ids } = small();
  const guard = add(drawing, 'waf');
  const fronted = putInFront(guard.drawing, guard.id, [ids.lb]);
  const byId = new Map(fronted.systems.map((s) => [s.id, s]));
  assert.deepEqual(byId.get(ids.net).uses, [guard.id]); // internet now uses the guard
  assert.deepEqual(byId.get(ids.lb).uses, [ids.pg]); // lb unchanged
  assert.deepEqual(byId.get(guard.id).uses, [ids.lb]);
  assert.deepEqual(drawing.systems[0].uses, [ids.lb]); // the input is untouched
  // A system never stands in front of itself.
  const self = putInFront(fronted, guard.id, [guard.id, ids.lb]);
  assert.deepEqual(
    new Map(self.systems.map((s) => [s.id, s])).get(guard.id).uses,
    [ids.lb]
  );
  // A guard that is not in the drawing changes nothing.
  const ghost = putInFront(fronted, 't99', [ids.lb]);
  assert.deepEqual(
    new Map(ghost.systems.map((s) => [s.id, s])).get(ids.net).uses,
    [guard.id]
  );
});

test('putInFront with a filter rewires only what the filter lets through', () => {
  const { drawing } = buildSample();
  const ids = Object.fromEntries(drawing.systems.map((s) => [s.name, s.id]));
  const guard = add(drawing, 'waf');
  const fronted = putInFront(guard.drawing, guard.id, [ids.lb, ids.postgres], {
    filter: (s) => s.id === ids.internet,
  });
  const byId = new Map(fronted.systems.map((s) => [s.id, s]));
  const internetUses = byId.get(ids.internet).uses;
  assert.ok(internetUses.includes(guard.id)); // lb and postgres moved to the guard
  assert.ok(!internetUses.includes(ids.lb));
  assert.ok(!internetUses.includes(ids.postgres));
  assert.ok(internetUses.includes(ids.confluence)); // the rest stayed
  assert.ok(internetUses.includes(ids.jenkins));
  assert.ok(byId.get(ids.tomcat).uses.includes(ids.postgres)); // tomcat kept postgres
  assert.deepEqual(byId.get(guard.id).uses.sort(), [ids.lb, ids.postgres].sort());
});

test('removeSystem closes a guard up again where it stood', () => {
  const { drawing: sample, ids: sampleIds } = buildSample();
  const guard = add(sample, 'waf');
  const fronted = putInFront(guard.drawing, guard.id, [sampleIds.lb]);
  const back = removeSystem(fronted, guard.id, knowledge);
  // Exactly the drawing from before, apart from the sequence number.
  assert.deepEqual(back.systems, sample.systems);
  assert.notEqual(back.seq, sample.seq);
  // A system that is no guard is only removed.
  const plain = removeSystem(fronted, sampleIds.nginx, knowledge);
  assert.ok(!plain.systems.some((s) => s.id === sampleIds.nginx));
  assert.ok(!plain.systems.some((s) => s.uses.includes(sampleIds.nginx)));
});

test('settle puts a wide guard in front of what the internet uses', () => {
  const { drawing, ids } = buildSample();
  const before = new Map(drawing.systems.map((s) => [s.id, s]));
  const guard = add(drawing, 'firewall');
  const settled = settle(guard.drawing, guard.id, knowledge);
  const byId = new Map(settled.systems.map((s) => [s.id, s]));
  assert.deepEqual(byId.get(ids.internet).uses, [guard.id]);
  assert.deepEqual(
    byId.get(guard.id).uses.sort(),
    [ids.lb, ids.confluence, ids.jenkins, ids.postgres].sort()
  );
  // Nothing behind the guard changed.
  assert.deepEqual(byId.get(ids.lb).uses, before.get(ids.lb).uses);
  assert.deepEqual(byId.get(ids.postgres).uses, before.get(ids.postgres).uses);
});

test('settle puts a narrow guard in front of what staff use', () => {
  const { drawing, ids } = buildSample();
  const guard = add(drawing, 'signin');
  const settled = settle(guard.drawing, guard.id, knowledge);
  const byId = new Map(settled.systems.map((s) => [s.id, s]));
  // The internet and the load balancer are entry points: their connections
  // to the systems staff use now point at the sign-in.
  assert.ok(!byId.get(ids.internet).uses.includes(ids.jenkins));
  assert.ok(byId.get(ids.internet).uses.includes(guard.id));
  assert.ok(byId.get(guard.id).uses.includes(ids.jenkins));
  // A part is not something staff use directly, and the guard does not move it.
  assert.ok(!byId.get(guard.id).uses.includes(ids.php));
});

test('settle gives a guard with nothing to protect a place from the internet', () => {
  const net = add(emptyDrawing(), 'internet'); // the internet uses nothing yet
  const guard = add(net.drawing, 'signin');
  const settled = settle(guard.drawing, guard.id, knowledge);
  const byId = new Map(settled.systems.map((s) => [s.id, s]));
  assert.deepEqual(byId.get(net.id).uses, [guard.id]);
});

test('settle puts a Linux under the containers and servers that miss one', () => {
  const docker = add(emptyDrawing(), 'docker');
  const server = add(docker.drawing, 'server');
  const other = add(server.drawing, 'server');
  const old = add(other.drawing, 'linux'); // this one already runs a Linux
  let drawing = connect(old.drawing, other.id, old.id).drawing;
  const linux = add(drawing, 'linux');
  drawing = linux.drawing;
  const settled = settle(drawing, linux.id, knowledge);
  const byId = new Map(settled.systems.map((s) => [s.id, s]));
  assert.ok(byId.get(docker.id).uses.includes(linux.id));
  assert.ok(byId.get(server.id).uses.includes(linux.id));
  assert.ok(!byId.get(other.id).uses.includes(linux.id)); // it has a Linux already
});

test('settle puts a backup behind every system that holds data', () => {
  const { drawing, ids } = buildSample();
  const backup = add(drawing, 'backup');
  const settled = settle(backup.drawing, backup.id, knowledge);
  const byId = new Map(settled.systems.map((s) => [s.id, s]));
  assert.ok(byId.get(ids.postgres).uses.includes(backup.id));
  assert.ok(byId.get(ids.mysql).uses.includes(backup.id));
  assert.ok(!byId.get(ids.nginx).uses.includes(backup.id)); // holds no data
  assert.ok(!byId.get(ids.linux).uses.includes(backup.id));
});

test('settle leaves everything else where it is', () => {
  const { drawing } = buildSample();
  const mesh = add(drawing, 'mesh'); // no in_front, no Linux, no backup
  const settled = settle(mesh.drawing, mesh.id, knowledge);
  assert.deepEqual(settled.systems.map((s) => s.id), mesh.drawing.systems.map((s) => s.id));
  assert.ok(!settled.systems.some((s) => s.uses.includes(mesh.id)));
  // A guard without an internet has nowhere to stand.
  const staff = add(emptyDrawing(), 'jenkins');
  const guard = add(staff.drawing, 'signin');
  const stayed = settle(guard.drawing, guard.id, knowledge);
  assert.deepEqual(stayed.systems, guard.drawing.systems);
  assert.ok(!stayed.systems.some((s) => s.uses.includes(guard.id)));
});

test('no function changes the drawing it gets', () => {
  const { drawing } = buildSample();
  const frozen = deepFreeze(drawing);
  const guard = addSystem(frozen, 'waf');
  const guardId = guard.systems[guard.systems.length - 1].id;
  putInFront(guard, guardId, [frozen.systems[1].id]);
  removeSystem(guard, frozen.systems[1].id, knowledge);
  settle(guard, guardId, knowledge);
  connect(guard, frozen.systems[0].id, guardId);
  disconnect(guard, frozen.systems[0].id, frozen.systems[1].id);
  depths(frozen);
  hops(frozen);
  dependents(frozen, frozen.systems[8].id, knowledge);
  usersOf(frozen, frozen.systems[8].id);
  reaches(frozen, frozen.systems[0].id, frozen.systems[8].id);
  hostOf(frozen, frozen.systems[9].id, knowledge);
  assert.deepEqual(frozen.systems, drawing.systems); // nothing moved
});

// --- restoreSystem: the Undo of a hide after a change in between ------------

// A drawing of internet, G, T and U: U uses G, G uses T.
function guardDrawing() {
  let d = emptyDrawing();
  d = addSystem(d, 'internet', { name: 'Internet' });
  d = addSystem(d, 'gw', { name: 'G' });
  d = addSystem(d, 'box', { name: 'T' });
  d = addSystem(d, 'box', { name: 'U' });
  d = connect(d, 't4', 't2').drawing;
  d = connect(d, 't2', 't3').drawing;
  return d;
}

test('restoreSystem: nothing when the id stands already', () => {
  const d = guardDrawing();
  const g = d.systems[1];
  assert.equal(restoreSystem(d, g, emptyDrawing()), d); // the same drawing, untouched
  assert.equal(restoreSystem(d, null, emptyDrawing()), d);
});

test('restoreSystem: the system comes back with its links in both directions', () => {
  const before = guardDrawing();
  const g = before.systems[1];
  const gone = removeSystem(before, g.id, null);
  assert.equal(usersOf(gone, before.systems[3].id).length, 0); // U lost the link
  const back = restoreSystem(gone, g, before);
  assert.deepEqual(back, before); // the same order, the same links, the same seq
});

test('restoreSystem: the connections the removal closed up are taken out again', () => {
  const guards = { get: () => ({ inFront: true }) };
  const before = guardDrawing();
  const g = before.systems[1];
  const gone = removeSystem(before, g.id, guards);
  // the guard was closed up: U now uses T directly
  assert.deepEqual(gone.systems[2].uses, [g.uses[0]]);
  const back = restoreSystem(gone, g, before);
  // the closed-up link to T is gone and the link to G is back
  assert.deepEqual(back.systems.find((s) => s.id === gone.systems[2].id).uses, [g.id]);
});

test('restoreSystem: links only to the systems that still stand', () => {
  let d = emptyDrawing();
  d = addSystem(d, 'internet', { name: 'Internet' });
  d = addSystem(d, 'gw', { name: 'G' });
  d = addSystem(d, 'box', { name: 'T' });
  d = addSystem(d, 'box', { name: 'X' });
  const g = d.systems[1];
  const t = d.systems[2];
  const x = d.systems[3];
  d = { systems: d.systems.map((s) => (s.id === g.id ? { ...s, uses: [t.id, x.id] } : s)), seq: d.seq };
  const before = d;
  const goneDrawing = removeSystem(before, g.id, null);
  const gone = removeSystem(goneDrawing, x.id, null);
  const gBack = before.systems.find((s) => s.id === g.id);
  const back = restoreSystem(gone, gBack, before);
  // the link to X is gone with X, the one to T stands
  assert.deepEqual(back.systems.find((s) => s.id === g.id).uses, [t.id]);
});

test('restoreSystem: a connection that would make a loop is left out', () => {
  let d = emptyDrawing();
  d = addSystem(d, 'internet', { name: 'Internet' });
  d = addSystem(d, 'gw', { name: 'G' });
  d = addSystem(d, 'box', { name: 'U' });
  const g = d.systems[1];
  const u = d.systems[2];
  // a loop by hand: G uses U and U uses G, so the removal and the restoring
  // must not build one back
  d = { systems: d.systems.map((s) => (s.id === g.id ? { ...s, uses: [u.id] } : s)), seq: d.seq };
  const before = d;
  const gone = removeSystem(before, g.id, null);
  const back = restoreSystem(gone, before.systems.find((s) => s.id === g.id), before);
  assert.equal(usersOf(back, g.id).length, 0); // U stays unlinked: that would loop
  assert.equal(reaches(back, u.id, g.id), false);
});

test('restoreSystem: later changes stay, the version and the place come back', () => {
  let d = guardDrawing();
  d = setVersion(d, d.systems[1].id, '1.2');
  const before = d;
  const g = before.systems[1];
  const gone = removeSystem(d, g.id, null);
  let later = addSystem(gone, 'box', { name: 'New' }); // a later add
  later = rename(later, gone.systems[2].id, 'Renamed'); // a later rename
  const back = restoreSystem(later, g, before);
  const gBack = back.systems.find((s) => s.id === g.id);
  assert.equal(gBack.version, '1.2'); // the version comes back
  assert.equal(back.systems[1].id, g.id); // and its place in the list
  assert.ok(back.systems.some((s) => s.name === 'New')); // the later add stays
  assert.equal(back.systems.find((s) => s.name === 'Renamed').id, gone.systems[2].id);
  assert.equal(usersOf(back, g.id).length, 1); // the link back
});

// --- the repo systems ------------------------------------------------------

test('addRepoSystem adds a webapp system whose repo is not checked yet', () => {
  const net = add(emptyDrawing(), 'internet');
  const added = addRepoSystem(net.drawing, { owner: 'pallets', name: 'flask', ref: null });
  assert.ok(added);
  const system = added.systems[added.systems.length - 1];
  assert.equal(system.id, 't2');
  assert.equal(system.kind, 'webapp'); // the ordinary default kind
  assert.equal(system.name, 'flask');
  assert.equal(system.version, null);
  assert.equal(system.products, null);
  assert.deepEqual(system.uses, []);
  assert.deepEqual(system.repo, {
    owner: 'pallets',
    name: 'flask',
    ref: null,
    checked: null,
    status: null,
    notes: [],
    limitUntil: null,
    packages: 0,
    noVersion: 0,
    without: 0,
    harmful: [],
    step: null,
    cves: [],
    more: 0,
  });
  // the internet has no repo key, as every system without one
  assert.equal('repo' in net.drawing.systems[0], false);
  // the drawing it got is not changed
  assert.equal(net.drawing.systems.length, 1);
});

test('addRepoSystem refuses the same repo with the same ref', () => {
  // the same repo with the same ref: null, owner and name aside case
  const d = addRepoSystem(emptyDrawing(), { owner: 'x', name: 'y', ref: 'v1' });
  assert.ok(d);
  assert.equal(addRepoSystem(d, { owner: 'X', name: 'Y', ref: 'v1' }), null);
  // the same repo with another ref is a different repo
  assert.ok(addRepoSystem(d, { owner: 'x', name: 'y', ref: 'v2' }));
  assert.ok(addRepoSystem(d, { owner: 'x', name: 'y', ref: null }));
});

test('addRepoSystem refuses the 31st', () => {
  let d = emptyDrawing();
  for (let i = 0; i < MAX_REPO_SYSTEMS; i += 1) {
    const added = addRepoSystem(d, { owner: 'o' + i, name: 'repo', ref: null });
    assert.ok(added, 'repo ' + i);
    d = added;
  }
  // the 31st: null, and the drawing stands
  assert.equal(addRepoSystem(d, { owner: 'one-too-many', name: 'repo', ref: null }), null);
  assert.equal(d.systems.filter((s) => s.repo).length, MAX_REPO_SYSTEMS);
});

test('addRepoSystem refuses what is not an address', () => {
  const d = emptyDrawing();
  assert.equal(addRepoSystem(d, null), null);
  assert.equal(addRepoSystem(d, {}), null);
  assert.equal(addRepoSystem(d, { owner: 'o', name: null, ref: null }), null);
  assert.equal(addRepoSystem(d, { owner: 'o', name: 'n', ref: 7 }), null);
});

test('setRepoRef empties the result of the old check', () => {
  let d = addRepoSystem(emptyDrawing(), { owner: 'o', name: 'n', ref: null });
  const id = d.systems[d.systems.length - 1].id;
  const checked = {
    ...emptyRepo('o', 'n', null),
    checked: '2026-12-26T10:00:00.000Z',
    status: 'ok',
    notes: ['a note'],
    packages: 3,
    noVersion: 1,
    without: 2,
    harmful: [{ name: 'virus', version: '1.0.0' }],
    step: { name: 'left-pad', version: '1.0.0', to: '2.0.0', clears: 3 },
    cves: [['CVE-2021-44228', 'left-pad', '1.0.0', '2.0.0']],
    more: 0,
  };
  d = setRepoCheck(d, id, checked);
  const next = setRepoRef(d, id, 'v2');
  const system = next.systems.find((s) => s.id === id);
  assert.equal(system.repo.ref, 'v2');
  // no CVE of the old version may stay
  assert.deepEqual(system.repo.cves, []);
  assert.equal(system.repo.checked, null);
  assert.equal(system.repo.status, null);
  assert.deepEqual(system.repo.notes, []);
  assert.equal(system.repo.packages, 0);
  assert.deepEqual(system.repo.harmful, []);
  assert.equal(system.repo.step, null);
  // the address stays, and the old drawing is not changed
  assert.equal(system.repo.owner, 'o');
  assert.equal(system.repo.name, 'n');
  assert.equal(d.systems.find((s) => s.id === id).repo.cves.length, 1);
  // the same ref changes nothing, so the result stays
  assert.equal(setRepoRef(next, id, 'v2'), next);
  // a ref that is not text or null is refused, as setVersion does
  assert.throws(() => setRepoRef(next, id, 7), TypeError);
  // a system without a repo is left as it is
  const plain = addSystem(emptyDrawing(), 'nginx');
  assert.equal(setRepoRef(plain, plain.systems[0].id, 'v1'), plain);
});

test('setRepoCheck puts a result in and copies its lists', () => {
  let d = addRepoSystem(emptyDrawing(), { owner: 'o', name: 'n', ref: null });
  const id = d.systems[d.systems.length - 1].id;
  const check = {
    ...emptyRepo('o', 'n', null),
    checked: '2026-12-26T10:00:00.000Z',
    status: 'ok',
    notes: ['a note'],
    cves: [['CVE-2021-44228', 'left-pad', '1.0.0', '2.0.0']],
  };
  const next = setRepoCheck(d, id, check);
  const system = next.systems.find((s) => s.id === id);
  assert.equal(system.repo.status, 'ok');
  assert.deepEqual(system.repo.cves, check.cves);
  // the lists are copies: changing the caller's array changes nothing there
  check.cves.push(['CVE-2020-1', 'x', '1', null]);
  check.notes.push('another');
  assert.equal(system.repo.cves.length, 1);
  assert.deepEqual(system.repo.notes, ['a note']);
  // a system without a repo is left as it is
  const plain = addSystem(emptyDrawing(), 'nginx');
  assert.equal(setRepoCheck(plain, plain.systems[0].id, check), plain);
});

test('restoreSystem brings a repo system back with its check', () => {
  // internet uses the repo system
  const net = add(emptyDrawing(), 'internet');
  const added = addRepoSystem(net.drawing, { owner: 'o', name: 'n', ref: null });
  const id = added.systems[added.systems.length - 1].id;
  const before = connect(added, net.id, id).drawing;
  const gone = removeSystem(before, id, null);
  const back = restoreSystem(gone, before.systems.find((s) => s.id === id), before);
  const system = back.systems.find((s) => s.id === id);
  assert.ok(system, 'the system comes back');
  assert.equal(system.kind, 'webapp');
  assert.deepEqual(system.repo, before.systems.find((s) => s.id === id).repo);
  // the link back comes: the internet uses it again, and the system itself
  // uses nothing
  assert.deepEqual(usersOf(back, id).map((s) => s.id), [net.drawing.systems[0].id]);
  assert.deepEqual(system.uses, []);
});

test('a system put on nothing in particular stands on the internet, whatever it is', () => {
  for (const kind of ['webapp', 'runtime', 'database', 'windows', 'linux', 'firewall', 'backup']) {
    const start = add(emptyDrawing(), 'internet');
    const one = add(start.drawing, kind);
    const placed = place(one.drawing, one.id, knowledge);
    assert.deepEqual(usersOf(placed, one.id).map((s) => s.kind), ['internet'], kind);
  }
});

test('place keeps what settle decides: a guard in front, a backup behind the data', () => {
  const { drawing, ids } = buildSample();
  for (const kind of ['firewall', 'signin', 'backup']) {
    const one = add(drawing, kind);
    assert.deepEqual(
      place(one.drawing, one.id, knowledge),
      settle(one.drawing, one.id, knowledge),
      kind + ' has its place already'
    );
  }
  assert.ok(ids.postgres);
});
