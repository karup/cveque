import test from 'node:test';
import assert from 'node:assert/strict';
import { influence, judge, whatWouldHelp } from '../site/env/brain.js';
import {
  addSystem,
  connect,
  emptyDrawing,
  settle,
} from '../site/env/graph.js';
import { fromFile, readCompose, toFile } from '../site/env/files.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import {
  buildSample,
  deepFreeze,
  loadEnvironment,
  makeFinding,
} from './fixtures/sample-environment.js';

test('200 systems and 5,000 findings judge in under 200 ms', () => {
  const knowledge = makeKnowledge(loadEnvironment());
  // A long chain, as a big drawing can be: the internet and 199 systems.
  const net = addSystem(emptyDrawing(), 'internet');
  let drawing = net;
  let last = net.systems[0].id;
  for (let i = 0; i < 199; i += 1) {
    const added = addSystem(drawing, 'cache');
    const id = added.systems[added.systems.length - 1].id;
    drawing = connect(added, last, id).drawing;
    last = id;
  }
  assert.equal(drawing.systems.length, 200);
  const findings = [];
  for (let i = 0; i < 5000; i += 1) {
    const system = drawing.systems[1 + (i % 199)];
    findings.push(
      makeFinding(system.id, {
        cve: 'CVE-2024-' + String(1000 + i),
        epss: (i % 10) / 10,
        sighted: i % 3 === 0 ? true : null,
        automatable: i % 2 === 0 ? true : null,
        impact: i % 4 === 0 ? 'partial' : null,
        network: i % 5 === 0 ? false : null,
        account: i % 7 === 0 ? 'low' : null,
        weakness: i % 11 === 0 ? 'CWE-89' : null,
        kev: i % 13 === 0,
      })
    );
  }
  const start = process.hrtime.bigint();
  const results = judge(drawing, findings, knowledge);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(results.length, 5000);
  assert.ok(results.every((row) => 'days' in row && 'exposed' in row), 'every finding has a deadline');
  assert.ok(ms < 200, `judging took ${ms.toFixed(1)} ms`);
});

// A drawing in layers: the internet, then layers of three systems where
// every system uses all of the next layer. Part 0.1 of the review: every
// system must be visited once, not once per path to it.
function layered(perLayer, layers, kind = 'laptop') {
  let drawing = emptyDrawing();
  const net = addSystem(drawing, 'internet');
  drawing = net;
  let previous = [net.systems[0].id];
  for (let layer = 0; layer < layers; layer += 1) {
    const made = [];
    for (let i = 0; i < perLayer; i += 1) {
      const added = addSystem(drawing, kind);
      drawing = added;
      made.push(added.systems[added.systems.length - 1].id);
    }
    for (const from of previous) {
      for (const to of made) {
        const linked = connect(drawing, from, to);
        if (linked.drawing) drawing = linked.drawing;
      }
    }
    previous = made;
  }
  return drawing;
}

test('layers of three judge fast: every system is visited once', () => {
  const knowledge = makeKnowledge(loadEnvironment());
  const drawing = layered(3, 14); // the internet and 42 systems
  assert.equal(drawing.systems.length, 43);
  const findings = [];
  for (let i = 0; i < 5000; i += 1) {
    const system = drawing.systems[1 + (i % 42)];
    findings.push(makeFinding(system.id, { cve: 'CVE-2024-' + String(1000 + i) }));
  }
  const start = process.hrtime.bigint();
  const results = judge(drawing, findings, knowledge);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(results.length, 5000);
  assert.ok(ms < 200, `judging took ${ms.toFixed(1)} ms`);
});

test('200 systems in layers of three judge in under 200 ms', () => {
  const knowledge = makeKnowledge(loadEnvironment());
  const drawing = layered(3, 67); // the internet and 201 systems
  assert.ok(drawing.systems.length >= 200);
  const findings = [];
  for (let i = 0; i < 5000; i += 1) {
    const system = drawing.systems[1 + (i % (drawing.systems.length - 1))];
    findings.push(makeFinding(system.id, { cve: 'CVE-2024-' + String(1000 + i) }));
  }
  const start = process.hrtime.bigint();
  const results = judge(drawing, findings, knowledge);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(results.length, 5000);
  assert.ok(ms < 200, `judging took ${ms.toFixed(1)} ms`);
});

test('200 systems in layers of four different guards judge in under 200 ms', () => {
  const knowledge = makeKnowledge(loadEnvironment());
  // The internet, then four different guards, each using all of the first
  // layer; then layers of three.
  let drawing = emptyDrawing();
  const net = addSystem(drawing, 'internet');
  drawing = net;
  let previous = [];
  for (const kind of ['firewall', 'waf', 'signin', 'vpn']) {
    const added = addSystem(drawing, kind);
    drawing = added;
    previous.push(added.systems[added.systems.length - 1].id);
  }
  while (drawing.systems.length < 200) {
    const layer = [];
    for (let i = 0; i < 3; i += 1) {
      const added = addSystem(drawing, 'laptop');
      drawing = added;
      layer.push(added.systems[added.systems.length - 1].id);
    }
    for (const from of previous) {
      for (const to of layer) {
        const linked = connect(drawing, from, to);
        if (linked.drawing) drawing = linked.drawing;
      }
    }
    previous = layer;
  }
  assert.ok(drawing.systems.length >= 200);
  const findings = [];
  for (let i = 0; i < 5000; i += 1) {
    const system = drawing.systems[1 + (i % (drawing.systems.length - 1))];
    findings.push(
      makeFinding(system.id, {
        cve: 'CVE-2024-' + String(1000 + i),
        weakness: i % 5 === 0 ? 'CWE-89' : null,
        kev: i % 7 === 0,
      })
    );
  }
  const start = process.hrtime.bigint();
  const results = judge(drawing, findings, knowledge);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(results.length, 5000);
  assert.ok(ms < 200, `judging took ${ms.toFixed(1)} ms`);
});

test('same input, same output, and nothing changes its input', () => {
  const environment = deepFreeze(loadEnvironment());
  const knowledge = makeKnowledge(environment);
  const { drawing } = buildSample();
  const frozen = deepFreeze(drawing);
  const byName = new Map(frozen.systems.map((s) => [s.name, s.id]));
  const findings = deepFreeze([
    makeFinding(byName.get('postgres'), { kev: true }),
    makeFinding(byName.get('tomcat'), { sighted: true, epss: 0.5 }),
    { system: byName.get('nginx'), cve: 'CVE-2024-9999' }, // unknown facts
  ]);
  const first = judge(frozen, findings, knowledge);
  const second = judge(frozen, findings, knowledge);
  assert.deepEqual(first, second); // the same answer every time
  // The frozen inputs throw if anything tries to change them, and they are
  // still whole afterwards.
  assert.equal(frozen.systems.length, 15);
  assert.equal(findings.length, 3);

  // The other functions too: they read and give new values, they never write.
  const withGuard = addSystem(frozen, 'firewall');
  const guardId = withGuard.systems[withGuard.systems.length - 1].id;
  const settled = settle(withGuard, guardId, knowledge);
  const help = influence(settled, guardId, findings, knowledge);
  assert.equal(typeof help.later, 'number');
  assert.equal(typeof help.sooner, 'number');
  assert.equal(typeof help.moved, 'number');
  assert.ok(Array.isArray(whatWouldHelp(frozen, byName.get('postgres'), findings, knowledge)));
  const composed = readCompose('services:\n  web:\n    image: nginx:1.25\n', knowledge);
  assert.ok(composed.drawing.systems.length > 0);
  const back = fromFile(toFile(frozen));
  assert.deepEqual(back.drawing.systems, frozen.systems);
  assert.deepEqual(back.drawing.seq, frozen.seq);
});