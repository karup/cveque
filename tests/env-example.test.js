// The example company of the environment page: it must load without notes
// and every kind it uses must be known by the knowledge, so the page never
// shows an unknown system for it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { fromFile } from '../site/env/files.js';
import { makeKnowledge } from '../site/env/knowledge.js';

const environment = JSON.parse(
  readFileSync(new URL('../mock/environment.json', import.meta.url), 'utf8')
);
const text = readFileSync(new URL('../site/env-page/example.json', import.meta.url), 'utf8');

test('the example loads without notes', () => {
  const { drawing, notes } = fromFile(text);
  assert.deepEqual(notes, []);
  assert.equal(drawing.systems.length, 15);
});

test('every kind of the example is known', () => {
  const knowledge = makeKnowledge(environment);
  const { drawing } = fromFile(text);
  for (const system of drawing.systems) {
    assert.ok(knowledge.get(system.kind), 'unknown kind: ' + system.kind);
  }
});

test('the example is the company the task describes', () => {
  const { drawing } = fromFile(text);
  const byKind = new Map(drawing.systems.map((s) => [s.kind, s]));
  const usesOf = (kind) => {
    const system = byKind.get(kind);
    return system.uses.map((id) => drawing.systems.find((s) => s.id === id).kind);
  };
  assert.deepEqual(usesOf('internet'), ['haproxy', 'confluence', 'jenkins']);
  assert.deepEqual(usesOf('haproxy'), ['nginx']);
  assert.deepEqual(usesOf('nginx'), ['wordpress', 'tomcat', 'gitlab']);
  assert.deepEqual(usesOf('wordpress'), ['php', 'mysql']);
  assert.deepEqual(usesOf('tomcat'), ['log4j', 'postgres', 'redis']);
  assert.deepEqual(usesOf('gitlab'), ['postgres', 'redis']);
  assert.deepEqual(usesOf('confluence'), ['postgres']);
  assert.deepEqual(usesOf('jenkins'), ['docker']);
  assert.deepEqual(usesOf('docker'), ['linux']);
  assert.equal(byKind.get('haproxy').version, '2.8.3');
  assert.equal(byKind.get('confluence').version, '8.5.3');
  assert.equal(byKind.get('jenkins').version, '2.426.2');
  assert.equal(byKind.get('nginx').version, '1.25.3');
  assert.equal(byKind.get('wordpress').version, '6.4.1');
  assert.equal(byKind.get('tomcat').version, '9.0.80');
  assert.equal(byKind.get('gitlab').version, '16.5.0');
  assert.equal(byKind.get('php').version, '8.1.20');
  assert.equal(byKind.get('mysql').version, '8.0.34');
  assert.equal(byKind.get('log4j').version, '2.14.1');
  assert.equal(byKind.get('postgres').version, '15.3');
  assert.equal(byKind.get('redis').version, '7.0.11');
  assert.equal(byKind.get('docker').version, '24.0.5');
  assert.equal(byKind.get('linux').version, null, 'Linux has no version on purpose');
  // no guard on purpose: no firewall, WAF, sign-in, VPN or backup is added;
  // HAProxy stays as the entry proxy the task names
  const guards = ['firewall', 'waf', 'signin', 'vpn', 'backup'];
  for (const system of drawing.systems) {
    assert.ok(!guards.includes(system.kind), 'no guard on purpose: ' + system.kind);
  }
});