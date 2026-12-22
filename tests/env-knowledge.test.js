import test from 'node:test';
import assert from 'node:assert/strict';
import { makeKnowledge } from '../site/env/knowledge.js';
import { loadEnvironment, deepFreeze } from './fixtures/sample-environment.js';

const knowledge = makeKnowledge(loadEnvironment());

test('role maps a product to its role and a role to itself', () => {
  assert.equal(knowledge.role('nginx'), 'webserver');
  assert.equal(knowledge.role('wordpress'), 'webapp');
  assert.equal(knowledge.role('webapp'), 'webapp');
  assert.equal(knowledge.role('box'), 'box'); // unknown kinds never throw
});

test('get gives the entry with traits, stops and the impact of its value', () => {
  const firewall = knowledge.get('firewall');
  assert.equal(firewall.name, 'Firewall');
  assert.equal(firewall.inFront, true);
  assert.equal(firewall.passesTraffic, true);
  assert.equal(firewall.stops.web, false); // target_answers_web false
  assert.equal(firewall.impact, 2); // value high
  const vault = knowledge.get('vault');
  assert.equal(vault.impact, 3); // very high
  const monitor = knowledge.get('monitor');
  assert.equal(monitor.impact, 0); // low
  assert.equal(monitor.adminOnly, true);
});

test('a product inherits the value, the stops and the traits of its role', () => {
  const fortinet = knowledge.get('fortinet');
  assert.equal(fortinet.role, 'firewall');
  assert.equal(fortinet.impact, 2); // the value of the firewall role
  assert.equal(fortinet.stops.web, false); // the stops of the firewall role
  assert.equal(fortinet.inFront, true);
  assert.equal(fortinet.passesTraffic, true);
  const cloudflare = knowledge.get('cloudflare');
  assert.equal(cloudflare.role, 'waf');
  assert.equal(cloudflare.patchedByProvider, true); // its own trait
  assert.equal(cloudflare.inFront, true); // and the trait of the waf role
  const php = knowledge.get('php');
  assert.equal(php.role, 'runtime');
  assert.equal(php.partOfHost, true);
});

test('get gives null for a kind the page does not know', () => {
  assert.equal(knowledge.get('box'), null);
  assert.equal(knowledge.get(''), null);
  assert.equal(knowledge.get(undefined), null);
});

test('kinds lists every role and product', () => {
  const all = knowledge.kinds();
  assert.ok(all.includes('firewall'));
  assert.ok(all.includes('fortinet'));
  assert.ok(all.includes('internet'));
  assert.ok(all.includes('echo'));
});

test('find searches name, id, alias and role', () => {
  const byName = knowledge.find('web filter');
  assert.ok(byName.some((entry) => entry.id === 'waf'));
  const byAlias = knowledge.find('iam');
  assert.ok(byAlias.some((entry) => entry.id === 'signin'));
  const byRole = knowledge.find('database');
  assert.ok(byRole.some((entry) => entry.id === 'postgres'));
  const byId = knowledge.find('haproxy');
  assert.ok(byId.some((entry) => entry.id === 'haproxy'));
  assert.deepEqual(knowledge.find(''), []);
  assert.deepEqual(knowledge.find('nothing here matches'), []);
});

test('deadline looks the days up in the table of the environment', () => {
  // The rows of CISA BOD 26-04, table 1.
  assert.deepEqual(
    knowledge.deadline({ exposed: true, kev: true, automatable: true, impact: 'total' }),
    { days: 3, triage: true }
  );
  assert.deepEqual(
    knowledge.deadline({ exposed: false, kev: false, automatable: false, impact: 'total' }),
    { days: null, triage: false }
  );
  assert.deepEqual(
    knowledge.deadline({ exposed: true, kev: false, automatable: false, impact: 'partial' }),
    { days: 60, triage: false }
  );
  // Never "at the next upgrade" for a question the table does not know.
  assert.throws(() => knowledge.deadline({ exposed: 'nonsense', kev: true, automatable: true, impact: 'total' }));
});

test('kindOfImage finds the product and the distribution of an image', () => {
  assert.equal(knowledge.kindOfImage('nginx:1.25-alpine').product, 'nginx');
  assert.equal(knowledge.kindOfImage('nginx:1.25-alpine').distribution, 'alpine');
  assert.equal(knowledge.kindOfImage('haproxy:3-alpine').product, 'haproxy');
  assert.equal(knowledge.kindOfImage('haproxy:3-alpine').distribution, 'alpine');
  assert.equal(knowledge.kindOfImage('bitnami/postgresql:16').product, 'postgres');
  assert.equal(knowledge.kindOfImage('localhost:5000/redis:7').product, 'redis');
  assert.equal(knowledge.kindOfImage('postgres@sha256:abc').product, 'postgres');
  assert.equal(knowledge.kindOfImage('ealen/echo-server').product, null); // echo never runs as a container
  assert.equal(knowledge.kindOfImage('mystery:1').product, null);
  assert.equal(knowledge.kindOfImage('').product, null);
  assert.equal(knowledge.kindOfImage('xnginxin').product, null); // a name that grows out of a word
});

test('the knowledge survives a frozen environment and changes nothing in it', () => {
  const environment = deepFreeze(loadEnvironment());
  const second = makeKnowledge(environment);
  assert.equal(second.role('nginx'), 'webserver');
  assert.equal(
    second.deadline({ exposed: true, kev: true, automatable: true, impact: 'total' }).days,
    3
  );
  assert.equal(second.kindOfImage('nginx:1.25-alpine').product, 'nginx');
});
test('the versions of an entity or a product reach the page, with their example', () => {
  const environment = structuredClone(loadEnvironment());
  environment.entities[0].versions = { example: '6.8' };
  environment.products[0].versions = { example: '1.27.4' };
  const k = makeKnowledge(environment);
  assert.equal(k.get(environment.entities[0].id).versions.example, '6.8');
  assert.equal(k.get(environment.products[0].id).versions.example, '1.27.4');
});

test('a deadline table with a missing or odd row is refused', () => {
  const missing = structuredClone(loadEnvironment());
  missing.decision.rows.pop();
  assert.throws(() => makeKnowledge(missing), /not complete/);
  const odd = structuredClone(loadEnvironment());
  delete odd.decision.rows[0].days;
  assert.throws(() => makeKnowledge(odd), /not complete/);
  assert.throws(() => knowledge.deadline({ exposed: true, kev: true, automatable: true, impact: 'odd' }));
});
