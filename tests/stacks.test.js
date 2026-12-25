// The common stacks of task 71 (site/env/stacks.js): the table holds ids the
// environment data knows, the one function resolves them against the
// knowledge and offers the stacks a text matches, and the split of a typed
// list of products (site/logic.js) keeps its limits. No DOM, no fetch.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { STACKS, stacksFor } from '../site/env/stacks.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import { stackOptions } from '../site/env-page/options.js';
import { effectTail } from '../site/env-page/sentences.js';
import { splitProducts, lastProductPart } from '../site/logic.js';
import { MAX_PRODUCTS } from '../site/local/lookup.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const entities = JSON.parse(readFileSync(path.join(REPO, 'mock', 'entities.json'), 'utf8'));
const environment = JSON.parse(readFileSync(path.join(REPO, 'mock', 'environment.json'), 'utf8'));

// The knowledge of the mock entities, with the deadline table of the
// environment file (entities.json holds no table of its own).
const full = makeKnowledge({
  decision: environment.decision,
  weakness_groups: entities.weakness_groups,
  entities: entities.entities,
  products: entities.products,
});

test('no product of the data names more ids than one lookup takes', () => {
  // Microsoft Office holds 17: with a limit of 10 it could never be checked
  for (const entry of entities.products) {
    assert.ok((entry.cpe || []).length <= MAX_PRODUCTS, entry.id);
  }
});

test('the parts without a hit end with one period before the version clause', () => {
  assert.equal(
    effectTail('nginx added. Not found: foo.', [], { addClause: 262 }),
    ' nginx added. Not found: foo. Give its version to see which of 262 CVEs apply.'
  );
});

// Every id of the table, the systems and the links alike.
function tableIds() {
  const ids = new Set();
  for (const stack of STACKS) {
    for (const id of stack.systems) ids.add(id);
    for (const [a, b] of stack.links) {
      if (a !== 'internet') ids.add(a);
      ids.add(b);
    }
  }
  return ids;
}

test('every id of the stack table is an id of the environment data', () => {
  const known = new Set();
  for (const e of entities.entities) known.add(e.id);
  for (const p of entities.products) known.add(p.id);
  const missing = [...tableIds()].filter((id) => !known.has(id));
  assert.deepEqual(missing, [], 'ids the data does not know: ' + missing.join(', '));
});

test('the table is the seven stacks of the task, in their order', () => {
  assert.deepEqual(
    STACKS.map((s) => s.name),
    [
      'WordPress site',
      'Python web app',
      'JavaScript web app',
      'Java web app',
      '.NET on Windows',
      'Containers',
      'Office',
    ]
  );
  const wordpress = STACKS[0];
  assert.deepEqual(wordpress.systems, ['apache', 'php', 'mysql', 'wordpress', 'ubuntu']);
  assert.deepEqual(wordpress.links, [
    ['internet', 'apache'],
    ['apache', 'wordpress'],
    ['wordpress', 'php'],
    ['wordpress', 'mysql'],
  ]);
});

test('an empty text offers all the stacks, in the order of the table', () => {
  const got = stacksFor(full, '');
  assert.deepEqual(
    got.map((s) => s.id),
    STACKS.map((s) => s.id)
  );
  // the names come from the data, never from the table
  assert.deepEqual(got[0].holds, ['Apache HTTP', 'PHP', 'MySQL', 'WordPress', 'Ubuntu']);
  assert.deepEqual(got[0].systems.map((s) => s.name), got[0].holds);
});

test('a text offers the stacks it matches, after the exact product', () => {
  // "django" is the product and a system of the Python web app
  assert.deepEqual(stacksFor(full, 'django').map((s) => s.id), ['python_web_app']);
  assert.deepEqual(stacksFor(full, 'WordPress').map((s) => s.id), ['wordpress_site']);
  // a word of a name offers the stack too
  assert.ok(stacksFor(full, 'site').some((s) => s.id === 'wordpress_site'));
  assert.ok(stacksFor(full, 'web').some((s) => s.id === 'python_web_app'));
  // a word nothing holds offers none
  assert.deepEqual(stacksFor(full, 'zzzzzznope'), []);
});

test('a product the data does not know is left out of the stack and of its links', () => {
  // a knowledge without "java": the Java web app loses java and its links
  const kinds = new Map(full.kinds().map((id) => [id, full.get(id)]));
  kinds.delete('java');
  const thin = { get: (id) => kinds.get(id) || null };
  const got = stacksFor(thin, '').find((s) => s.id === 'java_web_app');
  assert.ok(got, 'the stack stands while it holds something');
  assert.deepEqual(
    got.systems.map((s) => s.id),
    ['apache', 'tomcat', 'spring', 'postgres', 'rhel']
  );
  assert.deepEqual(got.holds, ['Apache HTTP', 'Tomcat', 'Spring', 'PostgreSQL', 'Red Hat Enterprise Linux']);
  for (const [a, b] of got.links) {
    assert.notEqual(a, 'java');
    assert.notEqual(b, 'java');
  }
  // a knowledge without the ids of one stack leaves the stack out
  const bare = { get: (id) => (id === 'nginx' ? full.get(id) : null) };
  const only = stacksFor(bare, '');
  assert.deepEqual(only.map((s) => s.id), ['python_web_app', 'javascript_web_app', 'containers']);
});

test('without a knowledge there is nothing to resolve', () => {
  assert.deepEqual(stacksFor(null, ''), []);
  assert.deepEqual(stacksFor(undefined, 'django'), []);
});

test('the option of a stack carries the name, the holds and the group', () => {
  const stack = stacksFor(full, 'WordPress')[0];
  const option = stackOptions(stack);
  assert.equal(option.value, 'stack:wordpress_site');
  assert.equal(option.label, 'WordPress site');
  assert.equal(option.also, 'Apache HTTP, PHP, MySQL, WordPress, Ubuntu');
  assert.equal(option.groupLabel, 'Common stacks');
  assert.deepEqual(option.data, { kind: 'stack', stack: 'wordpress_site' });
});

test('the effect tail of a stack says what to do next', () => {
  assert.equal(
    effectTail('WordPress site added, 5 systems', [{ text: 'x' }], { guide: true }),
    ' WordPress site added, 5 systems. Remove what you do not have and give the versions.'
  );
  // without the guide the tail stays as it was
  assert.equal(effectTail('Tomcat added', [], { kind: 'add' }), ' Tomcat added. No CVE moved.');
});

test('a text that already ends a sentence gets no second period', () => {
  assert.equal(
    effectTail('nginx added. Not found: foo.', [], {}),
    ' nginx added. Not found: foo. No CVE moved.'
  );
  assert.equal(effectTail('nginx added. Not found: foo.', [], { allNew: true }), ' nginx added. Not found: foo.');
  assert.equal(
    effectTail('nginx added. Not found: foo.', ['3 CVEs are new'], {}),
    ' nginx added. Not found: foo. 3 CVEs are new.'
  );
});

test('the split takes a list of products at commas, semicolons and line ends', () => {
  assert.deepEqual(splitProducts('nginx, postgres'), ['nginx', 'postgres']);
  assert.deepEqual(splitProducts('nginx; postgres'), ['nginx', 'postgres']);
  assert.deepEqual(splitProducts('nginx\npostgres\r\nredis'), ['nginx', 'postgres', 'redis']);
  assert.deepEqual(splitProducts(' nginx , , postgres '), ['nginx', 'postgres']);
  assert.deepEqual(splitProducts('nginx,\npostgres'), ['nginx', 'postgres']);
});

test('the split keeps its limits: 2 to 20 parts, each at most 64 characters', () => {
  assert.equal(splitProducts('nginx'), null, 'one part is one word');
  assert.equal(splitProducts(''), null);
  assert.equal(splitProducts('nginx,'), null, 'one part and an empty one');
  const many = Array.from({ length: 21 }, (_, i) => 'p' + i).join(', ');
  assert.equal(splitProducts(many), null, 'more than 20 parts');
  assert.ok(splitProducts(Array.from({ length: 20 }, (_, i) => 'p' + i).join(', ')), '20 parts stand');
  assert.equal(splitProducts('a'.repeat(65) + ', b'), null, 'a part of 65 characters');
  assert.deepEqual(splitProducts('a'.repeat(64) + ', b'), ['a'.repeat(64), 'b'], 'a part of 64 characters stands');
});

test('the last part is what the list offers while a list is typed', () => {
  assert.equal(lastProductPart('nginx, postgres'), ' postgres');
  assert.equal(lastProductPart('nginx'), 'nginx');
  assert.equal(lastProductPart('nginx;'), '');
  assert.equal(lastProductPart('a;b\nc'), 'c');
});