// The product search against the library's cases: all 119 search cases of
// cases.json (the fixture keeps them whole, with the knowledge they were
// cut from), the reading of the knowledge, and the guard on the input. The
// full export runs the same cases in local-export.test.js.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { searchKnowledge, knowledgeEntries } from '../site/local/products.js';
import { search } from '../site/env/search.js';
import { LocalError } from '../site/local/errors.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixture = JSON.parse(
  readFileSync(path.join(REPO, 'tests', 'fixtures', 'local', 'cases-priority-search.json'), 'utf8')
);
const knowledge = JSON.parse(
  readFileSync(path.join(REPO, 'tests', 'fixtures', 'local', 'environment-knowledge.json'), 'utf8')
);

function isLocal(code) {
  return (err) => err instanceof LocalError && err.code === code;
}

test('every search case of cases.json finds what it should', () => {
  const cases = fixture.search.cases;
  assert.equal(cases.length, 119, 'the fixture holds every search case');
  const badFirst = [];
  const badAny = [];
  const badWhy = [];
  for (const c of cases) {
    const got = searchKnowledge(knowledge, c.word).map((e) => e.id);
    if (c.first != null && got[0] !== c.first) {
      badFirst.push(c.word + ' -> ' + got[0] + ' (want ' + c.first + ')');
    }
    if (c.any) {
      const first8 = got.slice(0, 8);
      for (const id of c.any) {
        if (!first8.includes(id)) badAny.push(c.word + ' missing ' + id);
      }
    }
    if (c.first === null) {
      // no honest answer: the word finds nothing it can stand behind
      if (got.length !== 0) badWhy.push(c.word + ' -> ' + got.join(', ') + ' (want nothing)');
    }
  }
  assert.deepEqual(badFirst, [], 'first mismatches: ' + badFirst.join('; '));
  assert.deepEqual(badAny, [], 'any mismatches: ' + badAny.join('; '));
  assert.deepEqual(badWhy, [], 'why mismatches: ' + badWhy.join('; '));
});

test('the search is the one the library gives, entry for entry', () => {
  const entries = knowledgeEntries(knowledge);
  for (const word of ['log4j', 'git', 'active directory', 'k8s', 'windows', 'zzz-nothing']) {
    const mine = searchKnowledge(knowledge, word).map((e) => e.id);
    const theirs = search(entries, word).map((e) => e.id);
    assert.deepEqual(mine, theirs, 'the same order for "' + word + '"');
  }
});

test('the knowledge is read into entries, entities first then products', () => {
  const entries = knowledgeEntries(knowledge);
  assert.equal(entries.length, knowledge.entities.length + knowledge.products.length);
  assert.equal(entries[0].product, false, 'an entity first');
  assert.equal(entries[entries.length - 1].product, true, 'a product last');
  for (const entry of entries) {
    assert.equal(typeof entry.id, 'string');
    assert.equal(typeof entry.name, 'string');
    assert.ok(Array.isArray(entry.aliases));
    assert.ok(Array.isArray(entry.tags));
    assert.equal(typeof entry.order, 'number');
  }
  // a nameless entry keeps its id as its name
  const bare = knowledgeEntries({ entities: [{ id: 'x' }], products: [] });
  assert.equal(bare[0].name, 'x');
});

test('a wrong knowledge is an error, never a wrong answer', () => {
  const wrong = [
    [null, 'nothing'],
    ['text', 'not an object'],
    [{}, 'no entities'],
    [{ entities: 3, products: [] }, 'entities not a list'],
    [{ entities: [null], products: [] }, 'an entry that is not an entry'],
    [{ entities: [{ name: 'x' }], products: [] }, 'an entry without an id'],
    [{ entities: [{ id: 'x', aliases: 'no' }], products: [] }, 'aliases not a list'],
    [{ entities: [{ id: 'x', tags: [3] }], products: [] }, 'a tag that is not text'],
    [{ entities: [{ id: 'x', name: 7 }], products: [] }, 'a name that is not text'],
  ];
  for (const [value, what] of wrong) {
    assert.throws(() => knowledgeEntries(value), isLocal('validation'), 'refused: ' + what);
    assert.throws(() => searchKnowledge(value, 'log4j'), isLocal('validation'), 'refused: ' + what);
  }
});

test('the search box guards its text', () => {
  assert.deepEqual(searchKnowledge(knowledge, ''), []);
  assert.deepEqual(searchKnowledge(knowledge, '   '), []);
  assert.throws(() => searchKnowledge(knowledge, null), isLocal('validation'));
  assert.throws(() => searchKnowledge(knowledge, 42), isLocal('validation'));
  assert.throws(() => searchKnowledge(knowledge, 'x'.repeat(300)), isLocal('validation'));
  // a limit cuts, and a wrong limit is refused
  const many = searchKnowledge(knowledge, 'e');
  assert.ok(many.length > 1);
  assert.equal(searchKnowledge(knowledge, 'e', { limit: 3 }).length, 3);
  assert.throws(() => searchKnowledge(knowledge, 'e', { limit: -1 }), isLocal('validation'));
  // the same question twice gives the same answer
  assert.deepEqual(searchKnowledge(knowledge, 'log4j'), searchKnowledge(knowledge, 'log4j'));
});
