import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { iconKindFor, lum, logoFill } from '../site/env-page/dom.js';
import { makeKnowledge } from '../site/env/knowledge.js';

const environment = JSON.parse(
  readFileSync(new URL('../mock/environment.json', import.meta.url), 'utf8')
);
const knowledge = makeKnowledge(environment);

// The line-icon map the page builds: a kind's own icon, else its role's.
function lineIconsOf() {
  const map = new Map();
  for (const kind of knowledge.kinds()) {
    const entry = knowledge.get(kind);
    const own = entry && entry.icon;
    const role = entry && entry.role ? knowledge.get(entry.role) : null;
    const path = own || (role && role.icon) || null;
    if (path) map.set(kind, path);
  }
  return map;
}

test('every kind in the knowledge gets an icon, never letters', () => {
  const icons = lineIconsOf();
  for (const kind of knowledge.kinds()) {
    const k = iconKindFor(kind, icons);
    assert.ok(['logo', 'line', 'box'].includes(k), kind + ' -> ' + k);
    // a kind the knowledge names gets a logo or a line, not the plain box
    const entry = knowledge.get(kind);
    if (entry && (entry.icon || (entry.role && knowledge.get(entry.role) && knowledge.get(entry.role).icon))) {
      assert.notEqual(k, 'box', kind + ' should have its own or its role icon');
    }
  }
});

test('an unknown kind falls back to a box, not letters', () => {
  const k = iconKindFor('not-a-real-kind', new Map());
  assert.equal(k, 'box');
});

test('the lightness of a logo colour, as in the prototype', () => {
  assert.ok(lum('000000') < 0.01);
  assert.ok(lum('ffffff') > 0.99);
  assert.ok(lum('F8DC75') > 0.8, 'the pale tomcat is light');
  assert.ok(lum('2496ED') < 0.8, 'the docker blue is not');
});

test('a too light logo becomes the ink on light, a too dark one lightens on dark', () => {
  assert.equal(logoFill('F8DC75', false), 'var(--ink)');
  assert.equal(logoFill('2496ED', false), '#2496ED');
  assert.equal(logoFill('2496ED', true), '#2496ED');
  assert.ok(logoFill('003153', true).startsWith('rgb('), 'dark logos lighten on dark');
});
