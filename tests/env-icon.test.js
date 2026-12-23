import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { iconKindFor, lum, logoFill, contrastTo } from '../site/env-page/dom.js';
import { logoForName } from '../site/env-page/icons.js';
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

test('a built-in member name is no logo, it is the plain box (task 62)', () => {
  // "constructor", "toString" and the rest are members of Object, so a bare
  // PRODUCT_LOGOS[kind] would find one and try to draw it. The lookup is a
  // hasOwn now: these kinds are unknown kinds, and get the plain box.
  for (const kind of ['constructor', 'toString', '__proto__', 'valueOf', 'hasOwnProperty']) {
    assert.equal(iconKindFor(kind, new Map()), 'box', kind + ' must be the plain box');
  }
  // a real logo is still a logo
  assert.equal(iconKindFor('nginx', new Map()), 'logo');
});

test('logoForName finds no logo through a built-in member (task 62)', () => {
  const evil = logoForName(
    [{ id: 'constructor', name: 'Constructor Thing', cpe: [] }],
    'Constructor Thing'
  );
  assert.equal(evil, null, 'a product named after a built-in member has no logo');
  const found = logoForName([{ id: 'nginx', name: 'nginx', cpe: [] }], 'nginx');
  assert.ok(found, 'a real product keeps its logo');
});

test('the lightness of a logo colour, as in the prototype', () => {
  assert.ok(lum('000000') < 0.01);
  assert.ok(lum('ffffff') > 0.99);
  assert.ok(lum('F8DC75') > 0.8, 'the pale tomcat is light');
  assert.ok(lum('2496ED') < 0.8, 'the docker blue is not');
});

test('a logo keeps 4.5 against the panel, darkened on light, lightened on dark', () => {
  // the pale tomcat darkens on light until it is readable
  const pale = logoFill('F8DC75', false);
  assert.ok(pale.startsWith('#'));
  assert.ok(contrastTo(pale, 'ffffff') >= 4.5, pale);
  assert.ok(contrastTo('F8DC75', 'ffffff') < 4.5, 'the pale tomcat starts unreadable');
  // the docker blue darkens a little on light and lightens on dark
  const blue = logoFill('2496ED', false);
  assert.ok(contrastTo(blue, 'ffffff') >= 4.5, blue);
  const blueDark = logoFill('2496ED', true);
  assert.ok(contrastTo(blueDark, '1a1b1e') >= 4.5, blueDark);
  // a dark logo lightens on dark
  const deep = logoFill('003153', true);
  assert.ok(contrastTo(deep, '1a1b1e') >= 4.5, deep);
  assert.notEqual(deep, '#003153');
  // an already readable logo stays as it is
  assert.equal(logoFill('000000', false), '#000000');
  assert.equal(logoFill('ffffff', true), '#ffffff');
});
