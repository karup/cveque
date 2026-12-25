// The pure helpers of the add-a-system options (site/env-page/options.js):
// the knowledge options, the "without a product" chip, the cap of 40 that
// keeps that chip last, and the count said aloud. The dock and the comboboxes
// build their answers from these, so a word gives the same options everywhere.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  knowledgeOptions,
  freeOption,
  isFreeOption,
  capOptions,
  foundText,
  sourceOf,
  chipSource,
} from '../site/env-page/options.js';

// A small knowledge, in the shape knowledge.js gives: find(text) and get(id).
const wafEntry = { id: 'waf', name: 'WAF', role: null, product: false, cpe: [], aliases: [], tags: [] };
const fortiwebEntry = { id: 'fortiweb', name: 'FortiWeb', role: 'waf', product: true, cpe: ['f5:fortiweb'], aliases: [], tags: [] };
const cloudEntry = { id: 'cloudflare', name: 'Cloudflare', role: 'cdn', product: true, cpe: [], aliases: [], tags: [] };
const cdnEntry = { id: 'cdn', name: 'CDN', role: null, product: false, cpe: [], aliases: [], tags: [] };
const byId = { waf: wafEntry, fortiweb: fortiwebEntry, cloudflare: cloudEntry, cdn: cdnEntry };

const knowledge = {
  find: (text) => {
    if (text === 'waf') return [wafEntry, fortiwebEntry];
    if (text === 'cdn') return [cloudEntry];
    return [];
  },
  get: (id) => byId[id] || null,
};

test('knowledgeOptions gives the options in the find order, with the group head on the first', () => {
  const { options, labels } = knowledgeOptions(knowledge, 'waf');
  assert.deepEqual(
    options.map((o) => o.value),
    ['waf', 'fortiweb']
  );
  assert.equal(options[0].groupLabel, 'Common systems');
  assert.equal(options[1].groupLabel, '');
  assert.deepEqual(labels, new Set(['waf', 'fortiweb']));
  // the data of an option is the one the add path carries
  assert.deepEqual(options[0].data, { kind: 'waf', name: 'WAF', products: null });
});

test('knowledgeOptions says the role of a product and "not looked up" without a CPE', () => {
  const { options } = knowledgeOptions(knowledge, 'waf');
  // FortiWeb is found by its role, and the box says the role's name
  assert.equal(options[1].detail, 'WAF');
  // Cloudflare has no CPE: the library cannot look it up, and the box says so
  const cloud = knowledgeOptions(knowledge, 'cdn').options;
  assert.equal(cloud[0].detail, 'not looked up');
});

test('knowledgeOptions without a knowledge gives nothing, and no names', () => {
  const { options, labels } = knowledgeOptions(null, 'waf');
  assert.deepEqual(options, []);
  assert.equal(labels.size, 0);
});

test('the free option is the way in for a word nobody has', () => {
  const { labels } = knowledgeOptions(knowledge, 'waf');
  const free = freeOption('moodle', labels);
  assert.equal(free.value, '__add__moodle');
  assert.equal(free.label, 'Add “moodle” without a product');
  assert.equal(free.detail, '');
  assert.deepEqual(free.data, { kind: 'box', name: 'moodle', products: null });
  assert.ok(isFreeOption(free));
  assert.ok(!isFreeOption({ value: 'waf' }));
  assert.ok(!isFreeOption(null));
});

test('the free option stands aside for an empty text and for a name we know', () => {
  const { labels } = knowledgeOptions(knowledge, 'waf');
  assert.equal(freeOption('', labels), null);
  assert.equal(freeOption('   ', labels), null);
  assert.equal(freeOption('waf', labels), null);
  assert.equal(freeOption('WAF', labels), null); // the name, any way it is typed
});

test('capOptions keeps the free chip last and cuts the middle', () => {
  const many = (withFree) => {
    const out = [];
    for (let i = 0; i < 45; i++) out.push({ value: 'p' + i, label: 'p' + i });
    if (withFree) out.push(freeOption('zz', new Set()));
    return out;
  };
  assert.equal(capOptions(many(false), 40).length, 40);
  assert.equal(capOptions(many(false), 40)[39].value, 'p39');
  const cut = capOptions(many(true), 40);
  assert.equal(cut.length, 40);
  assert.equal(cut[38].value, 'p38');
  assert.ok(isFreeOption(cut[39]));
  // at or under the cap: nothing is cut
  const small = many(false).slice(0, 40);
  assert.deepEqual(capOptions(small, 40), small);
  assert.deepEqual(capOptions([], 40), []);
});

test('the count said aloud is a number and the word found', () => {
  assert.equal(foundText(12), '12 found');
  assert.equal(foundText(1), '1 found');
  assert.equal(foundText(0), '0 found');
});

test('the source of an add is the option data or a bare kind, in one door', () => {
  // the suggestions and the helps know a kind only
  assert.deepEqual(sourceOf('firewall'), { kind: 'firewall' });
  // the dock's chips carry the option's data
  const data = { kind: 'box', name: 'moodle', products: ['moodle:moodle'] };
  assert.equal(sourceOf(data), data);
  // nothing stands for nothing
  assert.deepEqual(sourceOf(null), {});
});

test('the source a chip adds carries the data, the name or the label', () => {
  const nvd = { value: 'moodle:moodle', label: 'Moodle (Moodle)', data: { kind: 'box', name: 'moodle', products: ['moodle:moodle'] } };
  assert.deepEqual(chipSource(nvd), { kind: 'box', name: 'moodle', products: ['moodle:moodle'], version: null });
  // a built-in thing: the name of the knowledge, no products of its own
  const builtIn = { value: 'nginx', label: 'nginx', data: { kind: 'nginx', name: 'nginx', products: null } };
  assert.deepEqual(chipSource(builtIn), { kind: 'nginx', name: 'nginx', products: null, version: null });
  // the last chip: the word, as a box without a product
  const { labels } = knowledgeOptions(knowledge, 'waf');
  const last = chipSource(freeOption('zz', labels));
  assert.deepEqual(last, { kind: 'box', name: 'zz', products: null, version: null });
  // an option without data still gives a box and its label
  assert.deepEqual(chipSource({ label: 'Something' }), { kind: 'box', name: 'Something', products: null, version: null });
  // a version the option brings (task 73) travels with the chip
  const withVersion = { value: 'x', label: 'X 1.2.3', data: { kind: 'box', name: 'X', products: ['x:x'], version: '1.2.3' } };
  assert.deepEqual(chipSource(withVersion), { kind: 'box', name: 'X', products: ['x:x'], version: '1.2.3' });
});
