import test from 'node:test';
import assert from 'node:assert/strict';
import { isClean, isUnknownState, tileStateText, CLEAN_TEXT } from '../site/env-page/clean.js';

const okCounts = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0, total: 0 };

test('the tick is given only when products looked up, version understood, nothing affected, nothing to check', () => {
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, okCounts), true);
});

test('no tick when the products were not looked up', () => {
  assert.equal(isClean({ state: 'waiting', products: ['mysql'], version: '8.0.35' }, okCounts), false);
  assert.equal(isClean({ state: 'no_product', products: [], version: '8.0.35' }, okCounts), false);
  assert.equal(isClean({ state: 'unknown_product', products: ['x'], version: '8.0.35' }, okCounts), false);
});

test('no tick without a version or without products', () => {
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '' }, okCounts), false);
  assert.equal(isClean({ state: 'ok', products: [], version: '8.0.35' }, okCounts), false);
});

test('no tick for a version the data does not understand', () => {
  assert.equal(
    isClean({ state: 'ok', products: ['mysql'], version: '8.0.35', version_form: 'unknown' }, okCounts),
    false
  );
});

test('no tick when anything is affected', () => {
  // MySQL with 220 CVEs and no P1+/P1 still has affected CVEs: no tick
  const counts = { ...okCounts, total: 220, p2: 220 };
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, counts), false);
  const withP1 = { ...okCounts, total: 3, p1: 3 };
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, withP1), false);
});

test('no tick on an old-shaped counts with no total: worked out from the priorities', () => {
  // the map used to pass a counts without total or unsure; the tick must still
  // be withheld when there are affected CVEs
  const counts = { p1plus: 0, p1: 0, p2: 220, p3: 0, p4: 0, unscored: 0 };
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, counts), false);
  const empty = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0 };
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, empty), true);
});

test('no tick when anything is left to check by hand', () => {
  const counts = { ...okCounts, unsure: 2 };
  assert.equal(isClean({ state: 'ok', products: ['mysql'], version: '8.0.35' }, counts), false);
});

test('the clean text is one constant', () => {
  assert.equal(CLEAN_TEXT, 'No known CVE');
});

const okInfo = { state: 'ok', products: ['mysql'], version: '8.0.35' };

test('every state has its own true text, and none says "nothing urgent"', () => {
  assert.equal(tileStateText(null, okCounts), 'being looked up');
  assert.equal(tileStateText({ state: 'waiting' }, okCounts), 'being looked up');
  assert.equal(tileStateText({ state: 'no_product' }, okCounts), 'choose the product');
  assert.equal(tileStateText({ state: 'unknown_product' }, okCounts), 'product not known');
  assert.equal(tileStateText({ state: 'too_many' }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ state: 'failed' }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ ...okInfo, version_form: 'unknown' }, okCounts), 'version not understood');
  assert.equal(tileStateText(okInfo, okCounts), 'No known CVE');
  assert.equal(tileStateText(okInfo, { ...okCounts, p1plus: 2, total: 2 }), '2 to fix first');
  assert.equal(tileStateText(okInfo, { ...okCounts, total: 220, p2: 220 }), '220 to look at');
  assert.equal(tileStateText(okInfo, { ...okCounts, unsure: 3 }), '3 to check by hand');
  // a P1+ to check by hand is named as the attacked CVEs it is (task 60)
  assert.equal(
    tileStateText(okInfo, { ...okCounts, unsure: 3, handP1plus: 3 }),
    '3 attacked CVEs to check by hand'
  );
  assert.equal(
    tileStateText(okInfo, { ...okCounts, unsure: 1, handP1plus: 1 }),
    '1 attacked CVE to check by hand'
  );
  // a certain P1+ still leads the text
  assert.equal(
    tileStateText(okInfo, { ...okCounts, p1plus: 2, total: 2, handP1plus: 3 }),
    '2 to fix first'
  );
  // the phrase that hid an unknown system is gone
  const all = [null, { state: 'waiting' }, { state: 'no_product' }, { state: 'unknown_product' }, { state: 'too_many' }, { state: 'failed' }, okInfo, { ...okInfo, version_form: 'unknown' }];
  for (const info of all) {
    assert.ok(!/nothing urgent/.test(tileStateText(info, okCounts)), 'found "nothing urgent"');
  }
});

test('the "?" sign is for the systems that have not been checked', () => {
  assert.equal(isUnknownState(null), true);
  assert.equal(isUnknownState({ state: 'waiting' }), true);
  assert.equal(isUnknownState({ state: 'no_product' }), true);
  assert.equal(isUnknownState({ state: 'unknown_product' }), true);
  assert.equal(isUnknownState({ state: 'too_many' }), true);
  assert.equal(isUnknownState({ state: 'failed' }), true);
  // a system that answered is not "unknown", even with CVEs or an odd version
  assert.equal(isUnknownState(okInfo), false);
  assert.equal(isUnknownState({ ...okInfo, version_form: 'unknown' }), false);
});
