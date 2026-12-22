import test from 'node:test';
import assert from 'node:assert/strict';
import { isClean, CLEAN_TEXT } from '../site/env-page/clean.js';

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
