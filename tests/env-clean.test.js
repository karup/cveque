import test from 'node:test';
import assert from 'node:assert/strict';
import { isClean, isUnknownState, tileStateText, CLEAN_TEXT } from '../site/env-page/clean.js';
import { entryFor } from '../site/env-page/repo.js';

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
  // a P1+ to check by hand is named as the attacked CVEs it is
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
  // a repo whose check runs, failed or was never made is unknown too
  assert.equal(isUnknownState({ state: 'checking', repo: true }), true);
  assert.equal(isUnknownState({ state: 'unchecked', repo: true }), true);
  assert.equal(isUnknownState({ state: 'ok', repo: true }), false);
});

// --- the repo systems ------------------------------------------------------

// A repo system info of the store: read in full, nothing to say.
const repoInfo = {
  state: 'ok',
  repo: true,
  reason: null,
  status: 'ok',
  noVersion: 0,
  without: 0,
  notes: [],
};

test('a repo earns the tick only by the rule of isClean: read in full, nothing of any kind', () => {
  assert.equal(isClean(repoInfo, okCounts), true);
  // a partial repo is never clean
  assert.equal(isClean({ ...repoInfo, status: 'partial' }, okCounts), false);
  // every state that is not answered is never clean
  assert.equal(isClean({ ...repoInfo, state: 'waiting' }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, state: 'checking' }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, state: 'unchecked', status: null }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, state: 'unchecked', status: 'failed' }, okCounts), false);
  // a package without an exact version, a flaw without a CVE number, a note:
  // no tick
  assert.equal(isClean({ ...repoInfo, noVersion: 1 }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, without: 2 }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, harmful: 1 }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, more: 3 }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, notes: ['2 packages could not be checked'] }, okCounts), false);
  // the same counts rule as every system: nothing affected, nothing to check
  assert.equal(isClean(repoInfo, { ...okCounts, total: 3, p2: 3 }), false);
  assert.equal(isClean(repoInfo, { ...okCounts, unsure: 1 }), false);
  // the states of the results screen that are not "ok" stand for themselves
  for (const status of ['not-found', 'no-ref', 'no-packages', 'limit', 'too-many', 'failed']) {
    assert.equal(isClean({ ...repoInfo, state: 'ok', status }, okCounts), false, status);
  }
});

test('a repo tile says its own true text, and never the clean text when it is not clean', () => {
  assert.equal(tileStateText({ state: 'checking', repo: true }, okCounts), 'being checked');
  assert.equal(tileStateText({ state: 'waiting', repo: true }, okCounts), 'being looked up');
  assert.equal(
    tileStateText({ state: 'unchecked', repo: true, reason: 'It has not been checked yet' }, okCounts),
    'It has not been checked yet'
  );
  assert.equal(tileStateText({ state: 'unchecked', repo: true }, okCounts), 'not checked yet');
  // a repo that is a product: its CVEs are known before its packages are checked
  const isPhp = { state: 'unchecked', repo: true, product: { id: 'php', version: '8.1.10', state: 'ok' } };
  assert.equal(tileStateText(isPhp, { ...okCounts, p1plus: 4, total: 30 }), '4 to fix first');
  assert.equal(tileStateText(isPhp, { ...okCounts, total: 1, unsure: 34, handP1plus: 3 }), '3 attacked CVEs to check by hand');
  assert.equal(tileStateText(isPhp, okCounts), 'not checked yet');
  // read in full and nothing of any kind: the clean text
  assert.equal(tileStateText(repoInfo, okCounts), CLEAN_TEXT);
  // flaws: the counts, as every system
  assert.equal(tileStateText(repoInfo, { ...okCounts, p1plus: 2, total: 2 }), '2 to fix first');
  assert.equal(tileStateText(repoInfo, { ...okCounts, total: 220, p2: 220 }), '220 to look at');
  // checked but not read in full, and no flaw: never the clean text
  assert.equal(tileStateText({ ...repoInfo, status: 'partial' }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ ...repoInfo, status: 'not-found' }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ ...repoInfo, noVersion: 1 }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ ...repoInfo, without: 1 }, okCounts), 'could not be checked');
  assert.equal(tileStateText({ ...repoInfo, notes: ['a note'] }, okCounts), 'could not be checked');
});

// --- the one story of the list of the repos (task 115) ------------------------

// The drawing of the task's repo: 58 packages, 44 with an exact version and no
// CVE, 14 without a version, read in full.
const fiftySystem = {
  id: 't1',
  kind: 'webapp',
  name: 'fifty',
  repo: {
    owner: 'f',
    name: 'fifty',
    ref: null,
    status: 'ok',
    packages: 58,
    noVersion: 14,
    cves: [],
    harmful: [],
    without: 0,
    more: 0,
    notes: [],
  },
};
const fiftySt = { drawing: { systems: [fiftySystem] } };
const fiftyInfo = {
  state: 'ok',
  repo: true,
  reason: null,
  status: 'ok',
  noVersion: 14,
  without: 0,
  harmful: 0,
  more: 0,
  notes: [],
  product: null,
};

test('the tile tells the story of the list of the repos, with its one function', () => {
  // a repo whose packages were checked says what the list says, never
  // "could not be checked": the one rule is nothingChecked, the list's own
  const entry = entryFor(fiftySt, fiftySystem);
  assert.equal(tileStateText(fiftyInfo, okCounts, entry), 'no CVE found in what could be checked');
  // a repo where no package had a version keeps "could not be checked"
  const gapSt = {
    drawing: {
      systems: [{ ...fiftySystem, repo: { ...fiftySystem.repo, packages: 4, noVersion: 4 } }],
    },
  };
  const gapInfo = { ...fiftyInfo, noVersion: 4 };
  assert.equal(tileStateText(gapInfo, okCounts, entryFor(gapSt, gapSt.drawing.systems[0])), 'could not be checked');
  // a repo whose check failed keeps its words, never the new sentence
  const sad = { state: 'unchecked', repo: true, reason: 'GitHub did not answer.', status: 'failed', noVersion: 0, without: 0, notes: [] };
  assert.equal(tileStateText(sad, okCounts, entryFor(fiftySt, fiftySystem)), 'GitHub did not answer.');
  // a repo whose score gave no answer keeps "could not be checked"
  const scoredSt = {
    drawing: {
      systems: [
        {
          ...fiftySystem,
          repo: { ...fiftySystem.repo, packages: 3, noVersion: 0, cves: [['CVE-2024-0101', 'left-pad', '1.0.0', null]] },
        },
      ],
    },
  };
  const scored = { state: 'failed', repo: true, reason: null, status: 'ok', noVersion: 0, without: 0, notes: [] };
  assert.equal(tileStateText(scored, okCounts, entryFor(scoredSt, scoredSt.drawing.systems[0])), 'could not be checked');
  // a repo that is a product keeps its own words, as today
  const php = { ...fiftyInfo, product: { id: 'php', name: 'PHP', version: null, state: 'failed' } };
  assert.equal(tileStateText(php, okCounts, entry), 'could not be checked');
});

// --- the repos that are a product --------------------------------------------

test('the tick never stands on a product repo without a version or with one that failed', () => {
  const answered = { id: 'php', name: 'PHP', version: '8.1.10', state: 'ok' };
  // the product answered with a version: the tick stands, as for every repo
  assert.equal(isClean({ ...repoInfo, product: answered }, okCounts), true);
  // without a version the CVEs of the product are not known: no tick
  assert.equal(isClean({ ...repoInfo, product: { ...answered, version: null } }, okCounts), false);
  // a lookup that failed, ran out of room or has not answered: no tick
  assert.equal(isClean({ ...repoInfo, product: { ...answered, state: 'failed' } }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, product: { ...answered, state: 'too_many' } }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, product: { ...answered, state: 'waiting' } }, okCounts), false);
  assert.equal(isClean({ ...repoInfo, product: { id: 'php', name: 'PHP', version: null, state: 'waiting' } }, okCounts), false);
  // and the tile says the true text, never the clean one
  assert.equal(
    tileStateText({ ...repoInfo, product: { ...answered, version: null } }, { ...okCounts, unsure: 35 }),
    '35 to check by hand'
  );
});
