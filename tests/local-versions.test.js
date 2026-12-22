// The local version rules (site/local/versions.js) against every version
// case of cases.json, cut whole into tests/fixtures/local/cases-versions-
// updates.json (1,000 comparisons, 1,000 judgements), plus the edges the
// cases do not name: no backtracking, the precise-versions exception, the
// above semantics, the merges and the version line.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  tokenize,
  tokenInfo,
  compareVersions,
  normalizeVersion,
  isBeginning,
  judge,
  better,
  bestOf,
  versionFormFit,
  versionLineWidth,
  inVersionLine,
} from '../site/local/versions.js';

const fixture = JSON.parse(
  readFileSync(new URL('./fixtures/local/cases-versions-updates.json', import.meta.url), 'utf8')
);

test('every version comparison of cases.json agrees', () => {
  const cases = fixture.versions.comparisons;
  assert.equal(cases.length, 1000);
  for (const c of cases) {
    assert.equal(compareVersions(c.a, c.b), c.result, JSON.stringify(c));
  }
});

test('every version judgement of cases.json agrees', () => {
  const cases = fixture.versions.judgements;
  assert.equal(cases.length, 1000);
  for (const c of cases) {
    const got = judge(c.row, normalizeVersion(c.version));
    assert.equal(got.verdict, c.verdict, JSON.stringify(c));
    assert.equal(got.why, c.why, JSON.stringify(c));
    assert.equal(got.fixed_in, c.fixed_in, JSON.stringify(c));
    assert.equal(got.last_affected, c.last_affected, JSON.stringify(c));
  }
});

test('tokenize splits on the separators, linear in the text', () => {
  assert.deepEqual(tokenize('1.2.3'), ['1', '2', '3']);
  assert.deepEqual(tokenize('1.2.3-rc1'), ['1', '2', '3', 'rc1']);
  assert.deepEqual(tokenize('1..2++3'), ['1', '2', '3']);
  assert.deepEqual(tokenize('1.0(2)'), ['1', '0', '2']);
  assert.deepEqual(tokenize('1_2~3\\4'), ['1', '2', '3', '4']);
  assert.deepEqual(tokenize(''), []);
  assert.deepEqual(tokenize('.-'), []);
});

test('tokenInfo tells the kinds', () => {
  assert.deepEqual(tokenInfo('12'), { kind: 'n', digits: '12', letters: null });
  assert.deepEqual(tokenInfo('12a'), { kind: 'nl', digits: '12', letters: 'a' });
  assert.deepEqual(tokenInfo('a12'), { kind: 'ln', digits: '12', letters: 'a' });
  assert.deepEqual(tokenInfo('abc'), { kind: 'l', digits: null, letters: 'abc' });
  assert.deepEqual(tokenInfo('1a2'), { kind: 'x', digits: null, letters: null });
  // A digit run longer than Python's int() is "anything else".
  assert.equal(tokenInfo('1'.repeat(4301)).kind, 'x');
  assert.equal(tokenInfo('1'.repeat(4300)).kind, 'n');
  // Leading zeros compare as the number they name: the canonical form.
  assert.deepEqual(tokenInfo('007'), { kind: 'n', digits: '7', letters: null });
  assert.deepEqual(tokenInfo('007a'), { kind: 'nl', digits: '7', letters: 'a' });
  // Unicode digits are digits, as Python's str.isdigit() reads them.
  assert.equal(tokenInfo('١٢').kind, 'n');
  assert.deepEqual(tokenInfo('١٢'), { kind: 'n', digits: '12', letters: null });
  // A combining mark is not a letter, so the token is "anything else".
  assert.equal(tokenInfo('1a\u0301').kind, 'x');
});

test('compareVersions is total and linear', () => {
  // The three outcomes over the numeric kinds.
  assert.equal(compareVersions('1.2', '1.3'), -1);
  assert.equal(compareVersions('1.3', '1.2'), 1);
  assert.equal(compareVersions('1.2', '1.2'), 0);
  // Fewer tokens is earlier when every shared token is equal.
  assert.equal(compareVersions('1.2', '1.2.1'), -1);
  assert.equal(compareVersions('1.2.1', '1.2'), 1);
  // An empty letter part is smaller: 1a is above 1.
  assert.equal(compareVersions('1a', '1'), 1);
  // Numbers compare as numbers, letter runs as text.
  assert.equal(compareVersions('10', '9'), 1);
  assert.equal(compareVersions('rc1', 'rc2'), -1);
  // Kinds that cannot be compared give null, never a wrong order.
  assert.equal(compareVersions('1', 'a'), null);
  assert.equal(compareVersions('a1', '1'), null);
  assert.equal(compareVersions('1!', '1'), null);
  assert.equal(compareVersions('1.2', '*'), null);
  assert.equal(compareVersions('', '1.2'), null);
  // Equal texts are equal before anything else.
  assert.equal(compareVersions('...---', '...---'), 0);
});

test('a version of 64 characters of any kind never hangs', () => {
  // Every separator, no token: not comparable, and linear.
  const odd = '._+~()\\'.repeat(9) + '.';
  assert.equal(odd.length, 64);
  let t0 = process.hrtime.bigint();
  assert.equal(compareVersions(odd, '1.2'), null);
  // Tokens of odd length, compared against a short version.
  const mixed = ('1.2.3.4.5.6.7.8.9.' + '0'.repeat(53)).slice(0, 64);
  assert.equal(mixed.length, 64);
  assert.equal(compareVersions(mixed, '1.2'), 1);
  // A long digit run of exactly 64, against one a unit below.
  const long = '9'.repeat(64);
  assert.equal(compareVersions(long, '9'.repeat(63) + '8'), 1);
  const ns = Number(process.hrtime.bigint() - t0);
  // No backtracking: the whole box of odd versions finishes at once.
  assert.ok(ns < 100_000_000, 'the odd 64-char versions took ' + ns + ' ns');
});

test('normalizeVersion trims, empties become null, a leading v goes', () => {
  assert.equal(normalizeVersion('  1.2.3  '), '1.2.3');
  assert.equal(normalizeVersion(''), null);
  assert.equal(normalizeVersion('   '), null);
  assert.equal(normalizeVersion(null), null);
  assert.equal(normalizeVersion(undefined), null);
  assert.equal(normalizeVersion(5), null);
  assert.equal(normalizeVersion('v1.25.3'), '1.25.3');
  assert.equal(normalizeVersion('V10'), '10');
  assert.equal(normalizeVersion('version'), 'version');
  assert.equal(normalizeVersion('v'), 'v');
  assert.equal(normalizeVersion('*'), '*');
  assert.equal(normalizeVersion('-'), '-');
});

test('isBeginning is the proper text prefix of the tokens', () => {
  assert.equal(isBeginning('1.2', '1.2.3'), true);
  assert.equal(isBeginning('1.2', '1.2'), false); // a proper prefix only
  assert.equal(isBeginning('1.2.3', '1.2'), false);
  assert.equal(isBeginning('10.0', '10.0.14393.0.0'), true);
  // Token boundary: 1.2 is not a prefix of 1.23 (the second token differs).
  assert.equal(isBeginning('1.2', '1.23'), false);
  assert.equal(isBeginning('8.0', '8.01'), false);
  // The empty version is the beginning of nothing.
  assert.equal(isBeginning('', '1.2'), false);
  assert.equal(isBeginning('', ''), false);
});

test('judge applies the precise-versions exception to an exact field', () => {
  const exactRow = {
    version: '1.2',
    version_update: '',
    start: '',
    start_incl: false,
    end: '',
    end_incl: false,
    platform: false,
  };
  // 1.2 is only the beginning of 1.2.3, so without context it is unknown.
  assert.equal(judge(exactRow, '1.2.3').verdict, 'maybe');
  assert.equal(judge(exactRow, '1.2.3').why, 'version');
  // The CVE lists the more precise 1.2.3, so it has said which versions it
  // means and 1.2.3 is the one it means, not a beginning: outside.
  assert.equal(judge(exactRow, '1.2.3', new Set(['1.2.3'])).verdict, 'no');
  // An exact that is not a beginning of another changes nothing.
  assert.equal(judge(exactRow, '1.2.3', new Set(['9.9.9'])).verdict, 'maybe');
  // The other way round: the field is the beginning of the version.
  const exactRow2 = { ...exactRow, version: '1.2.3' };
  assert.equal(judge(exactRow2, '1.2.3.4').verdict, 'maybe');
  assert.equal(judge(exactRow2, '1.2.3.4', new Set(['1.2.3.4'])).verdict, 'no');
});

test('judge reads the fields exactly as the data files name them', () => {
  const base = { version: '', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  // An empty or "*" version field is every version: affected.
  assert.equal(judge({ ...base, version: '' }, '1.2').verdict, 'affected');
  assert.equal(judge({ ...base, version: '*' }, '1.2').verdict, 'affected');
  // A "-" version field is unknown, so maybe.
  assert.equal(judge({ ...base, version: '-' }, '1.2').verdict, 'maybe');
  assert.equal(judge({ ...base, version: '-' }, '1.2').why, 'version');
  // The version_update field: the version must end with it, else maybe.
  const upd = { ...base, version_update: '2.0' };
  assert.equal(judge(upd, '1.5').verdict, 'maybe');
  assert.equal(judge(upd, '1.5').why, 'update');
  assert.equal(judge(upd, '2.0').verdict, 'affected');
  // A platform row is always maybe.
  const plat = { ...base, platform: true };
  assert.equal(judge(plat, '1.2').verdict, 'maybe');
  assert.equal(judge(plat, '1.2').why, 'platform');
});

test('judge at the above version maps a range-bound equality to above', () => {
  const rangeIncl = {
    version: '',
    version_update: '',
    start: '8.0.0',
    start_incl: true,
    end: '8.0.45',
    end_incl: true,
    platform: false,
  };
  // The candidate is the version just after 8.0.45, so the inclusive end is
  // outside; at the end itself the version is inside.
  assert.equal(judge(rangeIncl, '8.0.45', null, true).verdict, 'no');
  assert.equal(judge(rangeIncl, '8.0.45', null, false).verdict, 'affected');
  // An exact version field still reads equal at the candidate.
  const exact = {
    version: '1.0',
    version_update: '',
    start: '',
    start_incl: false,
    end: '',
    end_incl: false,
    platform: false,
  };
  assert.equal(judge(exact, '1.0', null, true).verdict, 'affected');
});

test('better merges two judgements as the rules say', () => {
  const affected = { verdict: 'affected', why: null, fixed_in: null, last_affected: null };
  const maybe = { verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null };
  const no = { verdict: 'no', why: null, fixed_in: null, last_affected: null };
  // The verdict order: affected beats maybe beats no, either way round.
  assert.equal(better(affected, maybe).verdict, 'affected');
  assert.equal(better(maybe, affected).verdict, 'affected');
  assert.equal(better(maybe, no).verdict, 'maybe');
  assert.equal(better(no, maybe).verdict, 'maybe');
  // The maybe reasons: platform, then update, then version, the earlier wins.
  assert.equal(better({ ...maybe, why: 'platform' }, { ...maybe, why: 'update' }).why, 'platform');
  assert.equal(better({ ...maybe, why: 'update' }, { ...maybe, why: 'version' }).why, 'update');
  assert.equal(better({ ...maybe, why: 'version' }, { ...maybe, why: 'update' }).why, 'update');
  // fixed_in takes the smaller, last_affected the larger, either way round.
  const fi = { verdict: 'no', why: null, fixed_in: '1.5', last_affected: null };
  const fi2 = { verdict: 'no', why: null, fixed_in: '1.6', last_affected: null };
  assert.equal(compareVersions('1.5', '1.6'), -1);
  assert.equal(better(fi, fi2).fixed_in, '1.5');
  assert.equal(better(fi2, fi).fixed_in, '1.5');
  const la = { verdict: 'no', why: null, fixed_in: null, last_affected: '8.0' };
  const la2 = { verdict: 'no', why: null, fixed_in: null, last_affected: '8.5' };
  assert.equal(better(la, la2).last_affected, '8.5');
  assert.equal(better(la2, la).last_affected, '8.5');
  // When only one holds a bound, the one that holds it is the better.
  const one = { verdict: 'no', why: null, fixed_in: '1.5', last_affected: null };
  assert.equal(better(one, no).fixed_in, '1.5');
  assert.equal(better(no, one).fixed_in, '1.5');
  // Texts that cannot be compared keep the candidate they already have.
  const fiZ = { verdict: 'no', why: null, fixed_in: 'zzz', last_affected: null };
  assert.equal(better(fi, fiZ).fixed_in, '1.5');
  assert.equal(better(fiZ, fi).fixed_in, 'zzz');
  // An affected entry prefers its fixed_in.
  const aff = { verdict: 'affected', why: null, fixed_in: '2.0', last_affected: '1.9' };
  assert.equal(better(aff, { ...aff, fixed_in: null }).fixed_in, '2.0');
});

test('bestOf returns the best judgement of a list', () => {
  const no = { verdict: 'no', why: null, fixed_in: '1.5', last_affected: null };
  const maybe = { verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null };
  const aff = { verdict: 'affected', why: null, fixed_in: null, last_affected: null };
  assert.equal(bestOf([no, maybe]).verdict, 'maybe');
  assert.equal(bestOf([maybe, aff]).verdict, 'affected');
  assert.equal(bestOf([no, no]).fixed_in, null);
  // No rows means no.
  assert.equal(bestOf([]).verdict, 'no');
});

test('versionFormFit fits the forms the knowledge names', () => {
  // No form, or no version: everything fits, nothing is completed.
  assert.deepEqual(versionFormFit('1.2.3', null), { ok: true, used: '1.2.3' });
  assert.deepEqual(versionFormFit(null, { starts: ['11'] }), { ok: true, used: null });
  // starts: the text begins with one of the starts, taken as it is.
  const starts = { starts: ['11', '17', '21'] };
  assert.deepEqual(versionFormFit('17.0.2', starts), { ok: true, used: '17.0.2' });
  assert.deepEqual(versionFormFit('8.0.2', starts), { ok: false, used: null });
  // add: an added form is put in front and tried again.
  const withAdd = { starts: ['10.0.'], add: ['10.0.'] };
  assert.deepEqual(versionFormFit('20348.1000', withAdd), { ok: true, used: '10.0.20348.1000' });
  assert.deepEqual(versionFormFit('20348.1000', { starts: ['10.0.20348.'] }), { ok: false, used: null });
});

test('the version line width and membership', () => {
  // Four tokens make a three-token line, one token a one-token line, else two.
  assert.equal(versionLineWidth('1.2.3.4'), 3);
  assert.equal(versionLineWidth('1.2.3'), 2);
  assert.equal(versionLineWidth('1'), 1);
  assert.equal(versionLineWidth('1.2'), 2);
  // Membership: the first numbers of both texts are text-equal.
  assert.equal(inVersionLine('1.2.4', '1.2.3'), true);
  assert.equal(inVersionLine('1.3.0', '1.2.3'), false);
  assert.equal(inVersionLine('2.0.0', '1.2.3'), false);
  // A short text is in no line wider than its tokens, and a wide candidate is
  // in a narrow line when its first numbers match.
  assert.equal(inVersionLine('1.2', '1.2.3.4'), false);
  assert.equal(inVersionLine('1.2.3.4', '1.2'), true);
  // The empty version is in no line.
  assert.equal(inVersionLine('1.2.3', ''), false);
  // A Windows build: the first three numbers decide the line.
  assert.equal(inVersionLine('10.0.20348.1001', '10.0.20348.1000'), true);
  assert.equal(inVersionLine('10.0.20349.1', '10.0.20348.1000'), false);
});