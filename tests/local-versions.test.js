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
  otherNumbering,
  foreignNumbering,
  isModelNumber,
  sameWalkLine,
  fixedInLine,
  answerVersion,
  patchSplit,
  patchUpdate,
  patchedBases,
  packageBase,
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
  // A number with a mark (nm): digits, 1 to 6 letters, digits. "7p1", "4rc1"
  // and "0u3" are the marks the description names; "1a2" is of the same form
  // (the library's mark regex reads any letters), so it is nm, not x.
  assert.deepEqual(tokenInfo('7p1'), { kind: 'nm', digits: '7', letters: 'p', last: '1' });
  assert.deepEqual(tokenInfo('4rc1'), { kind: 'nm', digits: '4', letters: 'rc', last: '1' });
  assert.deepEqual(tokenInfo('0u3'), { kind: 'nm', digits: '0', letters: 'u', last: '3' });
  assert.deepEqual(tokenInfo('1a2'), { kind: 'nm', digits: '1', letters: 'a', last: '2' });
  // A token with more parts (3f2a1b, a commit) is not nm, and neither is a
  // number with a letter only (nl carries no last number).
  assert.deepEqual(tokenInfo('3f2a1b'), { kind: 'x', digits: null, letters: null });
  // The numbers of a mark are read by the digits themselves, of any length: a
  // very long run neither raises nor turns the token x (only a plain number is
  // held to the int() limit).
  assert.equal(tokenInfo('7p' + '1'.repeat(5000)).kind, 'nm');
  assert.equal(tokenInfo('7p' + '1'.repeat(5000)).last.length, 5000);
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

test('compareVersions reads a marked token (nm) by its leading number', () => {
  // A mark compares by its leading number, and only after an earlier equal
  // pair: the leading numbers decide when they differ.
  assert.equal(compareVersions('9.7p1', '9.6'), 1);
  assert.equal(compareVersions('9.7p1', '9.8'), -1);
  assert.equal(compareVersions('3.4rc1', '3.3'), 1);
  assert.equal(compareVersions('6.0u3', '6.5'), -1);
  // Equal leading numbers and the same letters: the last numbers decide.
  assert.equal(compareVersions('9.7p1', '9.7p2'), -1);
  assert.equal(compareVersions('9.7p2', '9.7p1'), 1);
  // The last numbers read as whole numbers, so leading zeros are one number.
  assert.equal(compareVersions('9.7p1', '9.7p01'), 0);
  // A mark against a whole number or a number with letters, with equal leading
  // numbers, is null: nobody knows whether the mark means before or after.
  assert.equal(compareVersions('9.7p1', '9.7'), null);
  assert.equal(compareVersions('3.4rc1', '3.4'), null);
  // Different marks are null too ("3.4rc1" against "3.4p1").
  assert.equal(compareVersions('3.4rc1', '3.4p1'), null);
  // As the first token a mark is null: another numbering (a Windows "22h2"
  // against "10.0.19045"), no earlier pair was compared and equal.
  assert.equal(compareVersions('22h2', '10.0.19045'), null);
  assert.equal(compareVersions('7p1', '7'), null);
  assert.equal(compareVersions('1.7p1', '1.7'), null);
  // The exact row "9.3, update p1" must keep fitting "9.3p1": the mark against
  // the whole number with equal leading numbers is null, so the judge's other
  // rules answer, not a wrong order.
  assert.equal(compareVersions('9.3p1', '9.3'), null);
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
  // 7.0.0 beside 7.0 is the same version in another writing: it says nothing
  // more, so ESXi 7.0.2 stays a maybe; 7.0.1 beside them does.
  const esxi = { ...exactRow, version: '7.0' };
  assert.equal(judge(esxi, '7.0.2', new Set(['7.0', '7.0.0'])).verdict, 'maybe');
  assert.equal(judge(esxi, '7.0.2', new Set(['7.0', '7.0.0', '7.0.1'])).verdict, 'no');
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

test('letter case never decides a comparison', () => {
  // The library lower-cases the tokens, so the two spellings are one version.
  assert.equal(compareVersions('rc1', 'RC1'), 0);
  assert.equal(compareVersions('A', 'a'), 0);
  assert.equal(compareVersions('15.2(5)E', '15.2(5)e'), 0);
  assert.equal(compareVersions('1.02C', '1.02c'), 0);
  assert.equal(compareVersions('1.0', '1.00'), 0);
  // The order still decides, and so does the kind.
  assert.equal(compareVersions('RC1', 'rc2'), -1);
  // Two different letters are not comparable, in either case.
  assert.equal(compareVersions('A', 'B'), null);
  assert.equal(compareVersions('1', 'a'), null);
});

test('normalizeVersion drops a leading build or version word', () => {
  assert.equal(normalizeVersion('Build 11305'), '11305');
  assert.equal(normalizeVersion('build11306'), '11306');
  assert.equal(normalizeVersion('BUILD  7'), '7');
  assert.equal(normalizeVersion('Version 1.2'), '1.2');
  assert.equal(normalizeVersion('version1.2'), '1.2');
  // A lone word stays, as a lone v stays; the v rule comes first.
  assert.equal(normalizeVersion('build'), 'build');
  assert.equal(normalizeVersion('version'), 'version');
  assert.equal(normalizeVersion('vbuild1.2'), 'vbuild1.2');
  assert.equal(normalizeVersion('11.3 build 11305'), '11.3 build 11305');
});

test('otherNumbering reads the two numberings', () => {
  // A build number typed against the version it is a build of, either way.
  assert.equal(otherNumbering('11305', '11.3'), true);
  assert.equal(otherNumbering('11.3', '11305'), true);
  assert.equal(otherNumbering('10509', '11.3'), true);
  assert.equal(otherNumbering('15.1.2', '2023.0.6'), true);
  // A year typed against an old small one is not in it: years follow small
  // numbers, that "no" stays. The other way round, a small version typed
  // against a year numbering is in it.
  assert.equal(otherNumbering('2023.1', '0.77'), false);
  assert.equal(otherNumbering('0.77', '2023.1'), true);
  // Two builds are one numbering; the line sits at 1000.
  assert.equal(otherNumbering('11305', '11306'), false);
  assert.equal(otherNumbering('1000', '999.1'), true);
  assert.equal(otherNumbering('999', '1000.0'), false); // one number only
  assert.equal(otherNumbering('999.1', '1000'), true);
  // Not text is never in another numbering.
  assert.equal(otherNumbering(null, '11.3'), false);
  assert.equal(otherNumbering('11.3', 5), false);
});

test('foreignNumbering reads another product numbering', () => {
  // Splunk Cloud 9.2.2403.100 against Enterprise 9.0.0: the third place holds
  // 2403 where the version holds a 0.
  assert.equal(foreignNumbering('9.2.2403.100', '9.0.0'), true);
  // Windows 10.0.26100.1 against 10.0.26100: the version is shorter there.
  assert.equal(foreignNumbering('10.0.26100.1', '10.0.26100'), false);
  // The first number is other_numbering business, not this one.
  assert.equal(foreignNumbering('9.0.0', '9.2.2403.100'), false);
  assert.equal(foreignNumbering('2024-10-05', '13'), false);
  // Not text is never flagged.
  assert.equal(foreignNumbering(null, '9.0.0'), false);
  assert.equal(foreignNumbering('9.2.2403.100', null), false);
});

test('answerVersion cleans the CPE writing of an answer', () => {
  assert.equal(answerVersion('12.3.2.4465.'), '12.3.2.4465');
  assert.equal(answerVersion('15.2\\(6\\)e0a'), '15.2(6)e0a');
  // The parentheses of the version notation stay.
  assert.equal(answerVersion('15.2(6)'), '15.2(6)');
  assert.equal(answerVersion('1.2.3~'), '1.2.3');
  assert.equal(answerVersion(''), '');
  // Anything that is not text is given back as it is.
  assert.equal(answerVersion(null), null);
  assert.equal(answerVersion(5), 5);
});

test('sameWalkLine reads the update walk line', () => {
  // A version of exactly two numbers reads one number wide: PostgreSQL goes
  // on from 14.23 to 14.24 and 14.25.
  assert.equal(sameWalkLine('14.24', '14.23'), true);
  assert.equal(sameWalkLine('14.2', '14.23'), true);
  assert.equal(sameWalkLine('15.1', '14.23'), false);
  // Every other version keeps the normal width.
  assert.equal(sameWalkLine('9.1.0', '9'), true);
  assert.equal(sameWalkLine('9.2.0', '9.1'), true); // two numbers: one wide
  assert.equal(sameWalkLine('10.0.20348.1001', '10.0.20348.1000'), true);
  assert.equal(sameWalkLine('10.0.20349.1', '10.0.20348.1000'), false);
  // An empty line names no line.
  assert.equal(sameWalkLine('14.24', ''), false);
  assert.equal(sameWalkLine('', '14.23'), false);
});

test('fixedInLine reads the repair in the version own line', () => {
  // Firefox ESR 140.12.0 against a CVE "before 140.12.0 and from 141 before
  // 152.0": the ESR line has its repair, whatever the other lines say.
  const end = (text, incl) => ({ end: text, end_incl: incl });
  assert.equal(fixedInLine('140.12.0', end('140.12.0', false)), true);
  assert.equal(fixedInLine('140.13.0', end('140.12.0', false)), true); // at or above
  assert.equal(fixedInLine('139.0', end('140.12.0', false)), false); // below
  assert.equal(fixedInLine('140.12.0', end('140.12.0', true)), false); // inclusive: no
  assert.equal(fixedInLine('140.12.0', end('141.0', false)), false); // another line
  assert.equal(fixedInLine('140.12.0', end('140.x', false)), false); // no whole first number
  assert.equal(fixedInLine('140.12.0', {}), false); // no end at all
  assert.equal(fixedInLine(null, end('140.12.0', false)), false);
});

test('judge keeps another numbering a maybe, never a wrong "no"', () => {
  const base = { version: '', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  // The exact field in another numbering: a maybe, never a "no".
  assert.equal(judge({ ...base, version: '11.3' }, '11305').verdict, 'maybe');
  assert.equal(judge({ ...base, version: '11.3' }, '11305').why, 'version');
  // The range limits in another numbering: the outside limit becomes unknown.
  assert.equal(judge({ ...base, start: '1.2', end: '1.3' }, '11305').verdict, 'maybe');
  assert.equal(judge({ ...base, end: '1.3' }, '11305').verdict, 'maybe');
  // Unless this row update is exactly the text typed: then it is affected.
  const upd = { ...base, version: '11.3', version_update: '11305' };
  assert.equal(judge(upd, '11305').verdict, 'affected');
  // A year numbering against an old small one stays a "no": years follow.
  assert.equal(judge({ ...base, version: '0.77' }, '2023.1').verdict, 'no');
});

test('the more precise exception works in the line of the field', () => {
  const exactRow = { version: '1.2', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  // 1.2 is only the beginning of 1.2.3: without context a maybe.
  assert.equal(judge(exactRow, '1.2.3').verdict, 'maybe');
  // The CVE lists the more precise 1.2.3 in the same line: outside.
  assert.equal(judge(exactRow, '1.2.3', new Set(['1.2.3'])).verdict, 'no');
  // A precise version in another line does not decide the beginning.
  assert.equal(judge(exactRow, '1.2.3', new Set(['9.9'])).verdict, 'maybe');
  // The field itself is never decided by the exception.
  assert.equal(judge(exactRow, '1.2', new Set(['1.2.3'])).verdict, 'affected');
});

test('better keeps the smaller fix even when the reason decides', () => {
  // The library takes the smaller fixed_in of the two when the reason does
  // not decide, so the answer names the first fix whatever the rows; when a
  // reason is earlier in the order that judgement wins outright, fix included.
  const a = { verdict: 'maybe', why: 'platform', fixed_in: '1.6', last_affected: null };
  const b = { verdict: 'maybe', why: 'update', fixed_in: '1.5', last_affected: null };
  // platform is earlier: it wins the reason, and the fix is the smaller one.
  assert.equal(better(a, b).why, 'platform');
  assert.equal(better(a, b).fixed_in, '1.5');
  // the other way round the winner keeps its own fix.
  assert.equal(better(b, a).why, 'platform');
  assert.equal(better(b, a).fixed_in, '1.6');
  // A maybe without a reason gives its place to the other.
  const bare = { verdict: 'maybe', why: null, fixed_in: null, last_affected: null };
  const full = { verdict: 'maybe', why: 'version', fixed_in: '2.0', last_affected: null };
  assert.equal(better(bare, full).why, 'version');
  assert.equal(better(full, bare).why, 'version');
});

test('the two bounds of the answer read the candidate as it is', () => {
  // The library reads fixed_in and last_affected without the "just past"
  // reading: past moves the range limits alone.
  const row = {
    version: '', version_update: '', start: '8.0.0', start_incl: true,
    end: '8.0.45', end_incl: true, platform: false,
  };
  // below the inclusive end the version is inside and the end is the last
  // affected version, at the candidate and just past it alike
  const here = judge(row, '8.0.40');
  const past = judge(row, '8.0.40', null, true);
  assert.equal(here.verdict, 'affected');
  assert.equal(here.last_affected, '8.0.45');
  assert.equal(past.verdict, 'affected');
  assert.equal(past.last_affected, '8.0.45');
  // at the end itself, just past it the version is outside and the bounds go
  const atEnd = judge(row, '8.0.45', null, true);
  assert.equal(atEnd.verdict, 'no');
  assert.equal(atEnd.fixed_in, null);
  assert.equal(atEnd.last_affected, null);
  // An exact version field still reads equal at the candidate.
  const exact = { version: '1.0', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  assert.equal(judge(exact, '1.0', null, true).verdict, 'affected');
});

// Affects rows of the NTP product, the shape the data files hold for 4.2.8
// (CVE-2016-7427 names the patches p6, p7 and p8; CVE-2023-26551 names p15).
const ntpRow = (update) => ({
  version: '4.2.8',
  version_update: update,
  start: '',
  start_incl: false,
  end: '',
  end_incl: false,
  platform: false,
});

test('patchSplit reads the base and the patch of a version', () => {
  // "base p<n>": the letter p in any case, any or no separator, at most 9
  // digits; the base ends in a number.
  assert.deepEqual(patchSplit('9.7p1'), { base: '9.7', patch: 1 });
  assert.deepEqual(patchSplit('4.2.8p15'), { base: '4.2.8', patch: 15 });
  assert.deepEqual(patchSplit('2.4.7-p3'), { base: '2.4.7', patch: 3 });
  assert.deepEqual(patchSplit('13.2-P4'), { base: '13.2', patch: 4 });
  assert.deepEqual(patchSplit('2.4.6_p2'), { base: '2.4.6', patch: 2 });
  assert.deepEqual(patchSplit('21.1.1P1'), { base: '21.1.1', patch: 1 });
  // Leading zeros in the patch read as the number they name.
  assert.deepEqual(patchSplit('9.7p01'), { base: '9.7', patch: 1 });
  // Nine digits is the limit; ten is no patch.
  assert.deepEqual(patchSplit('1p123456789'), { base: '1', patch: 123456789 });
  assert.equal(patchSplit('1p1234567890'), null);
  // A base that ends in no digit is no mark of this form: "jakarta-p6" is a
  // word and a number, not a version and a patch.
  assert.equal(patchSplit('jakarta-p6'), null);
  assert.equal(patchSplit('jakarta.p1'), null);
  // A mark whose letters are not p is not of this form ("sp21" is its own).
  assert.equal(patchSplit('sp21'), null);
  assert.equal(patchSplit('patch21'), null);
  assert.equal(patchSplit('4rc1'), null);
  // Not text, empty, or only a number: no mark.
  assert.equal(patchSplit(null), null);
  assert.equal(patchSplit(5), null);
  assert.equal(patchSplit(''), null);
  assert.equal(patchSplit('   '), null);
  assert.equal(patchSplit('123'), null);
  assert.equal(patchSplit('p1'), null); // nothing before the p: no base
});

test('patchUpdate reads the patch an update names', () => {
  // "p<n>" or "patch<n>", any case, at most 9 digits, leading zeros ignored.
  assert.deepEqual(patchUpdate('p3'), { kind: 'p', n: 3 });
  assert.deepEqual(patchUpdate('P02'), { kind: 'p', n: 2 });
  assert.deepEqual(patchUpdate('patch3'), { kind: 'p', n: 3 });
  assert.deepEqual(patchUpdate('patch007'), { kind: 'p', n: 7 });
  // "p<n>-<something>" is the form with a mark after the number.
  assert.deepEqual(patchUpdate('p2-rc1'), { kind: 'p-suffix', n: 2 });
  assert.deepEqual(patchUpdate('p1-beta1'), { kind: 'p-suffix', n: 1 });
  assert.deepEqual(patchUpdate('patch1-4'), { kind: 'p-suffix', n: 1 });
  // Any other update names no patch, and ten digits is past the limit.
  assert.equal(patchUpdate('rc1'), null);
  assert.equal(patchUpdate('sp1'), null);
  assert.equal(patchUpdate('u2'), null);
  assert.equal(patchUpdate('p1234567890'), null);
  assert.equal(patchUpdate('p2-'), null); // nothing after the mark
  assert.equal(patchUpdate(''), null);
  assert.equal(patchUpdate(null), null);
  assert.equal(patchUpdate(5), null);
});

test('patchedBases gathers the bases one CVE names a patch of', () => {
  // An exact row whose update is "p<n>" or "patch<n>" names a patch of its
  // version: the version text is the gathered base.
  assert.deepEqual(
    [...patchedBases([ntpRow('p6'), ntpRow('p7'), ntpRow('p8')])],
    ['4.2.8']
  );
  assert.deepEqual([...patchedBases([ntpRow('patch3')])], ['4.2.8']);
  assert.deepEqual([...patchedBases([ntpRow('P02')])], ['4.2.8']);
  // A row without an update, and a row whose update carries a mark after the
  // number, name no patch.
  assert.deepEqual([...patchedBases([ntpRow('')])], []);
  assert.deepEqual([...patchedBases([ntpRow('p2-rc1')])], []);
  assert.deepEqual([...patchedBases([ntpRow('rc1')])], []);
  // A row with a range names none, even with a p update.
  const ranged = { version: '4.2.8', version_update: 'p6', start: '', start_incl: false, end: '4.3', end_incl: false, platform: false };
  assert.deepEqual([...patchedBases([ranged])], []);
  // An empty version field names none.
  assert.deepEqual([...patchedBases([{ version: '', version_update: 'p6', start: '', start_incl: false, end: '', end_incl: false, platform: false }])], []);
});

test('judge reads a version with a patch against the rows', () => {
  // The NTP named rows: 4.2.8p1 is below the patches p6, p7 and p8, so it is a
  // maybe (reason update), never a wrong "no"; 4.2.8p15 is above them, a "no".
  const below = judge(ntpRow('p6'), '4.2.8p1');
  assert.equal(below.verdict, 'maybe');
  assert.equal(below.why, 'update');
  assert.equal(judge(ntpRow('p7'), '4.2.8p1').why, 'update');
  assert.equal(judge(ntpRow('p8'), '4.2.8p1').why, 'update');
  const above = judge(ntpRow('p6'), '4.2.8p15');
  assert.equal(above.verdict, 'no');
  assert.equal(judge(ntpRow('p8'), '4.2.8p15').verdict, 'no');
  // The same patch number is inside, and the update is the patch it carries.
  const same = judge(ntpRow('p15'), '4.2.8p15');
  assert.equal(same.verdict, 'affected');
  assert.equal(same.why, null);
  // A lower patch than the row's is still a maybe, reason update.
  assert.equal(judge(ntpRow('p15'), '4.2.8p1').why, 'update');
  // Leading zeros in the patch read as the number: p01 is p1.
  assert.equal(judge(ntpRow('p1'), '4.2.8p01').verdict, 'affected');

  // An update "p<n>-<something>": above is outside, the same or a lower number
  // is a maybe, reason update.
  assert.equal(judge(ntpRow('p2-rc1'), '4.2.8p3').verdict, 'no');
  assert.equal(judge(ntpRow('p2-rc1'), '4.2.8p2').why, 'update');
  assert.equal(judge(ntpRow('p2-rc1'), '4.2.8p1').why, 'update');

  // No update: outside when the same CVE names a patch of this base in an
  // exact row of its own (the gathered patched_bases), else a maybe, version.
  assert.equal(judge(ntpRow(''), '4.2.8p1').verdict, 'maybe');
  assert.equal(judge(ntpRow(''), '4.2.8p1').why, 'version');
  const patched = new Set(['4.2.8']);
  assert.equal(judge(ntpRow(''), '4.2.8p1', null, false, patched).verdict, 'no');
  // A gathered base that is not this base changes nothing.
  assert.equal(judge(ntpRow(''), '4.2.8p1', null, false, new Set(['9.9'])).why, 'version');

  // Any other update, or a version that is not the base: the rules above
  // answer, unchanged.
  assert.equal(judge(ntpRow('rc1'), '4.2.8p1').why, 'update');
  // An exact row whose version itself carries the patch: the patch rule does
  // not reach it, the rules above compare it (4.2.8p1 is below 4.2.8p15).
  const patchRow = { version: '4.2.8p15', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
  assert.equal(judge(patchRow, '4.2.8p1').verdict, 'no');
  assert.equal(judge(patchRow, '4.2.8p15').verdict, 'affected');

  // A range whose end equals the base: excluded is outside (base+patch comes
  // after the base), included is inside unknown.
  const endExcl = { version: '', version_update: '', start: '', start_incl: false, end: '10.6', end_incl: false, platform: false };
  assert.equal(judge(endExcl, '10.6p2').verdict, 'no');
  const endIncl = { version: '', version_update: '', start: '', start_incl: false, end: '10.6', end_incl: true, platform: false };
  assert.equal(judge(endIncl, '10.6p2').verdict, 'maybe');
  assert.equal(judge(endIncl, '10.6p2').why, 'version');
  // A range whose start equals the base, inclusive or excluded, is met.
  const startIncl = { version: '', version_update: '', start: '10.6', start_incl: true, end: '', end_incl: false, platform: false };
  assert.equal(judge(startIncl, '10.6p2').verdict, 'affected');
  const startExcl = { version: '', version_update: '', start: '10.6', start_incl: false, end: '', end_incl: false, platform: false };
  assert.equal(judge(startExcl, '10.6p2').verdict, 'affected');

  // A platform row stays a maybe unless the patch rule puts it outside.
  const platBelow = { version: '4.2.8', version_update: 'p6', start: '', start_incl: false, end: '', end_incl: false, platform: true };
  assert.equal(judge(platBelow, '4.2.8p1').verdict, 'maybe');
  assert.equal(judge(platBelow, '4.2.8p1').why, 'platform');
  const platAbove = { version: '4.2.8', version_update: 'p6', start: '', start_incl: false, end: '', end_incl: false, platform: true };
  assert.equal(judge(platAbove, '4.2.8p15').verdict, 'no');
});

test('packageBase reads the version before a package hyphen', () => {
  // a hyphen followed by a digit: the part from it on is the number of the
  // package, not of the program
  assert.equal(packageBase('2.4.52-1ubuntu4'), '2.4.52');
  assert.equal(packageBase('2.4.52-1ubuntu4.7'), '2.4.52');
  assert.equal(packageBase('2.4.52-1'), '2.4.52');
  assert.equal(packageBase('2.4.52-2+deb11u1'), '2.4.52');
  assert.equal(packageBase('2.4.52-3.el9_1.2'), '2.4.52');
  assert.equal(packageBase('2.4.52-1~deb12u1'), '2.4.52');
  assert.equal(packageBase('8.9p1-3ubuntu0.6'), '8.9p1');
  assert.equal(packageBase('13.1-49.15'), '13.1');
  // a patch mark (a letter after the hyphen), a longer number, a letter and a
  // plain version give none
  assert.equal(packageBase('2.4.7-p3'), null);
  assert.equal(packageBase('5.2.14.1'), null);
  assert.equal(packageBase('1.0.2k'), null);
  assert.equal(packageBase('2.4.52'), null);
  // a date at the beginning: its hyphens are part of it; when a digit stands
  // right after the day, the date stops before it ("2026-02-051")
  assert.equal(packageBase('2024-10-05'), null);
  assert.equal(packageBase('2024-10'), null);
  assert.equal(packageBase('2026-02-051'), '2026-02');
  // "2024.1-2" carries no date and gives 2024.1
  assert.equal(packageBase('2024.1-2'), '2024.1');
  // a text that begins with the hyphen has no base, one that ends in it has
  // no hyphen before a digit, and not text is null
  assert.equal(packageBase('-1ubuntu4'), null);
  assert.equal(packageBase('2.4.52-'), null);
  assert.equal(packageBase(null), null);
  assert.equal(packageBase(5), null);
});

// The table of the library: the versions of 2.4.52 against its three rows. The
// packaged versions (the part from the first hyphen before a digit on is the
// number of the package) are a maybe with reason update at the inclusive end
// and at the exact row, and a no at the exclusive end; "2.4.52-1" is the one
// whose extension is a whole number, so the exact row leaves it a maybe,
// reason version. The texts without a package part answer as before.
const tableEndIncl = { version: '', version_update: '', start: '', start_incl: false, end: '2.4.52', end_incl: true, platform: false };
const tableEndExcl = { version: '', version_update: '', start: '', start_incl: false, end: '2.4.52', end_incl: false, platform: false };
const tableExact = { version: '2.4.52', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };

test('the judge answers the library table of the package versions', () => {
  const rows = [
    // [text, at the inclusive end, at the exclusive end, at the exact row]
    ['2.4.52-1ubuntu4', ['maybe', 'update'], ['no', null], ['maybe', 'update']],
    ['2.4.52-1ubuntu4.7', ['maybe', 'update'], ['no', null], ['maybe', 'update']],
    ['2.4.52-1', ['maybe', 'update'], ['no', null], ['maybe', 'version']],
    ['2.4.52-2+deb11u1', ['maybe', 'update'], ['no', null], ['maybe', 'update']],
    ['2.4.52-3.el9_1.2', ['maybe', 'update'], ['no', null], ['maybe', 'update']],
    ['2.4.52-1~deb12u1', ['maybe', 'update'], ['no', null], ['maybe', 'update']],
    ['2.4.52', ['affected', null], ['no', null], ['affected', null]],
    ['2.4.52.1', ['no', null], ['no', null], ['maybe', 'version']],
    ['2.4.52a', ['no', null], ['no', null], ['no', null]],
    ['2.4.51-9', ['affected', null], ['affected', null], ['no', null]],
    ['2.4.53-1', ['no', null], ['no', null], ['no', null]],
  ];
  for (const [text, incl, excl, exactWant] of rows) {
    const a = judge(tableEndIncl, text);
    assert.deepEqual([a.verdict, a.why], incl, text + ' at the inclusive end');
    const b = judge(tableEndExcl, text);
    assert.deepEqual([b.verdict, b.why], excl, text + ' at the exclusive end');
    const c = judge(tableExact, text);
    assert.deepEqual([c.verdict, c.why], exactWant, text + ' at the exact row');
  }
  // a platform row answers the package rule with the platform reason
  const plat = { ...tableEndIncl, platform: true };
  assert.deepEqual([judge(plat, '2.4.52-1ubuntu4').verdict, judge(plat, '2.4.52-1ubuntu4').why], ['maybe', 'platform']);
});

test('the judge answers the rows that write a version with a package hyphen', () => {
  // NetScaler: from 13.1 to before 13.1-49.15; the row writes the packaged
  // version with such a hyphen, and it counts as its maker does: it decides
  const netscaler = { version: '', version_update: '', start: '13.1', start_incl: true, end: '13.1-49.15', end_incl: false, platform: false };
  assert.equal(judge(netscaler, '13.1-49.13').verdict, 'affected');
  assert.equal(judge(netscaler, '13.1-51.15').verdict, 'no');
  // ImageMagick: end 7.1.1-15 inclusive; 7.1.1-20 packages the version the
  // row names with the hyphen, and it stands above it: a no
  const imagemin = { version: '', version_update: '', start: '', start_incl: false, end: '7.1.1-15', end_incl: true, platform: false };
  assert.equal(judge(imagemin, '7.1.1-20').verdict, 'no');
  // Synology: from 7.1 to before 7.1.1-42962; the packaged 7.1 is inside, the
  // packaged 7.1.1 is the end the row writes, and 7.2 is above both
  const synology = { version: '', version_update: '', start: '7.1', start_incl: true, end: '7.1.1-42962', end_incl: false, platform: false };
  const syn = judge(synology, '7.1-42661');
  assert.deepEqual([syn.verdict, syn.why], ['maybe', 'update']);
  assert.equal(judge(synology, '7.1.1-42962').verdict, 'no');
  assert.equal(judge(synology, '7.2-64570').verdict, 'no');
});

test('a date carries no package base and an above judgement knows none', () => {
  // "2024-10-05" is a date and its hyphens are part of it: the row answers as
  // before the rule
  const range = { version: '', version_update: '', start: '2023', start_incl: true, end: '2024', end_incl: true, platform: false };
  assert.equal(judge(range, '2024-10-05').verdict, 'no');
  // an above judgement knows no package part: the packaged version at the
  // candidate is outside the inclusive end, as before
  assert.equal(judge(tableEndIncl, '2.4.52-1ubuntu4', null, true).verdict, 'no');
});

// A model number is not a version: the rule of the library, word for word.
// The shape, the year, the known comparison and the edges.

test('isModelNumber reads the shape of a model number', () => {
  // one number of 2 to 6 digits, at most two letters behind it and at most "-"
  // and one letter after that: these are models (known 8, a small first number)
  for (const text of ['60F', '9300', '410', '2000s', '5506-x', '61F-b', '100f', '30E']) {
    assert.equal(isModelNumber(text, 8), true, text + ' is a model');
  }
  // a dot, a second number or another sign makes it a version
  for (const text of ['9.0', '22h2', '8u351', '2024-10-05', '1.2.3', '8.0.1', '7p1', '10.0.26100.1000']) {
    assert.equal(isModelNumber(text, 8), false, text + ' is a version');
  }
  // one digit is no model number of 2 to 6 digits
  assert.equal(isModelNumber('7', 8), false);
  assert.equal(isModelNumber('0', 8), false);
});

test('isModelNumber reads a bare number from 1990 to 2100 as a year', () => {
  // a bare number in the range is a year and no model, whatever the known
  for (const text of ['2023', '1990', '2100', '2019', '2000']) {
    assert.equal(isModelNumber(text, 8), false, text + ' is a year');
    assert.equal(isModelNumber(text, 0), false, text + ' is a year at the gate');
  }
  // the same number with a letter is a model form, not a year
  assert.equal(isModelNumber('2000s', 8), true);
  assert.equal(isModelNumber('2023a', 8), true);
  // just outside the range is no year
  assert.equal(isModelNumber('1989', 0), true); // 1989 >= 20 at the gate
  assert.equal(isModelNumber('2101', 8), true); // subject to the known below
});

test('isModelNumber compares the first number with the known', () => {
  // 60 against 8 is a model: more than twice (16) and at least 20 above
  assert.equal(isModelNumber('60', 8), true);
  assert.equal(isModelNumber('60F', 8), true);
  // 19c against 23, 170 against 159 and 30 against 21 are versions
  assert.equal(isModelNumber('19c', 23), false);
  assert.equal(isModelNumber('170', 159), false);
  assert.equal(isModelNumber('30', 21), false);
  // the boundary: 28 against 8 is a model (28 - 8 = 20), 27 against 8 is not
  assert.equal(isModelNumber('28', 8), true);
  assert.equal(isModelNumber('27', 8), false);
  // more than twice, but less than 20 above: 25 against 10 (25 - 10 = 15)
  assert.equal(isModelNumber('25', 10), false);
  // a known that is not a number is no model
  assert.equal(isModelNumber('60F', null), false);
  assert.equal(isModelNumber('60F', undefined), false);
  assert.equal(isModelNumber('60F', '8'), false);
});

test('isModelNumber strips a leading v with the normalizeVersion helper', () => {
  assert.equal(isModelNumber('v100f', 8), true);
  assert.equal(isModelNumber('V60F', 8), true);
  assert.equal(isModelNumber('v60F', 8), true);
});

test('isModelNumber answers false for no text, empty and a huge digit run', () => {
  assert.equal(isModelNumber(null, 8), false);
  assert.equal(isModelNumber(undefined, 8), false);
  assert.equal(isModelNumber(123, 8), false);
  assert.equal(isModelNumber('', 8), false);
  assert.equal(isModelNumber('   ', 8), false);
  // a 5,000 digit text is no number of 2 to 6 digits, and it never raises
  const huge = '9'.repeat(5000);
  assert.equal(isModelNumber(huge, 8), false);
  assert.equal(isModelNumber(huge, 0), false);
  // never raises on odd known values
  assert.equal(isModelNumber('60F', NaN), false);
  assert.equal(isModelNumber('60F', Infinity), false);
});

test('isModelNumber at the gate (known 0) is the cheap shape and year check', () => {
  // the gate passes a model-shaped text of 20 or more and no year
  assert.equal(isModelNumber('60F', 0), true);
  assert.equal(isModelNumber('27', 0), true);
  assert.equal(isModelNumber('2000s', 0), true);
  assert.equal(isModelNumber('7', 0), false); // one digit
  assert.equal(isModelNumber('9.0', 0), false); // a version
  assert.equal(isModelNumber('2023', 0), false); // a year
  assert.equal(isModelNumber('15', 0), false); // below 20
});