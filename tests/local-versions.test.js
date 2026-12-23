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
  sameWalkLine,
  fixedInLine,
  answerVersion,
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