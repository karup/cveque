// The address reader: pure functions, tested without a browser and without a
// network. A pasted line is a GitHub address or it is left in the rest.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readRepoLines, accountOfLine } from '../site/repos/address.js';

// A repo entry is {owner, name, ref, key, line}. These helpers keep the cases
// short.
function one(text) {
  const out = readRepoLines(text);
  assert.equal(out.repos.length, 1, 'one repo in: ' + JSON.stringify(text));
  assert.equal(out.rest, '');
  return out.repos[0];
}

test('a name and its version from a banner is no repo', () => {
  for (const line of ['nginx/1.18.0', 'OpenSSH/9.6p1', 'Apache/2.4.41', 'app/v1.2']) {
    assert.deepEqual(readRepoLines(line).repos, [], line);
  }
  assert.equal(one('gabrielecirulli/2048').key, 'gabrielecirulli/2048');
  assert.equal(one('github.com/a/1.18.0').name, '1.18.0');
});

test('a bare owner/name is a repo and the ref is null', () => {
  const r = one('apache/log4j');
  assert.equal(r.owner, 'apache');
  assert.equal(r.name, 'log4j');
  assert.equal(r.ref, null);
  assert.equal(r.key, 'apache/log4j');
  assert.equal(r.line, 'apache/log4j');
  // spaces around the line and empty lines do not matter
  assert.equal(one('  apache/log4j  ').line, 'apache/log4j');
  const out = readRepoLines('\n\napache/log4j\n\n');
  assert.equal(out.repos.length, 1);
  assert.equal(out.rest, '');
});

test('owner/name@ref keeps the ref, and the ref may hold a slash', () => {
  const r = one('apache/log4j@v2.20');
  assert.equal(r.ref, 'v2.20');
  assert.equal(r.key, 'apache/log4j@v2.20');
  // a ref after the @ may hold a /
  const branch = one('apache/log4j@feature/x');
  assert.equal(branch.ref, 'feature/x');
  assert.equal(branch.key, 'apache/log4j@feature/x');
  // an empty ref after the @ is no ref: the line is not a repo
  assert.deepEqual(readRepoLines('apache/log4j@'), { repos: [], rest: 'apache/log4j@' });
});

test('the github.com shapes are read, with and without a scheme', () => {
  const expected = { owner: 'apache', name: 'log4j', ref: null };
  for (const line of [
    'github.com/apache/log4j',
    'https://github.com/apache/log4j',
    'http://github.com/apache/log4j',
    'https://www.github.com/apache/log4j',
    'www.github.com/apache/log4j',
    'https://github.com/apache/log4j.git',
    'https://github.com/apache/log4j/',
    'https://github.com/apache/log4j?tab=readme',
    'https://github.com/apache/log4j#readme',
    'https://github.com/apache/log4j.git/tree/main',
  ]) {
    const r = one(line);
    assert.equal(r.owner, expected.owner, line);
    assert.equal(r.name, expected.name, line);
    assert.equal(r.ref, line.endsWith('/tree/main') ? 'main' : null, line);
  }
  // the scp shape
  const scp = one('git@github.com:apache/log4j.git');
  assert.equal(scp.owner, 'apache');
  assert.equal(scp.name, 'log4j');
  assert.equal(scp.ref, null);
});

test('a github.com link may carry an @ref', () => {
  const r = one('https://github.com/owner/name@v1.2');
  assert.equal(r.owner, 'owner');
  assert.equal(r.name, 'name');
  assert.equal(r.ref, 'v1.2');
  assert.equal(r.key, 'owner/name@v1.2');
  // the plain github.com shape too, and a .git end with an @ref
  assert.equal(one('github.com/owner/name@v2').ref, 'v2');
  assert.equal(one('https://github.com/owner/name.git@v3').ref, 'v3');
  // everything after the @ is the ref, as in the short shape: a branch may hold a /
  assert.equal(one('https://github.com/owner/name@feature/x').ref, 'feature/x');
});

test('tree, commit and releases/tag give a ref, blob and tree with a path too', () => {
  assert.equal(one('github.com/apache/log4j/tree/main').ref, 'main');
  assert.equal(one('github.com/apache/log4j/commit/5a1b2c3d').ref, '5a1b2c3d');
  assert.equal(one('github.com/apache/log4j/releases/tag/v1.0').ref, 'v1.0');
  // a tag may hold a /: everything after the tag is the ref
  assert.equal(one('github.com/apache/log4j/releases/tag/pkg/v1.2').ref, 'pkg/v1.2');
  // blob and tree take the first segment as the ref, the rest is a path
  assert.equal(one('github.com/apache/log4j/blob/main/README.md').ref, 'main');
  assert.equal(one('github.com/apache/log4j/tree/main/src').ref, 'main');
  // a ref with a / in a link is percent encoded
  assert.equal(one('github.com/apache/log4j/tree/feature%2Fx').ref, 'feature/x');
  assert.equal(one('github.com/apache/log4j/blob/pkg%2Fv1.2/a.js').ref, 'pkg/v1.2');
});

test('another page of the repo is the repo without a ref', () => {
  assert.equal(one('github.com/apache/log4j/issues/3').ref, null);
  assert.equal(one('https://github.com/apache/log4j/pull/7').ref, null);
  assert.equal(one('github.com/apache/log4j/wiki/Home').ref, null);
  assert.equal(one('github.com/apache/log4j/releases').ref, null);
});

test('the owner and the name follow their rules', () => {
  // the owner: at most 39, no - at the start or the end
  assert.equal(one('a'.repeat(39) + '/log4j').owner, 'a'.repeat(39));
  assert.equal(readRepoLines('a'.repeat(40) + '/log4j').repos.length, 0);
  assert.equal(readRepoLines('-apache/log4j').repos.length, 0);
  assert.equal(readRepoLines('apache-/log4j').repos.length, 0);
  // the name: at most 100, never "." or ".."
  assert.equal(one('apache/' + 'n'.repeat(100)).name, 'n'.repeat(100));
  assert.equal(readRepoLines('apache/' + 'n'.repeat(101)).repos.length, 0);
  assert.equal(readRepoLines('apache/.').repos.length, 0);
  assert.equal(readRepoLines('apache/..').repos.length, 0);
  // a name may hold . - _
  assert.equal(one('apache/my_repo.js-x').name, 'my_repo.js-x');
});

test('a ref that is no ref makes the whole line no repo', () => {
  const bad = [
    'apache/log4j@feat ure', // a space
    'apache/log4j@feat..ure', // ..
    'apache/log4j@feat\u0001ure', // a control character
    'apache/log4j@feat~ure',
    'apache/log4j@feat^ure',
    'apache/log4j@feat:ure',
    'apache/log4j@feat?ure',
    'apache/log4j@feat*ure',
    'apache/log4j@feat[ure',
    'apache/log4j@feat\\ure',
    'apache/log4j@feat`ure',
    'apache/log4j@' + 'a'.repeat(201), // longer than 200
  ];
  for (const line of bad) {
    assert.deepEqual(readRepoLines(line), { repos: [], rest: line }, line);
  }
  // 200 is still a ref
  assert.equal(one('apache/log4j@' + 'a'.repeat(200)).ref, 'a'.repeat(200));
});

test('the key lowercases the owner and the name, and the same key once', () => {
  const r = one('Apache/Log4j');
  assert.equal(r.key, 'apache/log4j');
  assert.equal(r.owner, 'Apache', 'the entry keeps the spelling it was given');
  // the same key twice gives one entry and the first spelling stays
  const out = readRepoLines('Apache/Log4j\napache/log4j\nGITHUB.COM/apache/log4j');
  assert.equal(out.repos.length, 1);
  assert.equal(out.repos[0].line, 'Apache/Log4j');
  // a different ref is a different key
  assert.equal(readRepoLines('apache/log4j\napache/log4j@main').repos.length, 2);
});

test('CVE ids and mistakes stay in the rest, in order', () => {
  const text = 'CVE-2021-44228\napache/log4j\nthis is not an address\n1/2/3\nCVE-2024-3094';
  const out = readRepoLines(text);
  assert.equal(out.repos.length, 1);
  assert.equal(out.rest, 'CVE-2021-44228\nthis is not an address\n1/2/3\nCVE-2024-3094');
});

test('a date and a word pair are told from a repo', () => {
  // digits on both sides: a date, not a repo
  assert.deepEqual(readRepoLines('12/2024'), { repos: [], rest: '12/2024' });
  // letters on both sides: a repo, and the answer will be "not found"
  assert.equal(one('and/or').owner, 'and');
  // digits on one side only: still a repo
  assert.equal(one('12/abc').owner, '12');
  assert.equal(one('abc/456').name, '456');
  // three segments are never a repo
  assert.deepEqual(readRepoLines('1/2/3'), { repos: [], rest: '1/2/3' });
});

test('an empty text and a broken input never throw', () => {
  assert.deepEqual(readRepoLines(''), { repos: [], rest: '' });
  assert.deepEqual(readRepoLines('\n\n  \n'), { repos: [], rest: '' });
  assert.deepEqual(readRepoLines(null), { repos: [], rest: '' });
  assert.deepEqual(readRepoLines(undefined), { repos: [], rest: '' });
  // Windows line ends are read like any others
  const out = readRepoLines('apache/log4j\r\nCVE-2021-44228\r\nspring-projects/spring-boot\r\n');
  assert.equal(out.repos.length, 2);
  assert.equal(out.rest, 'CVE-2021-44228');
  // a lone \r ends a line too
  assert.equal(readRepoLines('apache/log4j\rCVE-2021-44228').repos.length, 1);
  // CVE ids with a slash between them, or the end of a range, are no repo
  for (const line of ['CVE-2021-44228/CVE-2020-1472', 'cve-2021-44228/45046', 'CVE-2021-44228/log4j']) {
    assert.deepEqual(readRepoLines(line), { repos: [], rest: line });
  }
  // a repo named after a CVE still is one, and so is a full address
  assert.equal(readRepoLines('someone/CVE-2021-44228').repos.length, 1);
  assert.equal(readRepoLines('https://github.com/CVE-2021-44228/poc').repos.length, 1);
  // a leading BOM does not hide the first line
  assert.equal(one('\ufeffapache/log4j').owner, 'apache');
});

test('1 MB of hard text is read in linear time', () => {
  const budget = 10000;
  let began = Date.now();
  // one very long line that is no repo: scanned once, then left in the rest
  began = Date.now();
  const long = readRepoLines('a'.repeat(1000000));
  assert.equal(long.repos.length, 0);
  assert.equal(long.rest.length, 1000000);
  assert.ok(Date.now() - began < budget, 'long line: ' + (Date.now() - began) + 'ms');
  // a long run of slashes: every line fails fast, no slow step
  began = Date.now();
  const slashes = readRepoLines('a/'.repeat(500000));
  assert.equal(slashes.repos.length, 0);
  assert.ok(Date.now() - began < budget, 'slash run: ' + (Date.now() - began) + 'ms');
  // a long run of percent signs: the decoder gives up at once
  began = Date.now();
  readRepoLines('github.com/a/b/tree/' + '%'.repeat(1000000));
  assert.ok(Date.now() - began < budget, 'percent run: ' + (Date.now() - began) + 'ms');
  // a long dash run: the owner length check stops the pattern before it runs
  began = Date.now();
  readRepoLines('a' + '-'.repeat(999990) + '!/log4j');
  assert.ok(Date.now() - began < budget, 'dash run: ' + (Date.now() - began) + 'ms');
  // a million short lines: each is read once and the rest is kept
  began = Date.now();
  const many = 'CVE-2021-44228\n'.repeat(80000); // about 1.4 MB
  const big = readRepoLines(many);
  assert.equal(big.repos.length, 0);
  assert.equal(big.rest.split('\n').length, 80000);
  assert.ok(Date.now() - began < budget, 'many lines: ' + (Date.now() - began) + 'ms');
});

test('a github.com address that names an account is read as one', () => {
  // the account page of php, in the shapes a person pastes
  for (const line of [
    'https://github.com/php',
    'github.com/php',
    'github.com/php/',
    'www.github.com/php',
    'http://github.com/php',
    'github.com/php?tab=repositories',
    'github.com/php#readme',
  ]) {
    assert.equal(accountOfLine(line), 'php', line);
  }
  // the orgs page names the account too, and is no repo line
  assert.equal(accountOfLine('github.com/orgs/php'), 'php');
  assert.equal(accountOfLine('https://github.com/orgs/php/repositories'), 'php');
  assert.deepEqual(readRepoLines('github.com/orgs/php/repositories'), {
    repos: [],
    rest: 'github.com/orgs/php/repositories',
  });
  assert.deepEqual(readRepoLines('github.com/orgs/php'), { repos: [], rest: 'github.com/orgs/php' });
  // an owner that fails the owner rule names no account
  assert.equal(accountOfLine('github.com/-php'), null);
  assert.equal(accountOfLine('github.com/' + 'a'.repeat(40)), null);
  // the pages of GitHub itself are no accounts
  for (const page of [
    'about',
    'features',
    'pricing',
    'login',
    'settings',
    'topics',
    'trending',
    'marketplace',
    'explore',
    'search',
    'sponsors',
    'notifications',
  ]) {
    assert.equal(accountOfLine('github.com/' + page), null, page);
  }
  // a bare word, a repo line, another host and a CVE id name no account
  assert.equal(accountOfLine('php'), null);
  assert.equal(accountOfLine('github.com/php/x'), null);
  assert.equal(accountOfLine('gitlab.com/php'), null);
  assert.equal(accountOfLine('CVE-2021-44228'), null);
  assert.equal(accountOfLine(''), null);
  assert.equal(accountOfLine(null), null);
  assert.equal(accountOfLine(undefined), null);
});