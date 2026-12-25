// Task 64: the name as people write it, and the "also …" note of a joined
// product search hit. Pure functions, so they are tested without a browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { prettyName, joinedNamesText, idName, fromIds, rowProductName } from '../site/env-page/names.js';

test('prettyName reads the slugs of the data as people write them', () => {
  assert.equal(prettyName('tomcat_native'), 'Tomcat Native');
  assert.equal(prettyName('apache'), 'Apache');
  assert.equal(prettyName('sudo'), 'Sudo');
  // the words their makers write with a capital or a case of their own
  assert.equal(prettyName('openssl'), 'OpenSSL');
  assert.equal(prettyName('postgresql'), 'PostgreSQL');
  assert.equal(prettyName(''), '');
  assert.equal(prettyName(null), '');
});

test('joinedNamesText shows the other names of a joined group', () => {
  // the sudo group of the real data: the hit is "Sudo", the other names are
  // Todd Miller's sudo and the plain sudo:sudo, which reads as the name itself
  // and is left out, so the note says the one name that adds something
  const hit = { product: 'sudo', also: ['todd_miller:sudo', 'sudo:sudo'] };
  assert.equal(joinedNamesText(hit), 'also Todd Miller Sudo');
});

test('joinedNamesText shows at most two names, then the rest as a count', () => {
  const hit = {
    product: 'widget',
    also: ['a:one', 'b:two', 'c:three', 'd:four', 'e:five'],
  };
  assert.equal(joinedNamesText(hit), 'also A One, B Two and 3 more');
  const three = { product: 'widget', also: ['a:one', 'b:two', 'c:three'] };
  assert.equal(joinedNamesText(three), 'also A One, B Two and 1 more');
  const two = { product: 'widget', also: ['a:one', 'b:two'] };
  assert.equal(joinedNamesText(two), 'also A One, B Two');
});

test('joinedNamesText is nothing when the words are the name or there are none', () => {
  // a name that reads as the hit's own name is left out, and with nothing left
  // the note is empty
  assert.equal(joinedNamesText({ product: 'sudo', also: ['sudo:sudo'] }), '');
  assert.equal(joinedNamesText({ product: 'sudo', also: ['sudo'] }), '');
  // no also at all, or an empty one: nothing
  assert.equal(joinedNamesText({ product: 'sudo' }), '');
  assert.equal(joinedNamesText({ product: 'sudo', also: [] }), '');
  assert.equal(joinedNamesText(null), '');
});

test('idName writes the name the search writes for a product id', () => {
  // the product begins with the vendor's name: the product on its own, never
  // the raw id twice (task 73)
  assert.equal(idName('linux', 'linux_kernel'), 'Linux Kernel');
  assert.equal(idName('linux', 'linux_kernel_rt'), 'Linux Kernel Rt');
  // it does not: the vendor in brackets, as the search does (its own name
  // table writes GNU)
  assert.equal(idName('gnu', 'glibc'), 'Glibc (GNU)');
  assert.equal(idName('apache', 'tomcat'), 'Tomcat (Apache)');
  // one side only, and neither
  assert.equal(idName(null, 'linux_kernel'), 'Linux Kernel');
  assert.equal(idName('linux', null), 'Linux');
  assert.equal(idName(null, null), '');
});

test('fromIds tells a product id from a name the data gives in words', () => {
  assert.equal(fromIds('linux', 'linux_kernel'), true);
  assert.equal(fromIds('gnu', 'glibc'), true);
  // a name the data gives in words, as CISA writes it, is not an id
  assert.equal(fromIds('Linux', 'Kernel'), false);
  assert.equal(fromIds('Red Hat', 'Polkit'), false);
  assert.equal(fromIds('OpenSSL', 'OpenSSL'), false);
  // one side missing is not a pair of id halves
  assert.equal(fromIds(null, 'glibc'), false);
  assert.equal(fromIds('gnu', ''), false);
  assert.equal(fromIds(undefined, undefined), false);
});

test('rowProductName says the id-name for id rows and the old join for the rest', () => {
  assert.equal(rowProductName('gnu', 'glibc'), 'Glibc (GNU)');
  assert.equal(rowProductName('linux', 'linux_kernel'), 'Linux Kernel');
  // a name the data gives in words stays as it is
  assert.equal(rowProductName('Linux', 'Kernel'), 'Linux Kernel');
  assert.equal(rowProductName('Red Hat', 'Polkit'), 'Red Hat Polkit');
  assert.equal(rowProductName(null, 'xz'), 'xz');
});
