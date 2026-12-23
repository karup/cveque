// Task 64: the name as people write it, and the "also …" note of a joined
// product search hit. Pure functions, so they are tested without a browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { prettyName, joinedNamesText } from '../site/env-page/names.js';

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
