// The visit counter: what is asked, and when nothing is.
import test from 'node:test';
import assert from 'node:assert/strict';
import { counterOf, countVisit } from '../site/counter.js';

const ADDRESS = 'https://some-site.goatcounter.com/count';
const doc = (content) => ({ querySelector: () => (content === undefined ? null : { getAttribute: () => content }) });
function visit(address, nav) {
  const made = [];
  const counted = countVisit(address, nav, () => (made.push({}), made.at(-1)));
  return { counted, made };
}

test('one visit is one picture that says only that the page was opened', () => {
  const { counted, made } = visit(counterOf(doc(ADDRESS)), {});
  assert.equal(counted, true);
  assert.deepEqual(made, [{ referrerPolicy: 'no-referrer', src: ADDRESS + '?p=/' }]);
});

test('a copy without a counter asks nobody', () => {
  for (const content of [undefined, null, '', 'http://plain.test/count', 'javascript:1']) {
    assert.equal(counterOf(doc(content)), null);
  }
  assert.deepEqual(visit(null, {}), { counted: false, made: [] });
});

test('who asks not to be tracked, and a script, is not counted', () => {
  for (const nav of [{ globalPrivacyControl: true }, { doNotTrack: '1' }, { webdriver: true }, { userAgent: 'Mozilla/5.0 HeadlessChrome/143.0' }]) {
    assert.deepEqual(visit(ADDRESS, nav), { counted: false, made: [] });
  }
  assert.equal(visit(ADDRESS, { doNotTrack: '0', globalPrivacyControl: false, webdriver: false }).counted, true);
});
