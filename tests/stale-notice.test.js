// The old-data notice of task 70: a state, not a message. These are the pure
// words of it (site/stale.js); the page puts them on the screen and decides
// when a message covers them, which the browser checks hold. The day is handed
// in as a function, so no clock, DOM or locale is needed here.

import test from 'node:test';
import assert from 'node:assert/strict';
import { staleNotice, dateLine } from '../site/stale.js';

// A stand-in for the page's fmtDate: the words are what is held, not the day.
const day = () => '22 Dec 2026';

test('the notice is the banner sentence for old data', () => {
  assert.equal(
    staleNotice({ stale: true, built_at: '2026-12-22T09:31:45Z' }, day),
    'The data is from 22 Dec 2026 and is older than 48 hours.'
  );
});

test('the notice is nothing when the data is not old', () => {
  // fresh data: no notice, so the banner goes away and stays away
  assert.equal(staleNotice({ stale: false, built_at: '2026-12-22T09:31:45Z' }, day), '');
  // no meta yet (the load has not answered): no notice
  assert.equal(staleNotice(null, day), '');
  // a meta without the stale key: not old
  assert.equal(staleNotice({ built_at: '2026-12-22T09:31:45Z' }, day), '');
  // old but without a date: the sentence cannot be told, so nothing
  assert.equal(staleNotice({ stale: true }, day), '');
});

test('the date line is the header and foot date', () => {
  assert.equal(dateLine({ stale: false, built_at: '2026-12-22T09:31:45Z' }, day), 'Data from 22 Dec 2026');
  assert.equal(dateLine(null, day), '');
  assert.equal(dateLine({ built_at: '2026-12-22T09:31:45Z' }, day), 'Data from 22 Dec 2026');
});

test('the date line says the data is old in words, for the views that hide the banner', () => {
  // the environment and the compare hide #banner by CSS, so their date line
  // carries the fact in words (task 70)
  assert.equal(
    dateLine({ stale: true, built_at: '2026-12-22T09:31:45Z' }, day),
    'Data from 22 Dec 2026, older than 48 hours.'
  );
});
