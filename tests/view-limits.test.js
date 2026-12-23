// The limits of a view and the limits of the person (task 62): the pure
// parts of site/view-limits.js, which site/app.js uses for the line "This
// view uses its own limits", the question before replacing, and the comparison
// that decides whether a view changes the limits.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fmtCvss,
  fmtEpss,
  viewLimitsOf,
  limitsDiffer,
  limitsLine,
  askQuestion,
} from '../site/view-limits.js';

const own = { cvss_threshold: 6.0, epss_threshold: 0.2 };

test('the limits are shown as the page shows them', () => {
  assert.equal(fmtCvss(9), '9.0');
  assert.equal(fmtCvss(6), '6.0');
  assert.equal(fmtCvss(9.25), '9.3');
  assert.equal(fmtEpss(0.5), '50%');
  assert.equal(fmtEpss(0.2), '20%');
  assert.equal(fmtEpss(0.555), '55.5%');
  assert.equal(fmtEpss(0), '0%');
  assert.equal(fmtEpss(1), '100%');
});

test('a view brings its numbers and the person\'s own for the rest', () => {
  assert.deepEqual(viewLimitsOf({ cvss_threshold: 9, epss_threshold: 0.5 }, own), {
    cvss_threshold: 9,
    epss_threshold: 0.5,
  });
  // a file that holds one limit only: the other stays the person's own
  assert.deepEqual(viewLimitsOf({ cvss_threshold: 9 }, own), {
    cvss_threshold: 9,
    epss_threshold: 0.2,
  });
  // no options at all: the person's own limits, untouched
  assert.deepEqual(viewLimitsOf(null, own), own);
  assert.deepEqual(viewLimitsOf(undefined, own), own);
  // numbers of the wrong shape are left out, as readViewFile already refuses
  assert.deepEqual(viewLimitsOf({ cvss_threshold: '9', epss_threshold: null }, own), own);
});

test('the limits of a view differ from the person\'s own only when a number differs', () => {
  assert.ok(limitsDiffer({ cvss_threshold: 9, epss_threshold: 0.5 }, own));
  assert.ok(limitsDiffer({ cvss_threshold: 6, epss_threshold: 0.9 }, own));
  assert.ok(!limitsDiffer({ cvss_threshold: 6, epss_threshold: 0.2 }, own));
  // a view whose numbers are the person's own changes nothing
  assert.ok(!limitsDiffer(viewLimitsOf({ cvss_threshold: 6, epss_threshold: 0.2 }, own), own));
});

test('the line names the limits of the view', () => {
  assert.equal(
    limitsLine(9, 0.5),
    'This view uses its own limits: CVSS from 9.0, EPSS from 50%.'
  );
  assert.equal(
    limitsLine(6.5, 0.255),
    'This view uses its own limits: CVSS from 6.5, EPSS from 25.5%.'
  );
});

test('the question before replacing names the limits when they differ', () => {
  const plain = askQuestion(null);
  assert.equal(
    plain,
    'This view holds your systems, versions and CVE list. Replace your systems and list with it? Replacing can be undone.'
  );
  const named = askQuestion({ cvss_threshold: 9, epss_threshold: 0.5 });
  assert.ok(named.includes('It uses its own limits: CVSS from 9.0, EPSS from 50%.'), named);
  assert.ok(named.includes('Replace your systems and list with it?'), named);
  assert.ok(!plain.includes('limits'), 'the plain question says nothing about limits');
});
