import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VIEW_FORMAT,
  VIEW_VERSION,
  MAX_VIEW_FILE_LENGTH,
  buildViewFile,
  readViewFile,
  isViewFile,
  viewFileName,
} from '../site/viewfile.js';

test('a view file round-trips its view, filters, options and inputs', () => {
  const environment = { format: 'cveque-environment', version: 1, systems: [] };
  const text = buildViewFile({
    view: 'environment',
    filters: { priority: ['P1+', 'P1'] },
    options: { cvss_threshold: 6.0, epss_threshold: 0.2, cvss_version: 3 },
    environment,
    cves: null,
    note: 'up to 500 characters',
    dataDate: '2026-12-22',
    counts: { p1plus: 2, p1: 5 },
    saved: '2026-12-22T10:15:00Z',
  });
  const back = readViewFile(text);
  assert.equal(back.view, 'environment');
  assert.deepEqual(back.filters, { priority: ['P1+', 'P1'] });
  assert.deepEqual(back.options, { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 });
  assert.deepEqual(back.environment, environment);
  assert.equal(back.cves, null);
  assert.equal(back.note, 'up to 500 characters');
  assert.equal(back.dataDate, '2026-12-22');
  assert.deepEqual(back.counts, { p1plus: 2, p1: 5 });
  assert.equal(back.saved, '2026-12-22T10:15:00Z');
});

test('the mark and the version are written', () => {
  const file = JSON.parse(buildViewFile({ view: 'list', cves: ['CVE-2021-44228'] }));
  assert.equal(file.format, VIEW_FORMAT);
  assert.equal(file.version, VIEW_VERSION);
  assert.equal(file.view, 'list');
  assert.deepEqual(file.cves, ['CVE-2021-44228']);
  assert.equal(file.environment, null);
});

test('the note is cut to 500 characters', () => {
  const back = readViewFile(buildViewFile({ view: 'environment', note: 'x'.repeat(600) }));
  assert.equal(back.note.length, 500);
});

test('an unknown view falls back to the environment, unknown options are ignored', () => {
  const back = readViewFile(
    buildViewFile({ view: 'nonsense', options: { cvss_threshold: 99, epss_threshold: 'no' } })
  );
  assert.equal(back.view, 'environment');
  // out-of-range and wrong-typed options are left out
  assert.equal(back.options, null);
});

test('an old queue view file opens as the environment, with nothing lost', () => {
  // a file saved as the queue by an older version: the view is not known
  // here, so it falls back to the environment, and everything the file
  // holds is read as usual (task 65)
  const environment = {
    format: 'cveque-environment',
    version: 1,
    systems: [
      { id: 'web', kind: 'box', name: 'Web shop', version: '2.1', products: null, uses: [] },
    ],
  };
  const text = JSON.stringify({
    format: VIEW_FORMAT,
    version: VIEW_VERSION,
    saved: '2026-12-22T10:15:00Z',
    data_date: '2026-12-22',
    view: 'queue',
    filters: null,
    options: { cvss_threshold: 7.5, epss_threshold: 0.3 },
    environment,
    cves: ['CVE-2021-44228'],
    note: null,
    counts: { p1plus: 2, p1: 5 },
  });
  const back = readViewFile(text);
  assert.equal(back.view, 'environment');
  assert.deepEqual(back.environment, environment);
  assert.deepEqual(back.cves, ['CVE-2021-44228']);
  assert.deepEqual(back.options, { cvss_threshold: 7.5, epss_threshold: 0.3 });
  assert.deepEqual(back.counts, { p1plus: 2, p1: 5 });
  assert.equal(back.dataDate, '2026-12-22');
});

test('a newer version is refused with a sentence', () => {
  const text = JSON.stringify({ format: VIEW_FORMAT, version: VIEW_VERSION + 1, view: 'list' });
  assert.throws(() => readViewFile(text), /newer version/);
});

test('a wrong mark, bad JSON, an array and an over-long file are refused', () => {
  assert.throws(() => readViewFile('not json'), /not valid JSON/);
  assert.throws(() => readViewFile('[]'), /not a view file/);
  assert.throws(
    () => readViewFile(JSON.stringify({ format: 'something-else', version: 1 })),
    /not a view file/
  );
  assert.throws(
    () => readViewFile(JSON.stringify({ format: VIEW_FORMAT })),
    /no version/
  );
  assert.throws(() => readViewFile('x'.repeat(MAX_VIEW_FILE_LENGTH + 1)), /too large/);
});

test('isViewFile tells a view file from the rest', () => {
  assert.equal(isViewFile(buildViewFile({ view: 'list' })), true);
  assert.equal(isViewFile(JSON.stringify({ format: 'cveque-environment', version: 1 })), false);
  assert.equal(isViewFile('not json'), false);
});

test('the file name carries the local day (task 61)', () => {
  // late in the local evening: the UTC date can be the next day, and the old
  // name carried it; the name carries the reader's own day. A date built from
  // local parts has that local day in every timezone, so the check holds
  // wherever the tests run.
  const evening = new Date(2026, 11, 22, 23, 30);
  assert.equal(viewFileName(evening), 'cveque-view-2026-12-22.json');
  // the month and the day are padded
  assert.equal(viewFileName(new Date(2026, 0, 5, 8, 0)), 'cveque-view-2026-01-05.json');
  assert.equal(viewFileName(new Date(2026, 9, 31, 12, 0)), 'cveque-view-2026-10-31.json');
});