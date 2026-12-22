import test from 'node:test';
import assert from 'node:assert/strict';
import { PRIVACY_NOTE } from '../site/privacy.js';

test('the privacy note is one constant and says what is sent today', () => {
  assert.equal(
    PRIVACY_NOTE,
    'Your files are read in this browser. CVE IDs, product names and versions are sent to the server of this page to look them up; nothing is stored.'
  );
});

test('the privacy note no longer claims only CVE IDs are sent', () => {
  assert.ok(!/Only CVE IDs are sent/.test(PRIVACY_NOTE));
});
