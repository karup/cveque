// The name under a tile in the drawing is cut at 14 characters, so no name
// lies over another when the drawing holds forty systems; the whole name goes
// with the card and the title. Task 48, point 10.
import test from 'node:test';
import assert from 'node:assert/strict';
import { tileLabel } from '../site/env-page/tiles.js';

test('the name in the drawing is cut at 14 characters', () => {
  assert.equal(tileLabel('Tomcat'), 'Tomcat', 'a short name stands whole');
  assert.equal(tileLabel('12345678901234'), '12345678901234', 'fourteen stand whole');
  assert.equal(tileLabel('123456789012345'), '1234567890123…', 'one more, cut at fourteen');
  assert.equal(tileLabel('Reporting warehouse east 07'), 'Reporting war…', 'the long name');
  assert.equal(tileLabel(''), '', 'the empty name');
});