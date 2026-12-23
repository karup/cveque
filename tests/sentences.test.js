import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLine, effectTail } from '../site/env-page/sentences.js';

// Task 46, points 1 and 4: the first line of the effect line and its tail,
// as pure sentences the page reads them from.

test('the first line names what is there to check while nothing is judged', () => {
  assert.equal(checkLine({ cves: 0, unsure: 274 }, true), '274 CVEs to check, version missing.');
  assert.equal(checkLine({ cves: 0, unsure: 274 }, false), '274 CVEs to check.');
  assert.equal(checkLine({ cves: 865, unsure: 26 }, true), '865 CVEs in your systems.');
  assert.equal(checkLine({ cves: 865, unsure: 26 }, false), '865 CVEs in your systems.');
  assert.equal(checkLine({ cves: 0, unsure: 0 }, true), '0 CVEs in your systems.');
});

test('the tail of the line says what the action did', () => {
  // the tail carries its leading space: the page puts it after the first line
  assert.equal(
    effectTail('Tomcat added', [], { addClause: 274 }),
    ' Tomcat added. Give its version to see which of 274 CVEs apply.'
  );
  assert.equal(effectTail('Firewall added', [], {}), ' Firewall added. No CVE moved.');
  assert.equal(effectTail('Undone', [], { kind: 'undo' }), ' Undone.');
  assert.equal(
    effectTail('Tomcat added to your systems', [], {}),
    ' Tomcat added to your systems. No CVE moved.'
  );
  assert.equal(effectTail('Tomcat 6.5', ['3 CVEs drop a priority'], {}), ' Tomcat 6.5: 3 CVEs drop a priority');
  assert.equal(effectTail('', [], {}), '');
  assert.equal(effectTail('Tomcat added', ['1 CVE is new'], { addClause: 4 }), ' Tomcat added. Give its version to see which of 4 CVEs apply.');
  assert.equal(effectTail('Tomcat added', [], { addClause: 1 }), ' Tomcat added. Give its version to see if its 1 CVE applies.');
  assert.equal(effectTail('Undone', ['4 CVEs are gone'], { kind: 'undo' }), ' Undone: 4 CVEs are gone');
});