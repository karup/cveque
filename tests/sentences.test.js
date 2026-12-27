import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLine, handLine, numbersHeadline, effectParts, effectTail } from '../site/env-page/sentences.js';

// The first line of the effect line and its tail,
// as pure sentences the page reads them from. The headline from the
// numbers, the sentence about the ones to check by hand, and the effect
// parts, in every case.

test('the first line names what is there to check while nothing is judged', () => {
  assert.equal(checkLine({ cves: 0, unsure: 274 }, true), '274 CVEs to check, version missing.');
  assert.equal(checkLine({ cves: 0, unsure: 274 }, false), '274 CVEs to check.');
  assert.equal(checkLine({ cves: 865, unsure: 26 }, true), '865 CVEs in your systems.');
  assert.equal(checkLine({ cves: 865, unsure: 26 }, false), '865 CVEs in your systems.');
  assert.equal(checkLine({ cves: 0, unsure: 0 }, true), '0 CVEs in your systems.');
});

test('the line says it still counts while a system waits', () => {
  // while a system waits for its answer the count is not done: the sentence
  // says "Still counting." and no number that would read as the last one
  assert.equal(checkLine({ cves: 0, unsure: 0, systems: { waiting: 2 } }, false), 'Still counting.');
  assert.equal(checkLine({ cves: 865, unsure: 26, systems: { waiting: 1, ok: 2 } }, false), 'Still counting.');
  assert.equal(checkLine({ cves: 0, unsure: 274, systems: { checking: 1 } }, true), 'Still counting.');
  assert.equal(checkLine({ cves: 0, unsure: 274, systems: { waiting: 1 } }, true), 'Still counting.');
  // no system waits: the numbers stand, and the old zero is the old zero
  assert.equal(checkLine({ cves: 865, unsure: 26, systems: { ok: 3 } }, false), '865 CVEs in your systems.');
  assert.equal(checkLine({ cves: 0, unsure: 0, systems: { ok: 1 } }, false), '0 CVEs in your systems.');
  assert.equal(checkLine({ cves: 0, unsure: 5, systems: {} }, false), '5 CVEs to check.');
});

test('the headline follows the numbers, the hand after the certain', () => {
  // the certain P1+ or P1 first, as today
  assert.equal(numbersHeadline({ p1plus: 14, p1: 25 }), 'Fix 14 first, then 25 more');
  assert.equal(numbersHeadline({ p1plus: 3 }), 'Fix 3 first');
  assert.equal(numbersHeadline({ p1: 5 }), 'Fix 5 first');
  // else the P1+ to check by hand, in the colour the "Fix ..." part has
  assert.equal(numbersHeadline({ hand: { p1plus: 3, p1: 0, rest: 0 } }), 'Check 3 attacked CVEs by hand');
  assert.equal(numbersHeadline({ hand: { p1plus: 1, p1: 0, rest: 0 } }), 'Check 1 attacked CVE by hand');
  // a certain P1+ still leads the hand
  assert.equal(
    numbersHeadline({ p1plus: 2, hand: { p1plus: 3, p1: 0, rest: 0 } }),
    'Fix 2 first'
  );
  // else the P1 to check
  assert.equal(numbersHeadline({ hand: { p1plus: 0, p1: 5, rest: 0 } }), 'Check 5 urgent CVEs by hand');
  assert.equal(numbersHeadline({ hand: { p1plus: 0, p1: 1, rest: 0 } }), 'Check 1 urgent CVE by hand');
  // else as today, with the ones to check named in the sentence
  assert.equal(numbersHeadline({ hand: { p1plus: 0, p1: 0, rest: 77 } }), 'Nothing urgent. 77 CVEs to check by hand.');
  assert.equal(
    numbersHeadline({ p2: 5, hand: { p1plus: 0, p1: 0, rest: 77 } }),
    'Nothing urgent. 5 severe ones have no known attacks, 77 CVEs to check by hand.'
  );
  assert.equal(numbersHeadline({ p3: 2, p4: 3, unscored: 1 }), 'Nothing urgent. 2 likely ones are less severe, 3 are below your limits, 1 is not rated yet.');
  // the reassurance only when nothing is left to check and nothing unchecked
  assert.equal(
    numbersHeadline({ not_affected: 12, systems: { ok: 1 } }),
    'Not affected by the CVEs we know.'
  );
  assert.equal(
    numbersHeadline({ not_affected: 12, hand: { p1plus: 0, p1: 0, rest: 2 }, systems: { ok: 1 } }),
    'Nothing urgent. 2 CVEs to check by hand.'
  );
  assert.equal(
    numbersHeadline({ not_affected: 12, systems: { ok: 1, waiting: 1 } }),
    'Checking your systems…'
  );
  assert.equal(
    numbersHeadline({ not_affected: 12, systems: { ok: 1, failed: 1 } }),
    'Nothing to fix yet.'
  );
  assert.equal(
    numbersHeadline({ not_affected: 12, systems: { ok: 1, unknown_product: 1 } }),
    'Nothing to fix yet.'
  );
  assert.equal(numbersHeadline({}), 'Nothing to fix yet.');
  assert.equal(numbersHeadline(null), 'Nothing to fix yet.');
});

test('the line says the attacked ones that need a check by hand', () => {
  // with certain ones judged: "6 attacked ones need a check by hand."
  assert.equal(
    handLine({ cves: 865, unsure: 26, hand: { p1plus: 6 } }),
    ' 6 attacked ones need a check by hand.'
  );
  // while all of them are to check: "3 of them are attacked."
  assert.equal(
    handLine({ cves: 0, unsure: 77, hand: { p1plus: 3 } }),
    ' 3 of them are attacked.'
  );
  // one is one
  assert.equal(handLine({ cves: 5, unsure: 2, hand: { p1plus: 1 } }), ' 1 attacked one needs a check by hand.');
  assert.equal(handLine({ cves: 0, unsure: 2, hand: { p1plus: 1 } }), ' 1 of them is attacked.');
  // nothing attacked among them, or nothing to check: nothing said
  assert.equal(handLine({ cves: 865, unsure: 26, hand: { p1plus: 0 } }), '');
  assert.equal(handLine({ cves: 0, unsure: 0, hand: { p1plus: 0 } }), '');
  assert.equal(handLine({ cves: 865, unsure: 26 }), '', 'no hand counts, no sentence');
  assert.equal(handLine(null), '');
});

test('the effect parts tell a CVE that moved to the hand as what it is', () => {
  // a CVE that goes from certain to "check by hand" is not "gone"
  assert.deepEqual(effectParts({ toHand: 8 }), ['8 CVEs need a check by hand now']);
  assert.deepEqual(effectParts({ toHand: 1 }), ['1 CVE needs a check by hand now']);
  assert.deepEqual(effectParts({ gone: 2, new: 3 }), ['2 CVEs are gone', '3 CVEs are new']);
  assert.deepEqual(effectParts({}), []);
  assert.deepEqual(effectParts(null), []);
});

test('the effect parts say one and two right', () => {
  // "1 CVE are gone" was the finding: the verb follows the number
  assert.deepEqual(effectParts({ gone: 1 }), ['1 CVE is gone']);
  assert.deepEqual(effectParts({ gone: 2 }), ['2 CVEs are gone']);
  assert.deepEqual(effectParts({ new: 1 }), ['1 CVE is new']);
  assert.deepEqual(effectParts({ new: 2 }), ['2 CVEs are new']);
  assert.deepEqual(effectParts({ raised: 1 }), ['1 CVE rises a priority']);
  assert.deepEqual(effectParts({ raised: 2 }), ['2 CVEs rise a priority']);
  assert.deepEqual(effectParts({ later: 1 }), ['1 CVE can wait longer']);
  assert.deepEqual(effectParts({ later: 2 }), ['2 CVEs can wait longer']);
  assert.deepEqual(effectParts({ sooner: 1 }), ['1 CVE is more urgent']);
  assert.deepEqual(effectParts({ sooner: 2 }), ['2 CVEs are more urgent']);
  assert.deepEqual(
    effectParts({ lowered: 1, lowFrom: 'P1', lowTo: 'P2' }),
    ['1 CVE drops from P1 to P2']
  );
  assert.deepEqual(
    effectParts({ lowered: 2, lowFrom: 'P1', lowTo: 'P2' }),
    ['2 CVEs drop from P1 to P2']
  );
  assert.deepEqual(effectParts({ lowered: 1 }), ['1 CVE drops a priority']);
  assert.deepEqual(effectParts({ lowered: 3 }), ['3 CVEs drop a priority']);
  // zero is never said: a part of 0 does not stand
  assert.deepEqual(effectParts({ gone: 0, new: 0, raised: 0, later: 0, sooner: 0, lowered: 0 }), []);
  // all parts together, at one and at two
  assert.deepEqual(effectParts({ lowered: 1, raised: 1, later: 1, sooner: 1, gone: 1, new: 1, toHand: 1 }), [
    '1 CVE drops a priority',
    '1 CVE rises a priority',
    '1 CVE can wait longer',
    '1 CVE is more urgent',
    '1 CVE is gone',
    '1 CVE is new',
    '1 CVE needs a check by hand now',
  ]);
  assert.deepEqual(effectParts({ lowered: 2, raised: 2, later: 2, sooner: 2, gone: 2, new: 2, toHand: 2 }), [
    '2 CVEs drop a priority',
    '2 CVEs rise a priority',
    '2 CVEs can wait longer',
    '2 CVEs are more urgent',
    '2 CVEs are gone',
    '2 CVEs are new',
    '2 CVEs need a check by hand now',
  ]);
});

test('the quiet headline says one and two right', () => {
  assert.equal(
    numbersHeadline({ p2: 1 }),
    'Nothing urgent. 1 severe one has no known attacks.'
  );
  assert.equal(
    numbersHeadline({ p2: 2 }),
    'Nothing urgent. 2 severe ones have no known attacks.'
  );
  assert.equal(numbersHeadline({ p3: 1 }), 'Nothing urgent. 1 likely one is less severe.');
  assert.equal(numbersHeadline({ p3: 2 }), 'Nothing urgent. 2 likely ones are less severe.');
  assert.equal(numbersHeadline({ p4: 1 }), 'Nothing urgent. 1 is below your limits.');
  assert.equal(numbersHeadline({ p4: 2 }), 'Nothing urgent. 2 are below your limits.');
  assert.equal(numbersHeadline({ unscored: 1 }), 'Nothing urgent. 1 is not rated yet.');
  assert.equal(numbersHeadline({ unscored: 2 }), 'Nothing urgent. 2 are not rated yet.');
  // and zero of each: nothing is said about it
  assert.equal(numbersHeadline({ p2: 0, p3: 0, p4: 0, unscored: 0 }), 'Nothing to fix yet.');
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
  assert.equal(effectTail('Tomcat 6.5', ['3 CVEs drop a priority'], {}), ' Tomcat 6.5: 3 CVEs drop a priority.');
  assert.equal(effectTail('', [], {}), '');
  assert.equal(effectTail('Tomcat added', ['1 CVE is new'], { addClause: 4 }), ' Tomcat added. Give its version to see which of 4 CVEs apply.');
  assert.equal(effectTail('Tomcat added', [], { addClause: 1 }), ' Tomcat added. Give its version to see if its 1 CVE applies.');
  assert.equal(effectTail('Undone', ['4 CVEs are gone'], { kind: 'undo' }), ' Undone: 4 CVEs are gone.');
  // everything there is came with the change: the number stands in the first line already
  assert.equal(effectTail('Example company loaded', ['866 CVEs are new'], { allNew: true }), ' Example company loaded.');
  // an added repo asks for its tag, in the words the page uses for a version
  assert.equal(
    effectTail('php-src added', [], { addClause: 776, repository: true }),
    ' php-src added. Give its tag to see which of 776 CVEs apply.'
  );
  assert.equal(
    effectTail('php-src added', ['1 CVE is new'], { addClause: 1, repository: true }),
    ' php-src added. Give its tag to see if its 1 CVE applies.'
  );
});