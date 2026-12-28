// The sentences of the page texts, pure so the tests read them without a
// page: the headline, the first line of the effect line, the sentence about
// the ones to check by hand, the effect parts and the tail, what the last
// change did. The page (env-page/page.js) builds them from the store and puts
// them where they stand.

import { fmtInt, plural } from './dom.js';
import { notLookedUp } from './details.js';
import { INTERNET } from '../env/graph.js';

/**
 * The four groups of the systems on the drawing that nobody could check,
 * the internet left out. Pure, and counted with the one rule of the page:
 * - unnamed: the state no_product, but only the systems that are meant to
 *   have a product: a product the knowledge gives no NVD name for (a cloud
 *   service and the like, by notLookedUp, the same rule the "?" of the tile
 *   and the card follow) is never asked which product it is: it counts in
 *   the fourth group, silent;
 * - unknown: the state unknown_product, a product NVD does not know;
 * - failed: the states failed and too_many, a lookup that gave no answer;
 * - silent: the state no_product where notLookedUp is true: the CVE records
 *   say too little about the product, so it is never looked up. It is never
 *   asked which product it is, and its own sentence says why it has no CVEs.
 * The unnamed and the silent groups together are the tiles with a "?" whose
 * state is no_product, because all of them read the one rule.
 */
export function uncheckedGroupsOf(drawing, systemInfo, knowledge) {
  const out = { unnamed: 0, unknown: 0, failed: 0, silent: 0 };
  if (!drawing || !Array.isArray(drawing.systems)) return out;
  for (const system of drawing.systems) {
    if (system.kind === INTERNET) continue;
    const info = systemInfo && systemInfo.get(system.id);
    if (!info) continue;
    if (info.state === 'no_product') {
      // the product the knowledge gives no NVD name for is the silent group,
      // the systems that are meant to have one are the unnamed
      if (notLookedUp(knowledge, system)) out.silent += 1;
      else out.unnamed += 1;
    } else if (info.state === 'unknown_product') {
      out.unknown += 1;
    } else if (info.state === 'failed' || info.state === 'too_many') {
      out.failed += 1;
    }
  }
  return out;
}

/**
 * A system nobody could check says what to do about it, in the singular and
 * the plural exactly so. Empty when there is none.
 */
export function unnamedSentence(n) {
  if (!n) return '';
  return n === 1
    ? '1 system is not checked: name its product.'
    : fmtInt(n) + ' systems are not checked: name their products.';
}

export function unknownSentence(n) {
  if (!n) return '';
  return n === 1
    ? '1 system is not checked: NVD does not know its product.'
    : fmtInt(n) + ' systems are not checked: NVD does not know their products.';
}

export function failedSentence(n) {
  if (!n) return '';
  return fmtInt(n) + (n === 1 ? ' system' : ' systems') + ' could not be checked.';
}

// A system the CVE records say too little about: it was never looked up, so
// it has no CVEs, and this sentence says why, in the singular and the plural
// exactly so. Empty when there is none.
export function silentSentence(n) {
  if (!n) return '';
  return n === 1
    ? '1 system cannot be checked: the CVE records say too little about it.'
    : fmtInt(n) + ' systems cannot be checked: the CVE records say too little about them.';
}

/**
 * The sentences of the unchecked groups for the line below the headline, in
 * the order of the groups and without the empty ones. A sentence the headline
 * already holds is left out, so the line never says it a second time; and
 * while the could line asks what "unnamed" asks ("... name the product of the
 * boxes marked "?".", or its alone form), the unnamed sentence is left out
 * too, so the line says it once. Pure, so the tests read it without a page.
 */
export function uncheckedSentencesOf(groups, headline, opts = {}) {
  const g = groups || {};
  const parts = [
    !opts.couldSaid ? unnamedSentence(g.unnamed || 0) : '',
    unknownSentence(g.unknown || 0),
    failedSentence(g.failed || 0),
    silentSentence(g.silent || 0),
  ];
  return parts.filter((part) => part && part !== headline);
}

/**
 * The words that say a version the data refused, as a clause of the sentence of
 * an add that carried it: ", but its version 1.2.3 does not look like the ones
 * in the data". The version of an add goes through the one check of the version
 * field (page.js, versionFor); the fields (page.js, addFromOption) and the
 * drops of the dock (map.js, dropOnEmpty and dropOnTile) say a refused version
 * with these words, so the words stand in one place and both use them.
 */
export function refusedVersionWords(refused) {
  return ', but its version ' + refused + ' does not look like the ones in the data';
}

/**
 * The headline from the numbers, as a person would say it, in this
 * order: the certain P1+ or P1 ("Fix 14 first, then 25 more"); else the P1+
 * to check by hand ("Check 3 attacked CVEs by hand"); else the P1 to check
 * ("Check 5 urgent CVEs by hand"); else the quiet "Nothing urgent." with the
 * rest, the ones to check by hand named in it; and the reassurance "Not
 * affected by the CVEs we know." only when there is nothing to check by hand
 * and no system is waiting, failed or unknown. Where "Nothing to fix yet."
 * would stand, the groups of uncheckedGroupsOf speak instead, in their order
 * (unnamed, unknown, failed, silent): a system nobody could check always has
 * its sentence.
 */
export function numbersHeadline(sum, groups) {
  const s = sum || {};
  const p1plus = s.p1plus || 0;
  const p1 = s.p1 || 0;
  const p2 = s.p2 || 0;
  const p3 = s.p3 || 0;
  const p4 = s.p4 || 0;
  const unscored = s.unscored || 0;
  const hand = s.hand || { p1plus: 0, p1: 0, rest: 0 };
  if (p1plus > 0) {
    let line = 'Fix ' + fmtInt(p1plus) + ' first';
    if (p1) line += ', then ' + fmtInt(p1) + ' more';
    return line;
  }
  if (p1 > 0) return 'Fix ' + fmtInt(p1) + ' first';
  // A maybe is less certain, never less urgent: the hand leads when the
  // certain ones do not.
  if (hand.p1plus > 0) {
    return hand.p1plus === 1
      ? 'Check 1 attacked CVE by hand'
      : 'Check ' + fmtInt(hand.p1plus) + ' attacked CVEs by hand';
  }
  if (hand.p1 > 0) {
    return 'Check ' + fmtInt(hand.p1) + ' urgent CVE' + (hand.p1 === 1 ? '' : 's') + ' by hand';
  }
  const total = p2 + p3 + p4 + unscored;
  if (total || hand.rest) {
    const parts = [];
    // the verb follows the number: "1 severe one has", "3 severe ones have"
    if (p2) parts.push(p2 === 1 ? '1 severe one has no known attacks' : fmtInt(p2) + ' severe ones have no known attacks');
    if (p3) parts.push(p3 === 1 ? '1 likely one is less severe' : fmtInt(p3) + ' likely ones are less severe');
    if (p4) parts.push(p4 === 1 ? '1 is below your limits' : fmtInt(p4) + ' are below your limits');
    if (unscored) parts.push(unscored === 1 ? '1 is not rated yet' : fmtInt(unscored) + ' are not rated yet');
    if (hand.rest) {
      parts.push(fmtInt(hand.rest) + ' CVE' + (hand.rest === 1 ? '' : 's') + ' to check by hand');
    }
    return 'Nothing urgent. ' + parts.join(', ') + '.';
  }
  // Nothing at all to fix or to check. The reassurance stands only when
  // nothing is left to check by hand and no system waits, failed or is
  // unknown.
  const systems = s.systems || {};
  const unchecked =
    (systems.waiting || 0) +
    (systems.failed || 0) +
    (systems.too_many || 0) +
    (systems.unknown_product || 0) +
    (systems.no_product || 0) +
    (systems.checking || 0) +
    (systems.unchecked || 0);
  // a repo whose check runs, and a repo that was never checked, are never
  // silent: the reassurance and the last line both stay out while they stand
  if (systems.waiting || systems.checking) return 'Checking your systems…';
  if (s.not_affected && !unchecked) return 'Not affected by the CVEs we know.';
  const repos = systems.unchecked || 0;
  if (repos) {
    return fmtInt(repos) + (repos === 1 ? ' repo is not checked yet.' : ' repos are not checked yet.');
  }
  // where "Nothing to fix yet." would stand, the systems nobody could check
  // speak instead, in the order unnamed, unknown, failed, silent
  if (groups) {
    if (groups.unnamed) return unnamedSentence(groups.unnamed);
    if (groups.unknown) return unknownSentence(groups.unknown);
    if (groups.failed) return failedSentence(groups.failed);
    if (groups.silent) return silentSentence(groups.silent);
  }
  return 'Nothing to fix yet.';
}

/**
 * The parts of the effect sentence, what the last change did: the priority
 * drops and rises, the deadlines that grew or shrank, the CVEs gone and new,
 * and the CVEs that need a check by hand now. A CVE that left the sure
 * findings for the hand is not gone; it is told as what it is now.
 * The verb follows the number: "1 CVE is gone", "2 CVEs are gone".
 */
export function effectParts(eff) {
  const parts = [];
  if (!eff) return parts;
  const one = (n) => n === 1;
  if (eff.lowered) {
    const verb = one(eff.lowered) ? 'drops' : 'drop';
    parts.push(
      eff.lowFrom && eff.lowTo
        ? plural(eff.lowered, 'CVE') + ' ' + verb + ' from ' + eff.lowFrom + ' to ' + eff.lowTo
        : plural(eff.lowered, 'CVE') + ' ' + verb + ' a priority'
    );
  }
  if (eff.raised) parts.push(plural(eff.raised, 'CVE') + (one(eff.raised) ? ' rises' : ' rise') + ' a priority');
  if (eff.later) parts.push(plural(eff.later, 'CVE') + ' can wait longer');
  if (eff.sooner) parts.push(plural(eff.sooner, 'CVE') + (one(eff.sooner) ? ' is' : ' are') + ' more urgent');
  if (eff.gone) parts.push(plural(eff.gone, 'CVE') + (one(eff.gone) ? ' is' : ' are') + ' gone');
  if (eff.new) parts.push(plural(eff.new, 'CVE') + (one(eff.new) ? ' is' : ' are') + ' new');
  if (eff.toHand) {
    parts.push(
      eff.toHand === 1
        ? '1 CVE needs a check by hand now'
        : plural(eff.toHand, 'CVE') + ' need a check by hand now'
    );
  }
  return parts;
}

/**
 * The first line of the effect line. "N CVEs in your systems." while anything
 * is judged; while everything is "check by hand" the zero would read as
 * nothing there, so the line says the number to check and, when a version is
 * missing, says so: "274 CVEs to check, version missing." The count is of
 * the CVEs, each once, as the counters count it, so the number here
 * and the sum of the counters are the same. While a system still waits for
 * its answer, or a repo check runs, the count is not done: the line says it
 * counts still, and no number that would read as the last one.
 */
export function checkLine(sum, missingVersion) {
  const s = sum || { cves: 0, unsure: 0 };
  const systems = s.systems || {};
  if ((systems.waiting || 0) > 0 || (systems.checking || 0) > 0) return 'Still counting.';
  if (!s.cves && s.unsure) {
    return fmtInt(s.unsure) + (s.unsure === 1 ? ' CVE' : ' CVEs') + ' to check' + (missingVersion ? ', version missing' : '') + '.';
  }
  return fmtInt(s.cves) + (s.cves === 1 ? ' CVE' : ' CVEs') + ' in your systems.';
}

/**
 * The sentence about the ones to check by hand, after the first line: with
 * certain ones judged, "6 attacked ones need a check by hand."; while all of
 * them are to check, "3 of them are attacked.". Empty when there is nothing
 * to check by hand or nothing attacked among them.
 */
export function handLine(sum) {
  const s = sum || { cves: 0, unsure: 0 };
  const hand = s.hand || { p1plus: 0 };
  if (!s.unsure || !hand.p1plus) return '';
  const one = hand.p1plus === 1;
  if (s.cves > 0) return ' ' + fmtInt(hand.p1plus) + (one ? ' attacked one needs' : ' attacked ones need') + ' a check by hand.';
  return ' ' + fmtInt(hand.p1plus) + (one ? ' of them is attacked.' : ' of them are attacked.');
}

/**
 * The headline while nothing is certain yet: the question that narrows the
 * list ("Which of these 283 CVEs are yours?").
 */
export function whichHeadline(n) {
  return n === 1 ? 'Is this 1 CVE yours?' : 'Which of these ' + fmtInt(n) + ' CVEs are yours?';
}

/**
 * The CVEs that could be about systems whose product nobody has named: alone
 * when nothing else is known, or as a sentence after the numbers of the
 * systems that are named.
 */
export function couldLine(n, attacked, alone) {
  if (!n) return '';
  if (alone) {
    return (
      (attacked ? fmtInt(attacked) + (attacked === 1 ? ' is' : ' are') + ' attacked now. ' : '') +
      'Press a box and name its product: the list narrows to what you run.'
    );
  }
  return ' ' + fmtInt(n) + ' more could be yours: name the product of the boxes marked "?".';
}

/**
 * The systems the lookup could not check, never silent: without this line
 * "0 CVEs in your systems" would read as good news. The sentence is the one
 * of failedSentence, with the leading space of the line it stands in.
 */
export function uncheckedLine(summary) {
  const systems = (summary && summary.systems) || {};
  const n = (systems.failed || 0) + (systems.too_many || 0);
  if (!n) return '';
  return ' ' + failedSentence(n);
}

/**
 * The tail of the effect line, after the first line: what the last change did.
 * A change that brings a starting drawing (opts.guide) says what to do next
 * instead. The clause of an added system without a version leads when the lookup has
 * already named CVEs for it ("Tomcat added. Give its version to see which of
 * 274 CVEs apply."; an added repo asks for its tag, when opts.repository):
 * a change with a movement keeps the colon list; a change that moved nothing
 * says so ("Firewall added. No CVE moved."); the undo says only what it undid
 * ("Undone.", or the list when the undo moved CVEs).
 */
export function effectTail(text, parts, opts = {}) {
  if (!text) return '';
  // a change that brings a starting drawing (a common stack): the
  // sentence says what to do next, whatever the lookup did before
  if (opts.guide) return ' ' + text + '. Remove what you do not have and give the versions.';
  const moved = parts && parts.length;
  // a text that already ends a sentence (the named parts without a hit) gets
  // no second period, and the tail stands as a sentence after
  const stop = text.endsWith('.') ? '' : '.';
  if (opts.addClause > 0) {
    // a repo waits for its tag, the others for their version
    const ask = opts.repository ? 'Give its tag' : 'Give its version';
    if (opts.addClause === 1) return ' ' + text + stop + ' ' + ask + ' to see if its 1 CVE applies.';
    return ' ' + text + stop + ' ' + ask + ' to see which of ' + fmtInt(opts.addClause) + ' CVEs apply.';
  }
  // everything there is came with this change: the first line has the number
  if (opts.allNew) return ' ' + text + stop;
  if (moved) return ' ' + text + (stop ? ': ' : ' ') + parts.join(', ') + '.';
  if (opts.kind === 'undo') return ' Undone.';
  // before anything is looked up there is nothing that could have moved
  if (opts.nothingYet) return ' ' + text + stop;
  return ' ' + text + stop + ' No CVE moved.';
}