// The text of the version the library names as the fix, and of the repair
// count, in one place, so the environment's lists, the map card and the CSV
// all say the same thing. Both read the library's answer object
// {version, later_than, repairs, of, maybe}; nothing here works a version out
// from the CVEs.

// "Update to X", or "Update to later than X" when the library only knows that
// the fix is above a version. "8.4.8 or later" is wrong when 8.4.8 itself is
// still affected, so the later_than case must never say "or later".
export function updateText(update) {
  if (!update || !update.version) return '';
  return 'Update to ' + versionName(update);
}

// The version alone, for the quiet second answer: "later than 8.0.45" must not
// be shortened to "8.0.45", which still has the CVEs.
export function versionName(v) {
  return v.later_than ? 'later than ' + v.version : v.version;
}

// The second answer of a row, or empty when the library gave no counts for it.
export function otherText(v) {
  const rep = repairsText(v);
  return rep ? versionName(v) + ': ' + rep : '';
}

// "repairs all M" when the version repairs every CVE it is counted against, else
// "repairs N of M", with ", K to check by hand" when the data could not say
// for K more. Empty when the library gave no counts, so a row then says
// "Update to X" and nothing else. The number is always the repairs; "repairs
// all" only when the repairs equal the total.
export function repairsText(v) {
  if (!v || typeof v.repairs !== 'number' || typeof v.of !== 'number') return '';
  let s = v.repairs === v.of ? 'repairs all ' + v.of : 'repairs ' + v.repairs + ' of ' + v.of;
  if (typeof v.maybe === 'number' && v.maybe > 0) s += ', ' + v.maybe + ' to check by hand';
  return s;
}

// The quiet second sentence of the advised version (task 64): how many known
// CVEs the version the advice names has itself, and how many of those are
// urgent (P1+ or P1). An own field that is not there at all means the library
// gave no own counts, so nothing is said. own null means the data cannot say:
// a "later than" with no later version in the data yet. The urgent clause,
// when there is one, stands after the first ", " of the sentence (the base
// never carries a comma), so the display can colour what follows it in the P1
// colour (site/env-page/dom.js, ownSentence).
export function ownText(v) {
  if (!v || v.own === undefined) return '';
  if (v.own === null) {
    return v.later_than
      ? "No later version is in the data yet: look at the vendor's page."
      : '';
  }
  if (v.own === 0) return 'No known CVEs of its own.';
  const base =
    'It has ' + v.own + (v.own === 1 ? ' known CVE of its own' : ' known CVEs of its own');
  if (typeof v.own_urgent === 'number' && v.own_urgent > 0) {
    return base + ', ' + v.own_urgent + ' of them urgent.';
  }
  return base + '.';
}
