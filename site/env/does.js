// The library's words for what attackers can do, by CWE number. The rule: the
// first number in the CVE's weakness text, "Attackers can " + the words; an
// unknown number or no table gives no sentence.

// The first CWE number in a weakness text like "CWE-20" or "CWE-89 CWE-200".
export function firstWeakness(facts) {
  const text = String((facts && facts.weakness) ?? '');
  const m = /(\d+)/.exec(text);
  return m ? m[1] : null;
}

// The sentence for one CVE: "Attackers can " + the words of its first CWE, or
// an empty string when the number is unknown or there is no table.
export function canSentence(facts, does) {
  const n = firstWeakness(facts);
  if (!n || !does) return '';
  const words = does[n];
  if (!words) return '';
  return 'Attackers can ' + words;
}