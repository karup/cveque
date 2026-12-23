// The words that more than one view uses, in one place: the reason of a row
// and the one offline line. The compare and the environment read them from
// here, so they say the same thing everywhere.

import { LOAD_FAILED } from './local/errors.js';

// The reason that is special to this flaw, in a few words. One word for one
// thing: the P1+ word is "attacked". The rest say "no known attacks", because
// nobody can say that a flaw is not attacked.
export function specialReason(row) {
  const has = (code) => (row.reasons || []).some((r) => r.code === code);
  if (row.attacked) return 'attackers use it';
  if (has('automation_yes')) return 'can be automated';
  if (has('impact_total')) return 'gives full control';
  if (row.held) return 'a guard holds it';
  return 'no known attacks';
}

// The one line the environment and the compare tell when the data could not be
// loaded and the systems are saved in this browser: the one sentence of
// site/local/errors.js, with the word that the systems are safe. The button
// beside it says "Try again".
export const OFFLINE_LINE = LOAD_FAILED + ' Your systems are safe in this browser.';