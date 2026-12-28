// The one meaning of the green tick, for the map tiles, the system lists and
// anything else that would mark a system as clean. A tick reads as "safe", so
// it is given only when everything is known: the products were looked up, the
// version is understood, and nothing is affected and nothing is left to check
// by hand. A system without a version, without products, or with any affected
// or check-by-hand CVE gets no tick, only its rings and numbers.
//
// A repo system gets the tick only by the rule of isClean in
// site/repos/results.js, read on the fields of the drawing: the check was
// read in full (status "ok"), every package has a version, no note, no flaw
// of any kind, with or without a CVE number. An unchecked or partial repo is
// never clean anywhere. A repo that is a product gets it only when the lookup
// answered with a version: without a version, or when the lookup failed, ran
// out of room or has not answered, its CVEs are not known and the tick would
// promise them.
//
// The last line of a repo tile reads the one story of the list of the repos
// (rowStateText in site/repos/list.js): with the one function of the results
// (nothingChecked) it tells what the list tells, and only a repo where no
// package had an exact version, or whose check did not answer, keeps the words
// "could not be checked".

import { nothingChecked } from '../repos/results.js';

// True when this system earns the tick. `info` is the store's systemInfo entry
// (state, version_form, products; for a repo system repo, status, reason,
// noVersion, without, harmful, more, notes), `counts` the countsOf result (total, unsure).
export function isClean(info, counts) {
  if (!info || !counts) return false;
  // a repo system: the rule of the repo check, then the same counts rule
  if (info.repo) return repoIsClean(info, counts);
  // the products were looked up and answered
  if (info.state !== 'ok') return false;
  // there are products to look up
  if (!info.products || !info.products.length) return false;
  // the version is understood: present and not the form the data does not know
  if (!info.version) return false;
  if (info.version_form === 'unknown') return false;
  return noFlaws(counts);
}

// The rule of isClean in site/repos/results.js on the drawing's own fields:
// read in full, a version for every package, no note, no flaw of any kind.
// The counts rule is the same as for every system. A repo that is a product
// also needs the product's answer: a version, and a lookup that answered.
function repoIsClean(info, counts) {
  if (info.state !== 'ok') return false;
  if (info.status !== 'ok') return false; // partial, not-found, limit, failed …
  if ((info.noVersion || 0) > 0) return false;
  if ((info.without || 0) > 0) return false;
  if ((info.harmful || 0) > 0) return false;
  if ((info.more || 0) > 0) return false;
  if ((info.notes || []).length > 0) return false;
  const product = info.product;
  if (product && (!product.version || product.state !== 'ok')) return false;
  return noFlaws(counts);
}

// Nothing affected and nothing to check by hand. The total is the count of
// every affected CVE; when a caller gives no total, it is worked out from the
// priority counts, so the tick is never wrong on an old-shaped counts.
function noFlaws(counts) {
  const total =
    typeof counts.total === 'number'
      ? counts.total
      : (counts.p1plus || 0) + (counts.p1 || 0) + (counts.p2 || 0) + (counts.p3 || 0) + (counts.p4 || 0) + (counts.unscored || 0);
  if (total > 0) return false;
  if ((counts.unsure || 0) > 0) return false;
  return true;
}

// The text that goes with the tick. One constant, so it never drifts.
export const CLEAN_TEXT = 'No known CVE';

// The text of a tile for every state, so no state is ever called "nothing
// urgent" when we do not know. Each state that is not checked has its own true
// text, and the tile carries a visible "?" sign (the unknown class) so it is
// never mistaken for a clean system. "Nothing urgent" is gone. `entry` is the
// entry of entryFor on the drawing's own repo, read only for a repo system.
export function tileStateText(info, counts, entry) {
  const c = counts || {};
  if (!info) return 'being looked up';
  // a repo system: its own words, and never the clean text unless the check
  // was read in full and holds no flaw of any kind
  if (info.repo) return repoTileText(info, c, entry);
  const state = info.state;
  if (state === 'waiting') return 'being looked up';
  if (state === 'no_product') return 'choose the product';
  if (state === 'unknown_product') return 'product not known';
  if (state === 'too_many' || state === 'failed') return 'could not be checked';
  // the lookup answered
  if (info.version_form === 'unknown') return 'version not understood';
  if (isClean(info, c)) return CLEAN_TEXT;
  const urgent = (c.p1plus || 0) + (c.p1 || 0);
  if (urgent) return urgent + ' to fix first';
  // a P1+ to check by hand is as urgent as it looks: the tile says it
  if (c.handP1plus) {
    return c.handP1plus + ' attacked CVE' + (c.handP1plus === 1 ? '' : 's') + ' to check by hand';
  }
  if (c.total) return c.total + ' to look at';
  if (c.unsure) return c.unsure + ' to check by hand';
  return CLEAN_TEXT;
}

// The tile text of a repo system: the check, the score, the reason of an
// unchecked repo, then the counts. `entry` is the entry of entryFor on the
// drawing's own repo, so the last line reads the one rule of nothingChecked,
// the same the list of the repos reads.
function repoTileText(info, c, entry) {
  const state = info.state;
  if (state === 'checking') return 'being checked';
  if (state === 'waiting') return 'being looked up';
  // a repo that is a product has the product's CVEs before anybody checked its
  // packages: they are said, "not checked yet" would hide them
  const known = !!info.product && ((c.total || 0) > 0 || (c.unsure || 0) > 0);
  if (state === 'unchecked' && !known) return info.reason || 'not checked yet';
  if (isClean(info, c)) return CLEAN_TEXT;
  const urgent = (c.p1plus || 0) + (c.p1 || 0);
  if (urgent) return urgent + ' to fix first';
  if (c.handP1plus) {
    return c.handP1plus + ' attacked CVE' + (c.handP1plus === 1 ? '' : 's') + ' to check by hand';
  }
  if (c.total) return c.total + ' to look at';
  if (c.unsure) return c.unsure + ' to check by hand';
  // The one story of the list of the repos (rowStateText in site/repos/list.js),
  // with the one function of the results (nothingChecked): a repo that was
  // checked and holds a package with an exact version says what the list says;
  // a repo where no package had a version, or whose check did not answer,
  // keeps these words.
  if (state === 'ok' && !info.product && entry && entry.checked && !nothingChecked(entry)) {
    return 'no CVE found in what could be checked';
  }
  return 'could not be checked';
}

// True when the system has not been checked, so the tile shows the "?" sign:
// no product, a product NVD does not know, a failed or waiting lookup, or a
// repo whose check runs, failed or was never made.
export function isUnknownState(info) {
  if (!info) return true;
  const state = info.state;
  return (
    state === 'waiting' ||
    state === 'no_product' ||
    state === 'unknown_product' ||
    state === 'too_many' ||
    state === 'failed' ||
    state === 'checking' ||
    state === 'unchecked'
  );
}
