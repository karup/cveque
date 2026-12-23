// The one meaning of the green tick, for the map tiles, the system lists and
// anything else that would mark a system as clean. A tick reads as "safe", so
// it is given only when everything is known: the products were looked up, the
// version is understood, and nothing is affected and nothing is left to check
// by hand. A system without a version, without products, or with any affected
// or check-by-hand CVE gets no tick, only its rings and numbers.

// True when this system earns the tick. `info` is the store's systemInfo entry
// (state, version_form, products), `counts` the countsOf result (total, unsure).
export function isClean(info, counts) {
  if (!info || !counts) return false;
  // the products were looked up and answered
  if (info.state !== 'ok') return false;
  // there are products to look up
  if (!info.products || !info.products.length) return false;
  // the version is understood: present and not the form the data does not know
  if (!info.version) return false;
  if (info.version_form === 'unknown') return false;
  // nothing affected and nothing to check by hand. The total is the count of
  // every affected CVE; when a caller gives no total, it is worked out from the
  // priority counts, so the tick is never wrong on an old-shaped counts.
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
// never mistaken for a clean system. "Nothing urgent" is gone.
export function tileStateText(info, counts) {
  const c = counts || {};
  if (!info) return 'being looked up';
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
  // a P1+ to check by hand is as urgent as it looks: the tile says it (task 60)
  if (c.handP1plus) {
    return c.handP1plus + ' attacked CVE' + (c.handP1plus === 1 ? '' : 's') + ' to check by hand';
  }
  if (c.total) return c.total + ' to look at';
  if (c.unsure) return c.unsure + ' to check by hand';
  return CLEAN_TEXT;
}

// True when the system has not been checked, so the tile shows the "?" sign:
// no product, a product NVD does not know, a failed or waiting lookup.
export function isUnknownState(info) {
  if (!info) return true;
  const state = info.state;
  return (
    state === 'waiting' ||
    state === 'no_product' ||
    state === 'unknown_product' ||
    state === 'too_many' ||
    state === 'failed'
  );
}
