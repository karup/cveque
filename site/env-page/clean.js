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
