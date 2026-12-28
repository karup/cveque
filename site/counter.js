// The visit counter of the public site. The page of this repo has none: only
// a build that names a counter (CVEQUE_COUNTER, tools/build-site.mjs) writes
// its address into the head and into the content policy, so a fork or a copy
// of your own counts nothing and asks nobody.
//
// One small picture is asked once when the page opens. It says "somebody
// opened the page" and nothing else: no view, no list, no system, no search,
// no referrer and no cookie. A browser that asks not to be tracked (Global
// Privacy Control or Do Not Track) and one that a script drives ask nothing.

export const COUNTER_NOTE =
  ' This site counts visits with GoatCounter, without cookies and without anything you type or open.';

/** The address of the counter, or null when this copy has none. */
export function counterOf(doc) {
  const meta = doc.querySelector('meta[name="visit-counter"]');
  const address = meta && meta.getAttribute('content');
  return address && address.startsWith('https://') ? address : null;
}

/** Counts this visit; true when it was counted. */
export function countVisit(address, nav, makeImage) {
  if (!address || nav.globalPrivacyControl || nav.doNotTrack === '1') return false;
  if (nav.webdriver || /HeadlessChrome/.test(nav.userAgent || '')) return false;
  const image = makeImage();
  image.referrerPolicy = 'no-referrer';
  image.src = address + '?p=/';
  return true;
}
