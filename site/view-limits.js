// The limits of a view and the limits of the person, in one pure place
// (task 62): the limits a view file brings, the comparison that decides
// whether they differ from the person's own, and the two sentences the page
// says when they do. No DOM, no storage: site/app.js holds the state.
//
// A view file may carry its own limits. They hold for that view only: they
// are never written to localStorage, the page says so in a line while they
// stand, and "Use mine" brings the person's own back.

// The two limits as the page shows them: CVSS with one decimal ("9.0"),
// EPSS as a whole or one-decimal per cent ("50%", "55.5%").
export function fmtCvss(value) {
  return Number(value).toFixed(1);
}

export function fmtEpss(fraction) {
  const pct = Math.round(Number(fraction) * 1000) / 10;
  return (pct % 1 === 0 ? pct.toFixed(0) : pct.toFixed(1)) + '%';
}

// The limits a view file brings: the numbers it holds, the person's own for
// the ones it does not. Always gives both limits back.
export function viewLimitsOf(options, own) {
  const base = own || { cvss_threshold: 0, epss_threshold: 0 };
  const out = {
    cvss_threshold: base.cvss_threshold,
    epss_threshold: base.epss_threshold,
  };
  if (options && typeof options === 'object') {
    if (typeof options.cvss_threshold === 'number') out.cvss_threshold = options.cvss_threshold;
    if (typeof options.epss_threshold === 'number') out.epss_threshold = options.epss_threshold;
  }
  return out;
}

// True when two limit pairs differ, in either number.
export function limitsDiffer(a, b) {
  return (
    !a ||
    !b ||
    a.cvss_threshold !== b.cvss_threshold ||
    a.epss_threshold !== b.epss_threshold
  );
}

// The line that stands while a view's own limits are in use, before the
// "Use mine" button: "This view uses its own limits: CVSS from 9.0,
// EPSS from 50%."
export function limitsLine(cvss, epss) {
  return 'This view uses its own limits: CVSS from ' + fmtCvss(cvss) + ', EPSS from ' + fmtEpss(epss) + '.';
}

// The question before a view replaces what is there. When the file brings
// limits of its own, the question names them (task 62).
export function askQuestion(limits) {
  const head = 'This view holds your systems, versions and CVE list.';
  const tail = 'Replace your systems and list with it? Replacing can be undone.';
  if (!limits) return head + ' ' + tail;
  const own = 'It uses its own limits: CVSS from ' + fmtCvss(limits.cvss_threshold) + ', EPSS from ' + fmtEpss(limits.epss_threshold) + '.';
  return head + ' ' + own + ' ' + tail;
}
