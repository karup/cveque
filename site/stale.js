// The notice about old data (task 70): a state, not a message. It stands while
// the data of the visit is older than 48 hours. A message (an error, "Ranking
// …") may stand in front of it; when that message goes, the notice stands again
// as long as the data is old, and a new boot() with fresh data takes it away.
//
// These are the pure words of that state. The page (site/app.js) puts them on
// the screen and decides when a message covers them; the day is handed in as a
// function, so the words are tested without a clock, a DOM or a locale of its
// own. The 48 hours themselves are the worker's rule (site/local/worker.js);
// nothing here counts them again.

// The banner sentence for old data, or '' when the data is not old. It is the
// notice that stands while the data is old and returns when a message goes.
export function staleNotice(meta, formatDay) {
  if (!meta || !meta.stale || !meta.built_at) return '';
  return 'The data is from ' + formatDay(meta.built_at) + ' and is older than 48 hours.';
}

// The date line of the header and of the foot ("Data from …"). It says the
// data is old in words, so the environment and the compare, which hide the
// banner by CSS, still tell a person that the data is old; no new box.
export function dateLine(meta, formatDay) {
  if (!meta || !meta.built_at) return '';
  const base = 'Data from ' + formatDay(meta.built_at);
  return meta.stale ? base + ', older than 48 hours.' : base;
}
