// The two sentences of the effect line, pure so the tests read them without a
// page: the first line, what is there to see, and the tail, what the last
// change did. The page (env-page/page.js) builds them from the store and puts
// them in the line under the headline.

import { fmtInt } from './dom.js';

/**
 * The first line of the effect line. "N CVEs in your systems." while anything
 * is judged; while everything is "check by hand" the zero would read as
 * nothing there, so the line says the number to check and, when a version is
 * missing, says so: "274 CVEs to check, version missing."
 */
export function checkLine(sum, missingVersion) {
  const s = sum || { cves: 0, unsure: 0 };
  if (!s.cves && s.unsure) {
    return fmtInt(s.unsure) + ' CVEs to check' + (missingVersion ? ', version missing' : '') + '.';
  }
  return fmtInt(s.cves) + ' CVEs in your systems.';
}

/**
 * The tail of the effect line, after the first line: what the last change did.
 * The clause of an added system without a version leads when the lookup has
 * already named CVEs for it ("Tomcat added. Give its version to see which of
 * 274 CVEs apply."); a change with a movement keeps the colon list; a change
 * that moved nothing says so ("Firewall added. No CVE moved."); the undo says
 * only what it undid ("Undone.", or the list when the undo moved CVEs).
 */
export function effectTail(text, parts, opts = {}) {
  if (!text) return '';
  const moved = parts && parts.length;
  if (opts.addClause > 0) {
    if (opts.addClause === 1) return ' ' + text + '. Give its version to see if its 1 CVE applies.';
    return ' ' + text + '. Give its version to see which of ' + fmtInt(opts.addClause) + ' CVEs apply.';
  }
  if (moved) return ' ' + text + ': ' + parts.join(', ');
  if (opts.kind === 'undo') return ' Undone.';
  return ' ' + text + '. No CVE moved.';
}