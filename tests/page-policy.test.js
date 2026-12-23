// The page carries its own policy (task 3): the content policy of the dev
// server (dev.mjs) without frame-ancestors, which only works as a header, as
// a meta tag first in the head of site/index.html, and a no-referrer meta.
// This test keeps the two the same.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CSP_DIRECTIVES, CSP } from '../dev.mjs';

const html = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');

// The policy of the meta tag: the directives of the server, minus the ones a
// meta tag cannot carry (frame-ancestors only works as a header).
function metaPolicy() {
  return CSP_DIRECTIVES.filter((d) => !d.startsWith('frame-ancestors')).join('; ');
}

test('the head of the page carries the policy of the dev server', () => {
  const m = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(m, 'the head has the content policy meta');
  assert.equal(m[1], metaPolicy(), 'the meta is the server policy without frame-ancestors');
  // and the server itself still carries frame-ancestors, as a header
  assert.ok(CSP.includes("frame-ancestors 'self'"), CSP);
});

test('the policy meta is the first thing in the head', () => {
  const head = html.slice(html.indexOf('<head>'), html.indexOf('</head>'));
  const first = head.slice(head.indexOf('>') + 1).replace(/^\s+/, '');
  assert.ok(
    first.startsWith('<meta http-equiv="Content-Security-Policy"'),
    'the first element of the head is the policy: ' + first.slice(0, 60)
  );
});

test('the page asks for no referrer', () => {
  assert.ok(
    html.includes('<meta name="referrer" content="no-referrer">'),
    'the head has the no-referrer meta'
  );
});

test('the foot carries the data and credits part', () => {
  assert.ok(html.includes('<details class="credits">'), 'the foot has the credits');
  assert.ok(html.includes('<summary>Data and credits</summary>'), 'its summary names it');
  // the NVD notice as it stands, the EPSS link, and the other credits
  assert.ok(
    html.includes('This product uses data from the NVD API but is not endorsed or certified by the NVD.'),
    'the NVD notice stands as it is'
  );
  assert.ok(html.includes('href="https://www.first.org/epss"'), 'EPSS by FIRST links');
  assert.ok(html.includes('Known exploited vulnerabilities by CISA'), 'CISA is credited');
  assert.ok(html.includes('OSV, with advisories of the GitHub Advisory Database under CC BY 4.0'), 'OSV is credited');
  assert.ok(html.includes('Logos are trademarks of their owners'), 'the logos are named');
  // every link of the credits part goes nowhere with its window
  const credits = html.slice(html.indexOf('<details class="credits">'), html.indexOf('</footer>'));
  const links = credits.match(/<a [^>]*>/g) || [];
  assert.ok(links.length >= 1, 'the credits hold a link');
  for (const link of links) {
    assert.ok(link.includes('rel="noopener noreferrer"'), link);
  }
});
