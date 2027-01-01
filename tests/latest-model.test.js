import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PERIODS,
  PERIOD_WORDS,
  WAY_TEXT,
  emptyText,
  fmtDay,
  headlineFew,
  ledeText,
  latestHash,
  legendEntries,
  parseHash,
  pct,
  rowModel,
  placeItems,
  pictureRows,
  depsSplit,
  pkgLabel,
  tabName,
  defaultPeriod,
  YEAR_WHY,
  exactSuggestionAt,
  addedForText,
  NEXT_UP_LINE,
  NEXT_UP_LINE_EXPLOIT,
  nextUpLine,
  nextUpOf,
  moreLine,
  shownLine,
} from '../site/latest/model.js';
import { logoForName } from '../site/env-page/icons.js';

// A row of the answer, in its shape, with the fields a test cares about.
function row(over = {}) {
  return {
    cve: 'CVE-2025-29927',
    priority: 'P1+',
    name: 'Next.js',
    kind: 'lib-frame',
    way: 'direct',
    packages: [{ ecosystem: 'npm', name: 'next' }],
    packages_total: 1,
    can: 'do things they have no right to',
    weakness: 'CWE-863',
    cvss: 9.1,
    epss: 0.997,
    kev_added: '2026-12-16',
    description: 'A bypass of authorization checks.',
    ...over,
  };
}

test('the hash carries the view and the period, and falls back quietly', () => {
  // the first page is now Levels, on the week
  assert.deepEqual(parseHash(''), { view: 'latest', layout: 'levels', period: null });
  assert.deepEqual(parseHash('#latest'), { view: 'latest', layout: 'levels', period: null });
  assert.deepEqual(parseHash('#latest/rank/month'), { view: 'latest', layout: 'rank', period: 'month' });
  assert.deepEqual(parseHash('#latest/rank/year'), { view: 'latest', layout: 'rank', period: 'year' });
  // an unknown period or layout falls back to the defaults, never to an error
  assert.deepEqual(parseHash('#latest/rank/decade'), { view: 'latest', layout: 'rank', period: null });
  // an unknown layout falls back to Levels; the period is kept when it is one
  assert.deepEqual(parseHash('#latest/now/week'), { view: 'latest', layout: 'levels', period: 'week' });
  // the old "#latest/way/..." opens Levels with that period
  assert.deepEqual(parseHash('#latest/way/week'), { view: 'latest', layout: 'levels', period: 'week' });
  assert.deepEqual(parseHash('#latest/way'), { view: 'latest', layout: 'levels', period: null });
  assert.deepEqual(parseHash('#latest/saas/year'), { view: 'latest', layout: 'saas', period: 'year' });
  assert.deepEqual(parseHash('#environment'), { view: 'environment' });
  // the fix queue is gone: an old #queue bookmark opens Your environment
  assert.deepEqual(parseHash('#queue'), { view: 'environment' });
  assert.deepEqual(parseHash('#list'), { view: 'list' });
  // the how page: its own view, and nothing after the word matters
  assert.deepEqual(parseHash('#how'), { view: 'how' });
  assert.deepEqual(parseHash('#how/anything'), { view: 'how' });
  assert.equal(latestHash('rank', 'month'), '#latest/rank/month');
  assert.equal(latestHash('nope', 'nope'), '#latest/levels/week');
  assert.deepEqual(parseHash('#latest/rank/day'), { view: 'latest', layout: 'rank', period: 'day' });
  assert.equal(latestHash('saas', 'day'), '#latest/saas/day');
  assert.deepEqual(PERIODS.map((p) => PERIOD_WORDS[p]), ['in 24 hours', 'this week', 'this month', 'this year']);
  // the levels and ranked views start on the week, the layouts on the year
  assert.equal(defaultPeriod('levels'), 'week');
  assert.equal(defaultPeriod('rank'), 'week');
  assert.equal(defaultPeriod('saas'), 'year');
  assert.equal(tabName('levels'), 'Levels');
  assert.equal(tabName('rank'), 'Ranked');
  assert.equal(tabName('deps'), 'Dependencies');
  assert.equal(tabName('office', [{ id: 'office', name: 'Company' }]), 'Company');
  assert.equal(PERIODS.length, 4);
});

test('a place holds its accepts, and the picture holds what they hold', () => {
  const layout = { id: 'saas', by: 'kind', rows: [[{ name: 'Firewall and VPN', accepts: ['edge'], size: 2 }]] };
  const rows = [
    { cve: 'a', kind: 'edge', kev_added: '2026-12-16' },
    { cve: 'b', kind: 'edge', kev_added: null },
    { cve: 'c', kind: 'web', kev_added: null },
    { cve: 'd', kind: null, kev_added: null },
  ];
  assert.deepEqual(placeItems(layout, rows, layout.rows[0][0]).map((t) => t.cve), ['a', 'b']);
  assert.equal(pictureRows(layout, rows).length, 2, 'the web and the no-kind are not held');
  const way = { id: 'way', by: 'way', rows: [[{ name: 'Straight in', accepts: ['direct'] }]] };
  const ways = [
    { cve: 'x', way: 'direct' },
    { cve: 'y', way: 'click' },
  ];
  assert.deepEqual(placeItems(way, ways, way.rows[0][0]).map((t) => t.cve), ['x']);
});

test('the dependencies view shows every library, and the list follows it', () => {
  const rows = [];
  for (let i = 0; i < 13; i++) {
    rows.push({ cve: 'L' + i, kind: 'lib-frame', packages: [{ ecosystem: 'npm', name: 'p' + i }] });
  }
  rows.push({ cve: 'N', kind: 'web', packages: [] });
  rows.push({ cve: 'Q', kind: 'lib-log', packages: [] });
  const split = depsSplit(rows);
  assert.equal(split.libs.length, 14, 'the picture shows every library');
});

test('the line under the headline names the period and the order', () => {
  assert.equal(
    ledeText('2026-12-15'),
    'Worldwide: new, or newly attacked, since 15 Dec. Attacked ones first.'
  );
  assert.equal(ledeText(null), 'Worldwide: attacked ones first, then the most likely.');
  // an old CVE that CISA listed inside the period says so; a new one does not
  const old = rowModel({ cve: 'CVE-2022-0342', kev_added: '2026-12-16', can: 'run code' }, '2026-12-15', 2026);
  assert.equal(old.oldText, 'attacked since 16 Dec');
  assert.equal(old.doText, 'Attackers can run code');
  const fresh = rowModel({ cve: 'CVE-2026-0342', kev_added: '2026-12-16' }, '2026-12-15', 2026);
  assert.equal(fresh.oldText, '');
  const noKev = rowModel({ cve: 'CVE-2022-0342', kev_added: null }, '2026-12-15', 2026);
  assert.equal(noKev.oldText, '');
  assert.equal(rowModel(row()).oldText, '', 'without a period nothing is old');
  // a day outside the data's year carries the year with it
  assert.equal(
    ledeText('2025-12-22', 2026),
    'Worldwide: new, or newly attacked, since 22 Dec 2025. Attacked ones first.'
  );
  const oldYear = rowModel({ cve: 'CVE-2022-0342', kev_added: '2025-12-20' }, '2025-12-22', 2026);
  assert.equal(oldYear.oldText, 'attacked since 20 Dec 2025');
});

test('the line under the headline begins with the day of the data', () => {
  const week = 'Worldwide: new, or newly attacked, since 24 Dec. Attacked ones first.';
  assert.equal(ledeText('2026-12-24', 2026, false, '2026-12-31T17:46:18Z'), 'Updated 31 Dec. ' + week);
  assert.equal(ledeText('2026-12-24', 2026, false, null), week, 'no day before the page knows it');
  assert.equal(
    ledeText('2026-12-27', 2026, false, '2027-01-03T09:12:00Z'),
    'Updated 3 Jan 2027. Worldwide: new, or newly attacked, since 27 Dec. Attacked ones first.'
  );
  assert.ok(ledeText('2025-12-31', 2026, true, '2026-12-31T17:46:18Z').endsWith(YEAR_WHY));
});

test('a view that opened on the year by the page\'s own choice says why', () => {
  const base = 'Worldwide: new, or newly attacked, since 22 Dec 2025. Attacked ones first.';
  assert.equal(YEAR_WHY, 'A year, because one week is too thin for this picture.');
  assert.equal(ledeText('2025-12-22', 2026, true), base + ' A year, because one week is too thin for this picture.');
  assert.equal(ledeText('2025-12-22', 2026, false), base, 'a period that was chosen says nothing');
  // the sentence follows the line, also when the answer carries no day
  assert.equal(ledeText(null, null, true), 'Worldwide: attacked ones first, then the most likely. A year, because one week is too thin for this picture.');
});

test('the submit takes the suggestion that equals the text, and says what was made of it', () => {
  const suggestions = [{ label: 'Wordpress plugin' }, { label: 'WordPress' }];
  assert.equal(exactSuggestionAt(suggestions, 'wordpress'), 1, 'the one that equals wins over one that only begins alike');
  assert.equal(exactSuggestionAt(suggestions, 'Wordpress'), 1, 'without case');
  assert.equal(exactSuggestionAt(suggestions, 'wordpres'), -1, 'none equals a short text');
  assert.equal(exactSuggestionAt(suggestions, ''), -1);
  assert.equal(exactSuggestionAt([], 'x'), -1);
  assert.equal(exactSuggestionAt(null, 'x'), -1);
  assert.equal(addedForText('WordPress', 'wordpres'), 'Added WordPress for "wordpres".');
});

test('the "Next up" line follows the rows: a public exploit is said', () => {
  assert.equal(nextUpLine([]), NEXT_UP_LINE);
  assert.equal(nextUpLine([{ exploit: false }, { exploit: null }]), NEXT_UP_LINE);
  assert.equal(nextUpLine(null), NEXT_UP_LINE);
  assert.equal(
    nextUpLine([{ exploit: false }, { exploit: true }]),
    NEXT_UP_LINE_EXPLOIT
  );
  assert.equal(
    NEXT_UP_LINE_EXPLOIT,
    'Severe, and CISA calls them easy to automate with full control. Not on CISA’s list of attacked ones, but some have a public exploit.'
  );
});

test('the picture holds every row one place holds, in the order of the list', () => {
  const layout = {
    id: 'saas',
    by: 'kind',
    rows: [
      [{ name: 'Edge', accepts: ['edge'] }, { name: 'Bal', accepts: ['balancer'] }],
      [{ name: 'Web', accepts: ['web'] }],
    ],
  };
  const rows = [
    { cve: 'a', kind: 'edge' },
    { cve: 'b', kind: 'web' },
    { cve: 'c', kind: 'balancer' },
    { cve: 'd', kind: 'mail' },
  ];
  assert.deepEqual(pictureRows(layout, rows).map((t) => t.cve), ['a', 'b', 'c']);
  assert.deepEqual(pictureRows(null, rows), rows, 'no layout: the whole list');
});

test('a package name keeps its group when the short name is not alone', () => {
  assert.deepEqual(pkgLabel('next', false), { text: 'next', full: 'next' });
  assert.deepEqual(pkgLabel('org.apache.axis:axis', false), { text: 'axis', full: 'org.apache.axis:axis' });
  assert.deepEqual(pkgLabel('org.apache.axis:axis', true), {
    text: 'org.apache.axis:axis',
    full: 'org.apache.axis:axis',
  });
  const long = pkgLabel('com.example:very-long-artifact-name', true);
  assert.ok(long.text.includes('…'), 'cut in the middle when too long');
  assert.equal(long.full, 'com.example:very-long-artifact-name');
});

test('the headline speaks the numbers of the data', () => {
  assert.equal(headlineFew(37), 'Fix these 37 first.');
  assert.equal(headlineFew(12480), 'Fix these 12,480 first.');
  assert.equal(headlineFew(0), 'Nothing urgent in this period.');
  assert.equal(headlineFew(null), 'Nothing urgent in this period.');
});

test('a chance is told in whole per cent, with over 99 and under 1 at the ends', () => {
  assert.equal(pct(0.997), 'over 99%');
  assert.equal(pct(0.995), 'over 99%', 'above 99 the whole number would promise too much');
  assert.equal(pct(0.99), '99%');
  assert.equal(pct(0.34), '34%');
  assert.equal(pct(0.099), '10%', 'whole per cent, never a decimal');
  assert.equal(pct(0.01), '1%');
  assert.equal(pct(0.005), 'under 1%');
  assert.equal(pct(0), 'under 1%');
  assert.equal(pct(null), '·');
  assert.equal(fmtDay('2026-12-16'), '16 Dec');
  assert.equal(fmtDay('not a date'), 'not a date');
});

test('a row in words: the can null shows nothing in its place', () => {
  const m = rowModel(row());
  assert.equal(m.doText, 'Attackers can do things they have no right to');
  assert.deepEqual(m.likely, ['over 99%', 'likely']);
  assert.equal(m.isLib, true);
  assert.equal(m.kindText, 'web framework');
  assert.equal(m.wayText, WAY_TEXT.direct);
  assert.equal(m.whyText.includes('CISA listed it as attacked on 16 Dec.'), true);
  assert.equal(m.whyText.includes('Over 99% chance of attacks in the next 30 days'), true, 'the chance opens its sentence with a capital');
  assert.equal(m.whyText.includes('severity 9.1 of 10'), true);
  // `can` null: nothing stands in its place, and no invented sentence
  const quiet = rowModel(row({ can: null }));
  assert.equal(quiet.doText, '');
  // no KEV listing: the first sentence follows the priority, one row of each
  const notSeen = (priority) => rowModel(row({ kev_added: null, priority }));
  assert.equal(notSeen('P1+').whyText.startsWith('No known attacks yet, but it is both severe and likely.'), true, 'a P1+ is attacked, it keeps the P1 words');
  assert.equal(notSeen('P1').whyText.startsWith('No known attacks yet, but it is both severe and likely.'), true);
  assert.equal(notSeen('P2').whyText.startsWith('No known attacks. Severe, but an attack is less likely.'), true);
  assert.equal(notSeen('P3').whyText.startsWith('No known attacks. Likely, but less severe.'), true);
  assert.equal(notSeen('P4').whyText.startsWith('No known attacks. Less severe, and an attack is less likely.'), true);
  assert.equal(notSeen(null).whyText.startsWith('No known attacks. Not rated yet.'), true);
  // the finding of the task: a P2 with 13% never says "both severe and likely"
  const mild = rowModel(row({ kev_added: null, priority: 'P2', epss: 0.13, cvss: 9.8 }));
  assert.equal(
    mild.whyText,
    'No known attacks. Severe, but an attack is less likely. 13% chance of attacks in the next 30 days, severity 9.8 of 10.'
  );
  // no CVSS: "not rated yet", never a zero
  const unscored = rowModel(row({ cvss: null }));
  assert.equal(unscored.whyText.includes('severity not rated yet.'), true);
  // no EPSS either, as for a CVE that CISA lists before NVD has it: not known, never "under 1%"
  const unknown = rowModel(row({ cvss: null, epss: null }));
  assert.deepEqual(unknown.likely, ['–', 'not known']);
  assert.equal(unknown.epss, null);
  assert.equal(unknown.whyText, 'CISA listed it as attacked on 16 Dec. Chance of attacks not known yet, severity not rated yet.');
});

test('a row carries the public exploit as a fact, and only as one', () => {
  assert.equal(rowModel(row({ exploit: true })).exploit, true);
  // missing in old files, or null: false, and the label function decides
  // where the label stands from there
  assert.equal(rowModel(row()).exploit, false);
  assert.equal(rowModel(row({ exploit: null })).exploit, false);
  // the model never lets the fact reach the words of the row
  assert.equal(rowModel(row({ exploit: true })).whyText, rowModel(row()).whyText);
});

test('a row without a kind or a way says so, and a library counts its packages', () => {
  const m = rowModel(row({ kind: null, way: 'nowhere', packages: [], packages_total: 0 }));
  assert.equal(m.isLib, false);
  assert.equal(m.wayText, WAY_TEXT.none);
  assert.equal(m.packagesText, '');
  const many = rowModel(
    row({
      kind: 'lib-parse',
      packages: [
        { ecosystem: 'npm', name: 'a' },
        { ecosystem: 'npm', name: 'b' },
        { ecosystem: 'PyPI', name: 'c' },
        { ecosystem: 'PyPI', name: 'd' },
      ],
      packages_total: 6,
    })
  );
  assert.equal(many.packagesText, 'a (npm), b (npm), c (PyPI), d (PyPI), +2 more');
  assert.equal(many.kindText, 'library that reads data others send');
});

test('the legend names every priority and counts the unscored', () => {
  const entries = legendEntries({ 'P1+': 37, P1: 0, P2: 2664, P3: 0, P4: 1331 }, 786);
  assert.deepEqual(
    entries.map((e) => [e.key, e.name, e.count]),
    [
      ['P1+', 'P1+ attacked', 37],
      ['P2', 'P2 severe, not likely', 2664],
      ['P4', 'P4 can wait', 1331],
      ['unscored', 'not rated yet', 786],
    ]
  );
  // the shapes: red is a diamond, orange a circle
  assert.equal(entries[0].shape, 'diamond');
  assert.equal(entries[1].shape, 'circle');
  // an empty answer still names the priorities it has
  assert.deepEqual(legendEntries({}, 0).map((e) => e.key), ['unscored']);
});

test('a cut description ends at a word with an ellipsis', () => {
  const long = 'A'.repeat(320) + ' broken wo';
  const cut = rowModel(row({ description: long }));
  assert.equal(cut.descText.endsWith(' …'), true);
  assert.ok(cut.descText.length <= 330, 'the cut is short of the cap');
  assert.ok(!cut.descText.includes('broken wo'), 'the last word is gone');
  assert.ok(cut.descText.includes('broken'), 'the last whole word stays');
  // one that was not cut stays, even without a full stop
  const whole = rowModel(row({ description: 'A short sentence' }));
  assert.equal(whole.descText, 'A short sentence');
  // one that ends with a full stop stays
  const done = rowModel(row({ description: 'A'.repeat(320) + ' end.' }));
  assert.equal(done.descText.endsWith('end.'), true);
  assert.equal(done.descText.includes('…'), false);
});

test('the quiet line of the empty list says what it looked for', () => {
  assert.equal(emptyText(''), 'Nothing here needs fixing first.');
  assert.equal(emptyText('zzz'), 'Nothing new for zzz yet.');
});

test('a logo is matched by product name or CPE name, and only with a logo', () => {
  const products = [
    { id: 'nginx', name: 'The nginx project', cpe: ['cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*'] },
    { id: 'made_up', name: 'Made Up', cpe: ['cpe:2.3:a:made:up:1.0:*:*:*:*:*:*:*'] },
  ];
  assert.ok(logoForName(products, 'The nginx project'), 'by its name');
  assert.ok(logoForName(products, ' NGINX '), 'case and space aside');
  assert.ok(logoForName(products, 'nginx'), 'by the name in its CPE');
  assert.equal(logoForName(products, 'made up'), null, 'a product without a logo has no icon');
  assert.equal(logoForName(products, 'not there'), null);
  assert.equal(logoForName(null, 'nginx'), null);
});

// --- "Next up" ---------------------------------------------------------------

test('the "Next up" part comes from the data, and older data has none', () => {
  const rows = [{ cve: 'CVE-2025-0001', priority: 'P2' }];
  // the keys stand: the whole and the list come through as they are
  const up = nextUpOf({ next_total: 206, next: rows });
  assert.deepEqual(up, { total: 206, rows });
  // older data has neither key: the page shows nothing new and no error
  assert.equal(nextUpOf({ first: [] }), null);
  assert.equal(nextUpOf({}), null);
  assert.equal(nextUpOf(null), null);
  // a wrong `next_total` is no whole; the page shows nothing new
  assert.equal(nextUpOf({ next: rows, next_total: 'many' }), null);
  assert.equal(nextUpOf({ next: rows, next_total: null }), null);
  // a whole of zero with an empty list is a real answer: nothing to show
  assert.deepEqual(nextUpOf({ next_total: 0, next: [] }), { total: 0, rows: [] });
  // a `next` that is not a list holds no rows, never an error
  assert.deepEqual(nextUpOf({ next_total: 3, next: 'no' }), { total: 3, rows: [] });
});

test('the quiet line below "Next up" holds only the parts above 0', () => {
  const counts = { 'P1+': 37, P1: 0, P2: 2664, P3: 0, P4: 1331 };
  // both parts stand, with their thousands
  assert.equal(
    moreLine(counts, 7, 786),
    '2,657 more are severe, with no known attacks. 786 are not rated yet.'
  );
  // only the severe part: nothing is unscored
  assert.equal(moreLine(counts, 7, 0), '2,657 more are severe, with no known attacks.');
  // only the unscored part: every P2 is already in the short list
  assert.equal(moreLine(counts, 2664, 786), '786 are not rated yet.');
  // the short list holds more than the counts name: the severe part is gone
  assert.equal(moreLine(counts, 3000, 786), '786 are not rated yet.');
  // both parts at or below 0: no line at all
  assert.equal(moreLine(counts, 3000, 0), '');
  assert.equal(moreLine({ P2: 0 }, 0, 0), '');
  assert.equal(moreLine({ P2: 0 }, 5, 0), '');
  // one of each: the words follow the number
  assert.equal(moreLine({ P2: 8 }, 7, 1), '1 more is severe, with no known attacks. 1 is not rated yet.');
  // no counts and no numbers: still no line, never an error
  assert.equal(moreLine(null, null, null), '');
  assert.equal(moreLine({}, 0, 0), '');
  // the words never say "urgent" and never say "attacked"
  const line = moreLine(counts, 7, 786);
  assert.equal(/urgent|attacked/.test(line), false);
});

test('the quiet line names the words of the page', () => {
  assert.equal(
    NEXT_UP_LINE,
    'Severe, and CISA calls them easy to automate with full control. No known attacks.'
  );
  assert.equal(/urgent|attacked/.test(NEXT_UP_LINE), false);
});

test('the cut line says how much of the whole the list holds', () => {
  // the whole is more than the list: the cut is named
  assert.equal(shownLine(206, 40), '40 of 206 shown, the highest EPSS first.');
  // the whole fits the list: no cut line
  assert.equal(shownLine(7, 7), '');
  assert.equal(shownLine(0, 0), '');
  assert.equal(shownLine(3, 5), '');
});
