import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PERIODS,
  WAY_TEXT,
  emptyText,
  filterRows,
  fmtDay,
  headlineFew,
  latestHash,
  legendEntries,
  parseHash,
  pct,
  rowModel,
  shownRows,
} from '../site/latest/model.js';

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
  assert.deepEqual(parseHash(''), { view: 'latest', layout: 'rank', period: 'week' });
  assert.deepEqual(parseHash('#latest'), { view: 'latest', layout: 'rank', period: 'week' });
  assert.deepEqual(parseHash('#latest/rank/month'), { view: 'latest', layout: 'rank', period: 'month' });
  assert.deepEqual(parseHash('#latest/rank/year'), { view: 'latest', layout: 'rank', period: 'year' });
  // an unknown period or layout falls back to the defaults, never to an error
  assert.deepEqual(parseHash('#latest/rank/day'), { view: 'latest', layout: 'rank', period: 'week' });
  assert.deepEqual(parseHash('#latest/now/week'), { view: 'latest', layout: 'rank', period: 'week' });
  assert.deepEqual(parseHash('#environment'), { view: 'environment' });
  assert.deepEqual(parseHash('#list'), { view: 'list' });
  assert.equal(latestHash('rank', 'month'), '#latest/rank/month');
  assert.equal(latestHash('nope', 'nope'), '#latest/rank/week');
  assert.equal(PERIODS.length, 3);
});

test('the headline speaks the numbers of the data', () => {
  assert.equal(headlineFew(37), 'Fix these 37 first.');
  assert.equal(headlineFew(12480), 'Fix these 12,480 first.');
  assert.equal(headlineFew(0), 'Nothing urgent in this period.');
  assert.equal(headlineFew(null), 'Nothing urgent in this period.');
});

test('a chance is told in per cent, the way the list page tells it', () => {
  assert.equal(pct(0.997), '99%');
  assert.equal(pct(0.99), '99%');
  assert.equal(pct(0.34), '34%');
  assert.equal(pct(0.099), '9.9%');
  assert.equal(pct(0), '0.0%');
  assert.equal(pct(null), '—');
  assert.equal(fmtDay('2026-12-16'), '16 Dec');
  assert.equal(fmtDay('not a date'), 'not a date');
});

test('a row in words: the can null shows nothing in its place', () => {
  const m = rowModel(row());
  assert.equal(m.doText, 'Attackers can do things they have no right to');
  assert.equal(m.pctText, '99%');
  assert.equal(m.isLib, true);
  assert.equal(m.kindText, 'web framework');
  assert.equal(m.wayText, WAY_TEXT.direct);
  assert.equal(m.whyText.includes('CISA saw attacks and listed it on 16 Dec.'), true);
  assert.equal(m.whyText.includes('severity 9.1 of 10'), true);
  // `can` null: nothing stands in its place, and no invented sentence
  const quiet = rowModel(row({ can: null }));
  assert.equal(quiet.doText, '');
  // no KEV listing: the other first sentence
  const notSeen = rowModel(row({ kev_added: null }));
  assert.equal(notSeen.whyText.startsWith('No attacks confirmed yet, but it is both severe and likely.'), true);
  // no CVSS: "not rated", never a zero
  const unscored = rowModel(row({ cvss: null }));
  assert.equal(unscored.whyText.includes('severity not rated.'), true);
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
      ['P1+', 'P1+ seen in attacks', 37],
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

test('the field filters the ranked list by product name, and nothing disappears', () => {
  const rows = [
    rowModel(row()),
    rowModel(row({ cve: 'CVE-2022-0342', name: 'Zyxel firewalls' })),
    rowModel(row({ cve: 'CVE-2025-4123', name: 'Grafana' })),
  ];
  assert.equal(filterRows(rows, '').length, 3);
  assert.equal(filterRows(rows, '   ').length, 3);
  assert.deepEqual(filterRows(rows, 'next').map((r) => r.cve), ['CVE-2025-29927']);
  assert.deepEqual(filterRows(rows, 'ZYXEL').map((r) => r.cve), ['CVE-2022-0342']);
  assert.deepEqual(filterRows(rows, 'zzz'), []);
  assert.equal(emptyText(''), 'Nothing here needs fixing first.');
  assert.equal(emptyText('zzz'), 'Nothing new for zzz yet.');
});

test('a thousand CVEs slice to eight and show all, in order', () => {
  const many = [];
  for (let i = 0; i < 1000; i++) {
    many.push(row({ cve: 'CVE-2024-' + String(i).padStart(6, '0'), name: 'Product ' + i, epss: (1000 - i) / 2000 }));
  }
  const models = many.map(rowModel);
  assert.equal(models.length, 1000);
  assert.equal(shownRows(models, 8).length, 8);
  assert.equal(shownRows(models, 8)[0].cve, 'CVE-2024-000000');
  assert.equal(shownRows(models, 1e6).length, 1000);
  assert.equal(shownRows(models, 0).length, 0);
  assert.equal(shownRows(models, -3).length, 0);
  assert.equal(filterRows(models, 'product 997 ').length, 1);
});