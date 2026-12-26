import test from 'node:test';
import assert from 'node:assert/strict';
import {
  builtInAxes,
  axisValue,
  axisScale,
  spreadOf,
  comparePoints,
  offeredAxes,
  tickMarks,
  headlineParts,
} from '../site/compare/model.js';

const AXES = builtInAxes().concat([
  { id: 'kev.ransomware', label: 'Ransomware', type: 'flag', values: [] },
  { id: 'kev.required_action', label: 'Required action', type: 'category', values: [
    { value: 'patch', label: 'Patch' },
    { value: 'workaround', label: 'Workaround' },
    { value: 'none', label: 'None named' },
  ] },
  { id: 'nvd.references', label: 'References', type: 'number', scale: 'linear', values: [] },
]);

function finding(over = {}) {
  return Object.assign(
    {
      key: 't1\u0000CVE-2026-0001',
      cve: 'CVE-2026-0001',
      system: 't1',
      priority: 'P1+',
      days: 3,
      result: {
        epss: { score: 0.5 },
        cvss: { score: 9.1 },
        priority: 'P1+',
        published: '2026-06-15',
        kev: { added: '2026-06-01' },
      },
      extra: { systemValue: 4, metric: { 'kev.ransomware': true, 'kev.required_action': 'patch', 'nvd.references': 12 } },
    },
    over
  );
}

test('the built-in axes are the seven the task names, each once', () => {
  const axes = builtInAxes();
  assert.deepEqual(
    axes.map((a) => a.id),
    ['epss', 'cvss', 'priority', 'deadline', 'published', 'kev', 'value']
  );
  assert.deepEqual(
    axes.map((a) => a.label),
    ['Attack likelihood', 'CVSS score', 'Priority', 'Deadline', 'Date published', "Added to CISA's list", 'CVEs in the system']
  );
});

test('the axes read their values, and say unknown when the record does not', () => {
  const f = finding();
  const at = (id) => AXES.find((a) => a.id === id);
  assert.equal(axisValue(at('epss'), f.result, f.extra), 0.5);
  assert.equal(axisValue(at('cvss'), f.result, f.extra), 9.1);
  assert.equal(axisValue(at('priority'), f.result, f.extra), 0, 'P1+ is the first step');
  assert.equal(axisValue(at('deadline'), f.result, f.extra), 3, '3 days is its step');
  assert.equal(axisValue(at('value'), f.result, f.extra), 4);
  assert.equal(axisValue(at('published'), f.result, f.extra), Date.parse('2026-06-15'));
  assert.equal(axisValue(at('kev'), f.result, f.extra), Date.parse('2026-06-01'));
  assert.equal(axisValue(at('kev.ransomware'), f.result, f.extra), 1);
  assert.equal(axisValue(at('kev.required_action'), f.result, f.extra), 0);
  assert.equal(axisValue(at('nvd.references'), f.result, f.extra), 12);
  const unknown = finding({ result: { epss: null, cvss: null, kev: null }, extra: { metric: { 'kev.ransomware': null } } });
  assert.equal(axisValue(at('epss'), unknown.result, unknown.extra), null);
  assert.equal(axisValue(at('kev'), unknown.result, unknown.extra), null);
  assert.equal(axisValue(at('kev.ransomware'), unknown.result, unknown.extra), null);
});

test('an axis whose values are all unknown is not offered', () => {
  const axes = builtInAxes();
  const onlyEpss = [{ result: { epss: { score: 0.4 } }, extra: {} }];
  assert.deepEqual(
    offeredAxes(onlyEpss, axes).map((a) => a.id),
    ['epss', 'deadline'],
    'the likelihood is offered for its one value; the deadline is known for every finding, a missing date meaning the next upgrade'
  );
  const noScores = [{ result: { epss: null, cvss: null, kev: null, published: null }, extra: {} }];
  const ids = offeredAxes(noScores, axes).map((a) => a.id);
  assert.deepEqual(
    ids,
    ['deadline'],
    'the axes of pure unknowns are not offered, the deadline alone stays'
  );
  assert.deepEqual(offeredAxes([], axes), axes, 'no findings yet offers all, never an empty picker');
});

test('the ticks of an axis are the labels the task names', () => {
  const at = (id) => builtInAxes().find((a) => a.id === id);
  const texts = (axis, min, max) => tickMarks(axis, min, max).map((m) => m.text);
  assert.deepEqual(texts(at('cvss'), 0, 10), ['0', '2', '4', '6', '8', '10']);
  assert.deepEqual(texts(at('cvss'), 5, 8), ['6', '8'], 'only the ticks inside the span');
  assert.deepEqual(texts(at('epss'), 0, 1), ['1%', '10%', '50%']);
  assert.deepEqual(texts(at('priority'), 0, 4), ['P1+', 'P1', 'P2', 'P3', 'P4']);
  assert.deepEqual(texts(at('priority'), 1, 3), ['P1', 'P2', 'P3']);
  assert.deepEqual(texts(at('deadline'), 0, 3), ['3 days', '14 days', '60 days', 'next upgrade']);
  assert.deepEqual(texts(at('deadline'), 0, 1), ['3 days', '14 days']);
  const years = texts(at('published'), Date.parse('2024-03-01'), Date.parse('2026-06-01'));
  assert.deepEqual(years, ['2025', '2026'], 'a wide span is told in years, at the first of each year');
  const months = texts(at('kev'), Date.parse('2026-01-15'), Date.parse('2026-05-02'));
  assert.deepEqual(months, ['Feb 2026', 'Mar 2026', 'Apr 2026', 'May 2026'], 'a narrow span in months');
  assert.deepEqual(texts(at('value'), 0, 8), ['0', '2', '4', '6', '8']);
});

test('the scales place one value, all equal and the unknown', () => {
  const epss = AXES[0];
  const scale = axisScale(epss, 0, 1);
  assert.ok(Math.abs(scale(0.5) - Math.cbrt(0.5)) < 1e-9, 'the cube root, as on the list page');
  const flat = axisScale(epss, 0.4, 0.4);
  assert.equal(flat(0.4), 1, 'all equal stands at the end, never squashed at zero');
  assert.equal(scale(null), null);
  const prio = axisScale({ id: 'priority', type: 'category' }, 0, 4);
  assert.equal(prio(0), 1, 'P1+ stands where the high values stand');
  assert.equal(prio(4), 0);
  const dates = axisScale({ id: 'published', type: 'date' }, Date.parse('2026-01-01'), Date.parse('2026-12-31'));
  assert.equal(dates(Date.parse('2026-01-01')), 0);
  assert.equal(dates(Date.parse('2026-12-31')), 1);
});

test('the spread of a point is the same every time', () => {
  const a = spreadOf('t1\u0000CVE-2026-0001');
  const b = spreadOf('t1\u0000CVE-2026-0001');
  assert.deepEqual(a, b);
  assert.ok(Math.abs(a.dx) <= 1 && Math.abs(a.dy) <= 1);
});

test('the picture counts the unknown in their own strip', () => {
  const known = finding();
  const unknown = finding({
    key: 't2\u0000CVE-2026-0002',
    cve: 'CVE-2026-0002',
    system: 't2',
    result: { epss: null, cvss: null, priority: 'P2' },
    extra: { systemValue: 1, dependents: 0, metric: null },
  });
  const out = comparePoints([known, unknown], 'epss', 'cvss', AXES);
  assert.equal(out.points.length, 2);
  assert.equal(out.points[0].px !== null, true);
  assert.equal(out.points[1].px, null, 'the unknown stands in the strip, never at zero');
  assert.equal(out.points[1].py, null);
  assert.equal(out.unknownX, 1);
  assert.equal(out.unknownY, 1);
});

test('the picture carries the two text lines to the list', () => {
  const f = finding({ can: 'Attackers can reach files they should not', reason: 'attacked since 3 Dec' });
  const out = comparePoints([f], 'epss', 'cvss', AXES);
  assert.equal(out.points[0].can, 'Attackers can reach files they should not');
  assert.equal(out.points[0].reason, 'attacked since 3 Dec');
  // a finding without them gets empty strings, so the row never says "undefined"
  const bare = comparePoints([finding()], 'epss', 'cvss', AXES);
  assert.equal(bare.points[0].can, '');
  assert.equal(bare.points[0].reason, '');
});

test('the headline follows the axes and the filter, and never says zero stand out above rows', () => {
  const axes = builtInAxes();
  const at = (id) => axes.find((a) => a.id === id);
  const headlineText = (rows, x, y, filter) => {
    const parts = headlineParts(rows, x, y, filter);
    return parts.quiet + parts.answer;
  };
  const f = (over) => Object.assign({ priority: 'P2', days: 14 }, over);
  const rows = [f(), f(), f({ priority: 'P1+' }), f({ priority: 'P1' })];
  // the default pair and no filter: the sentence of today
  assert.equal(headlineText(rows, at('epss'), at('cvss'), 'all'), '2 to fix first: attacked, or severe and likely.');
  // the same pair with nothing standing out: the true sentence of the axes
  assert.equal(headlineText([f(), f()], at('epss'), at('cvss'), 'all'), '2 CVEs by attack likelihood and CVSS score.');
  // another pair: the two axes named
  assert.equal(headlineText(rows, at('priority'), at('published'), 'all'), '4 CVEs by priority and date published.');
  // the filter names itself, over the rows the filter keeps
  const kept = rows.filter((r) => r.priority === 'P1+');
  assert.equal(headlineText(kept, at('priority'), at('published'), 'P1+'), '1 P1+ CVE by priority and date published.');
  // the deadline axis with every finding at one step says the deadline
  const due = [f({ days: 3 }), f({ days: 3 }), f({ days: 3, priority: 'P1+' })];
  assert.equal(headlineText(due, at('deadline'), at('value'), 'all'), '3 CVEs are due within 3 days.');
  assert.equal(headlineText([f({ days: 14 })], at('deadline'), at('cvss'), 'all'), '1 CVE is due within 14 days.');
  // nothing in the view: no "stand out" above an empty list
  assert.equal(headlineText([], at('epss'), at('cvss'), 'all'), 'No CVEs to compare.');
  assert.equal(headlineText([], at('epss'), at('cvss'), 'P3'), 'No P3 CVEs to compare.');
});

test('the compare headline counts the certain ones, and with none the hand is the story', () => {
  const axes = builtInAxes();
  const at = (id) => axes.find((a) => a.id === id);
  const headlineText = (rows, x, y, filter) => {
    const parts = headlineParts(rows, x, y, filter);
    return parts.quiet + parts.answer;
  };
  const f = (over) => Object.assign({ priority: 'P2', days: 14 }, over);
  // a hand row does not "stand out": it is drawn and listed, not promised
  const mixed = [f({ priority: 'P1+', hand: true }), f()];
  assert.equal(
    headlineText(mixed, at('epss'), at('cvss'), 'all'),
    '2 CVEs by attack likelihood and CVSS score.'
  );
  // a certain P1+ stands out, with hand rows beside it
  const both = [f({ priority: 'P1+' }), f({ hand: true })];
  assert.equal(headlineText(both, at('epss'), at('cvss'), 'all'), '1 to fix first: attacked, or severe and likely.');
  // nothing certain at all: the ones to check by hand are the story (task 60)
  const handOnly = [f({ priority: 'P1+', hand: true }), f({ hand: true }), f({ hand: true })];
  assert.equal(headlineText(handOnly, at('epss'), at('cvss'), 'all'), '1 to check by hand first.');
  assert.equal(headlineText([f({ hand: true })], at('epss'), at('cvss'), 'all'), '1 CVE to check by hand.');
  // and the points carry the hand flag to the picture
  const out = comparePoints(
    [f({ key: 't1 CVE-1', hand: true, result: { epss: { score: 0.5 }, cvss: { score: 8 } }, extra: {} })],
    'epss',
    'cvss',
    axes
  );
  assert.equal(out.points[0].hand, true);
});