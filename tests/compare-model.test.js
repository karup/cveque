import test from 'node:test';
import assert from 'node:assert/strict';
import {
  builtInAxes,
  axisValue,
  axisScale,
  spreadOf,
  comparePoints,
  deadlineFilter,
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
      result: { epss: { score: 0.5 }, cvss: { score: 9.1 }, priority: 'P1+', published: '2026-06-15' },
      extra: { systemValue: 4, dependents: 2, metric: { 'kev.ransomware': true, 'kev.required_action': 'patch', 'nvd.references': 12 } },
    },
    over
  );
}

test('the axes read their values, and say unknown when the record does not', () => {
  const f = finding();
  assert.equal(axisValue(AXES[0], f.result, f.extra), 0.5);
  assert.equal(axisValue(AXES[1], f.result, f.extra), 9.1);
  assert.equal(axisValue(AXES[2], f.result, f.extra), 0, 'P1+ is the first step');
  assert.equal(axisValue(AXES[3], f.result, f.extra), 3, '3 days is its step');
  assert.equal(axisValue(AXES[4], f.result, f.extra), 4);
  assert.equal(axisValue(AXES[5], f.result, f.extra), 2);
  assert.equal(axisValue(AXES.find((a) => a.id === 'kev.ransomware'), f.result, f.extra), 1);
  assert.equal(axisValue(AXES.find((a) => a.id === 'kev.required_action'), f.result, f.extra), 0);
  assert.equal(axisValue(AXES.find((a) => a.id === 'nvd.references'), f.result, f.extra), 12);
  const unknown = finding({ result: { epss: null, cvss: null }, extra: { metric: { 'kev.ransomware': null } } });
  assert.equal(axisValue(AXES[0], unknown.result, unknown.extra), null);
  assert.equal(axisValue(AXES.find((a) => a.id === 'kev.ransomware'), unknown.result, unknown.extra), null);
});

test('the scales place one value, all equal and the unknown', () => {
  const epss = AXES[0];
  const scale = axisScale(epss, 0, 1);
  assert.ok(Math.abs(scale(0.5) - Math.cbrt(0.5)) < 1e-9, 'the cube root, as on the list page');
  const flat = axisScale(epss, 0.4, 0.4);
  assert.equal(flat(0.4), 1, 'all equal stands at the end, never squashed at zero');
  assert.equal(scale(null), null);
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

test('the deadline filter keeps the findings of its step', () => {
  assert.equal(deadlineFilter(3, '3'), true);
  assert.equal(deadlineFilter(14, '3'), false);
  assert.equal(deadlineFilter(null, 'next'), true);
  assert.equal(deadlineFilter(60, 'next'), false);
  assert.equal(deadlineFilter(3, 'all'), true);
});