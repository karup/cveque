// The Compare view in numbers, without any DOM: the axes and their scales,
// the spread of the points that stand in one place, and the strip that holds
// the unknown values. The priority leads: the sign of a point follows P1+ to
// P4; the deadline is one of the axes and a text, never a sign.

// The order of the priorities, for the ordinal axes.
export const PRIORITY_ORDER = ['P1+', 'P1', 'P2', 'P3', 'P4'];

// The built-in axes: what every lookup answer carries, plus the plugin
// metrics the answer's `extra` holds. `get` takes one result and the store's
// facts about its system.
export function builtInAxes() {
  return [
    { id: 'epss', label: 'Attack likelihood', type: 'number', scale: 'cube' },
    { id: 'cvss', label: 'CVSS score', type: 'number', scale: 'linear' },
    { id: 'priority', label: 'Priority', type: 'category' },
    { id: 'deadline', label: 'Deadline', type: 'category' },
    { id: 'value', label: 'Value of the system', type: 'number', scale: 'linear' },
    { id: 'dependents', label: 'Dependents', type: 'number', scale: 'linear' },
    { id: 'published', label: 'Date published', type: 'date' },
  ];
}

export const DEADLINE_STEPS = [
  { id: 'all', label: 'All' },
  { id: '3', label: '3 days' },
  { id: '14', label: '14 days' },
  { id: '60', label: '60 days' },
  { id: 'next', label: 'Next upgrade' },
];

// The value of one finding on one axis, null when the record does not know.
export function axisValue(axis, result, extra) {
  if (!axis) return null;
  switch (axis.id) {
    case 'epss':
      return result && result.epss ? result.epss.score : null;
    case 'cvss':
      return result && result.cvss ? result.cvss.score : null;
    case 'priority':
      return result && result.priority ? PRIORITY_ORDER.indexOf(result.priority) : null;
    case 'deadline': {
      const days = result && result.days;
      if (days === 3) return 0;
      if (days === 14) return 1;
      if (days === 60) return 2;
      return 3; // at the next upgrade
    }    case 'value':
      return extra && typeof extra.systemValue === 'number' ? extra.systemValue : null;
    case 'dependents':
      return extra && typeof extra.dependents === 'number' ? extra.dependents : null;
    case 'published': {
      const iso = result && result.published;
      return iso ? Date.parse(iso) : null;
    }
    default: {
      const v = extra && extra.metric ? extra.metric[axis.id] : null;
      if (v === null || v === undefined) return null;
      if (axis.type === 'flag') return v ? 1 : 0;
      if (axis.type === 'category') {
        const at = (axis.values || []).findIndex((entry) => entry.value === v);
        return at < 0 ? null : at;
      }
      return Number(v);
    }
  }
}

// The place of a value on its axis, between 0 and 1: the cube root for the
// attack likelihood as on the list page, the plain span for the numbers, the
// step for the categories, the span of the days for the dates.
export function axisScale(axis, min, max) {
  const span = max - min;
  return (value) => {
    if (value === null || value === undefined || !Number.isFinite(value)) return null;
    if (axis && axis.scale === 'cube') {
      const lo = Math.cbrt(Math.min(min, 0));
      const hi = Math.cbrt(max);
      return hi === lo ? 0.5 : (Math.cbrt(value) - lo) / (hi - lo);
    }
    if (span === 0) return 0.5;
    return (value - min) / span;
  };
}

// The spread of a point that stands in one place with others: worked out
// from its id, so the same point lands in the same place every time.
export function spreadOf(key) {
  let h = 11;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) % 9973;
  return { dx: ((h % 13) - 6) / 6, dy: (((h >> 3) % 13) - 6) / 6 };
}

/**
 * comparePoints(results, xAxes, yAxes): one point per finding, in the order
 * of the list, with its place on both axes (null for the unknown), the strip
 * that holds the unknown of each axis with its count, and the sign of its
 * priority.
 */
export function comparePoints(findings, xId, yId, axes) {
  const xAxis = axes.find((a) => a.id === xId) || axes[0];
  const yAxis = axes.find((a) => a.id === yId) || axes[1];
  const raw = findings.map((f) => ({
    key: f.key,
    cve: f.cve,
    system: f.system,
    priority: f.priority,
    days: f.days,
    triage: !!f.triage,
    // the two text lines of the row, carried through to the list
    can: f.can || '',
    reason: f.reason || '',
    x: axisValue(xAxis, f.result, f.extra),
    y: axisValue(yAxis, f.result, f.extra),
  }));
  const xs = raw.filter((p) => p.x !== null).map((p) => p.x);
  const ys = raw.filter((p) => p.y !== null).map((p) => p.y);
  const sx = axisScale(xAxis, Math.min(...xs), Math.max(...xs));
  const sy = axisScale(yAxis, Math.min(...ys), Math.max(...ys));
  const unknownX = raw.filter((p) => p.x === null).length;
  const unknownY = raw.filter((p) => p.y === null).length;
  const points = raw.map((p) => {
    const spread = spreadOf(p.key);
    const px = p.x === null ? null : sx(p.x);
    const py = p.y === null ? null : sy(p.y);
    return Object.assign({}, p, { px, py, spread });
  });
  return { points, xAxis, yAxis, unknownX, unknownY, spanX: [Math.min(...xs), Math.max(...xs)], spanY: [Math.min(...ys), Math.max(...ys)] };
}

// The deadline filter: the findings whose deadline matches the button.
export function deadlineFilter(days, id) {
  if (!id || id === 'all') return true;
  if (id === 'next') return days === null || days === undefined;
  return days === Number(id);
}