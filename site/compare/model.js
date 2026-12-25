// The Compare view in numbers, without any DOM: the axes and their scales,
// the spread of the points that stand in one place, and the strip that holds
// the unknown values. The priority leads: the sign of a point follows P1+ to
// P4; the deadline is one of the axes and a text, never a sign.

// The order of the priorities, for the ordinal axes.
export const PRIORITY_ORDER = ['P1+', 'P1', 'P2', 'P3', 'P4'];

// The built-in axes, the only ones the page offers, each once: what every
// lookup answer carries (the likelihood, the score, the priority, the
// deadline, the date published and the day CISA listed it) and the count of
// the CVEs the system holds. The plugin metrics are not axes here. `get`
// takes one result and the store's facts about its system.
export function builtInAxes() {
  return [
    { id: 'epss', label: 'Attack likelihood', type: 'number', scale: 'cube' },
    { id: 'cvss', label: 'CVSS score', type: 'number', scale: 'linear' },
    { id: 'priority', label: 'Priority', type: 'category' },
    { id: 'deadline', label: 'Deadline', type: 'category' },
    { id: 'published', label: 'Date published', type: 'date' },
    { id: 'kev', label: "Added to CISA's list", type: 'date' },
    { id: 'value', label: 'CVEs in the system', type: 'number', scale: 'linear' },
  ];
}

export const DEADLINE_STEPS = [
  { id: 'all', label: 'All' },
  { id: '3', label: '3 days' },
  { id: '14', label: '14 days' },
  { id: '60', label: '60 days' },
  { id: 'next', label: 'Next upgrade' },
];

// The words of the deadline steps, in the order of the steps.
export const DEADLINE_WORDS = ['3 days', '14 days', '60 days', 'next upgrade'];

/**
 * The axes the picture may offer: only those with at least one known value
 * among the findings, so an axis of pure unknowns is never a choice. With no
 * findings yet every axis stays, or the picker would be empty before the first
 * answer arrives.
 */
export function offeredAxes(findings, axes) {
  const list = findings || [];
  if (!list.length) return axes;
  return axes.filter((axis) => list.some((f) => axisValue(axis, f.result, f.extra) !== null));
}

/**
 * The tick labels of one axis between its min and max: the steps the task
 * names, told where they fall inside the span. The scores in 0 to 10 by twos,
 * the likelihood in 1%, 10% and 50%, the priorities P1+ to P4, the deadline in
 * its four steps, the dates in years when the span is wide and in months when
 * it is narrow, and the counts in whole steps of 1, 2 or 5.
 */
export function tickTexts(axis, min, max) {
  return tickMarks(axis, min, max).map((m) => m.text);
}

// The same ticks with their places on the axis, so the page can put the words
// where the value falls.
export function tickMarks(axis, min, max) {
  if (!axis || !Number.isFinite(min) || !Number.isFinite(max) || max < min) return [];
  const inside = (v) => v >= min - 1e-9 && v <= max + 1e-9;
  const out = [];
  if (axis.id === 'cvss') {
    for (const v of [0, 2, 4, 6, 8, 10]) if (inside(v)) out.push({ v, text: String(v) });
    return out;
  }
  if (axis.id === 'epss') {
    for (const v of [0.01, 0.1, 0.5]) if (inside(v)) out.push({ v, text: Math.round(v * 100) + '%' });
    return out;
  }
  if (axis.id === 'priority') {
    for (let v = 0; v < PRIORITY_ORDER.length; v++) if (inside(v)) out.push({ v, text: PRIORITY_ORDER[v] });
    return out;
  }
  if (axis.id === 'deadline') {
    for (let v = 0; v < DEADLINE_WORDS.length; v++) if (inside(v)) out.push({ v, text: DEADLINE_WORDS[v] });
    return out;
  }
  if (axis.type === 'date') {
    const span = max - min;
    const day = 86400000;
    if (span > 540 * day) {
      const first = new Date(min);
      for (let y = first.getUTCFullYear() + 1; ; y++) {
        const t = Date.UTC(y, 0, 1);
        if (t > max) break;
        if (t >= min) out.push({ v: t, text: String(y) });
      }
      return out;
    }
    const first = new Date(min);
    for (let m = first.getUTCMonth() + 1; ; m++) {
      const t = Date.UTC(first.getUTCFullYear(), m, 1);
      if (t > max) break;
      if (t >= min) {
        out.push({
          v: t,
          text: new Intl.DateTimeFormat('en-GB', { month: 'short', year: 'numeric', timeZone: 'UTC' }).format(new Date(t)),
        });
      }
    }
    return out;
  }
  if (axis.id === 'value') {
    const span = max - min;
    let step = 1;
    for (const candidate of [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000]) {
      step = candidate;
      if (span / candidate <= 5) break;
    }
    for (let v = Math.ceil(min / step) * step; v <= max + 1e-9; v += step) out.push({ v, text: String(v) });
    return out;
  }
  return out;
}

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
    case 'kev': {
      const added = result && result.kev && result.kev.added;
      return added ? Date.parse(added) : null;
    }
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
    // P1+ is the most urgent, so it stands at the far end, as the high scores do
    if (axis && axis.id === 'priority') return (max - value) / span;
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
    // the rows to check by hand, drawn hollow (task 60)
    hand: !!f.hand,
    // a row of the world that could be about a system without a product
    could: !!f.could,
    // the public exploit of task 69: carried to the row's label, never drawn
    exploit: !!f.exploit,
    // the order inside P2 (task 78): carried to the row's label, never drawn
    leads: !!f.leads,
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

// The short words of the axes, for the headline: the label in lower case
// without the first letter, so the sentence reads as prose.
const SHORT_WORDS = {
  epss: 'attack likelihood',
  cvss: 'CVSS score',
  priority: 'priority',
  deadline: 'deadline',
  published: 'date published',
  kev: "CISA's list",
  value: 'CVEs in the system',
};

function shortOf(axis) {
  if (!axis) return 'the points';
  return SHORT_WORDS[axis.id] || String(axis.label || axis.id).toLowerCase();
}

function stepOf(days) {
  if (days === 3) return 0;
  if (days === 14) return 1;
  if (days === 60) return 2;
  return 3;
}

const DUE_WORDS = ['within 3 days', 'within 14 days', 'within 60 days', 'at the next upgrade'];

/**
 * The headline of the compare in two tones: the quiet part (the subject or
 * the count) and the answer (the claim), so the page can colour them alike in
 * every view. The sentence is the two parts joined.
 */
export function headlineParts(findings, xAxis, yAxis, filter) {
  const rows = findings || [];
  const n = rows.length;
  const chosen = filter && filter !== 'all' ? filter : null;
  if (!n) return { quiet: chosen ? 'No ' + chosen + ' CVEs to compare.' : 'No CVEs to compare.', answer: '' };
  const subject = n === 1 ? (chosen ? '1 ' + chosen + ' CVE' : '1 CVE') : n + (chosen ? ' ' + chosen + ' CVEs' : ' CVEs');
  // The headline counts the certain ones: a CVE to check by hand is drawn
  // and listed, but it does not stand out as a certainty (task 60).
  const stand = rows.filter((f) => !f.hand && (f.priority === 'P1+' || f.priority === 'P1')).length;
  const isDefault = !!xAxis && xAxis.id === 'epss' && !!yAxis && yAxis.id === 'cvss';
  if (isDefault && !chosen && stand > 0) {
    return { quiet: String(stand), answer: ' to fix first: attacked, or severe and likely.' };
  }
  if (isDefault && !chosen && stand === 0 && rows.every((f) => f.hand)) {
    // boxes without a product: the world's rows that could be theirs
    if (rows.some((f) => f.could)) return { quiet: 'Which of these ' + n + ' CVEs are yours?', answer: '' };
    // nothing certain at all: the urgent ones to check by hand are the story
    const urgent = rows.filter((f) => f.priority === 'P1+' || f.priority === 'P1').length;
    if (!urgent) return { quiet: subject + ' to check by hand.', answer: '' };
    return {
      quiet: urgent + ' to check by hand',
      answer: ' first.',
    };
  }
  const onDeadline = (!!xAxis && xAxis.id === 'deadline') || (!!yAxis && yAxis.id === 'deadline');
  if (onDeadline) {
    const step = stepOf(rows[0].days);
    if (rows.every((f) => stepOf(f.days) === step)) {
      return { quiet: subject, answer: (n === 1 ? ' is due ' : ' are due ') + DUE_WORDS[step] + '.' };
    }
  }
  return { quiet: subject, answer: ' by ' + shortOf(xAxis) + ' and ' + shortOf(yAxis) + '.' };
}

/**
 * The headline of the compare: a true sentence over the rows of the list.
 * With the default pair and no filter it is the sentence of today, but only
 * while something stands out, so "0 to fix first" is never said above rows. With
 * other axes it names them; with a filter it names the filter; with the
 * deadline axis and every finding at one step it says the deadline, as in
 * "14 CVEs are due within 3 days."
 */
export function headlineText(findings, xAxis, yAxis, filter) {
  const parts = headlineParts(findings, xAxis, yAxis, filter);
  return parts.quiet + parts.answer;
}