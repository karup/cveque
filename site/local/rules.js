// The priority rules, exactly as tasks/data-40/data-files.md describes them
// ("The priority rules"), proven with the 2,000 priority cases of cases.json.
// Pure functions: no data, no DOM, no network. Nothing here invents a rule;
// when the description is silent the cases are the authority and the tests
// say so.

import { LocalError, ERROR_CODES } from './errors.js';

/** The priority codes of scores.bin, in rank order (the smaller, the better). */
export const PRIORITY_BY_CODE = Object.freeze({
  0: 'P1+',
  1: 'P1',
  2: 'P2',
  3: 'P3',
  4: 'P4',
  255: 'Unscored',
});

/** The same table the other way round, for ranking with other thresholds. */
export const CODE_BY_PRIORITY = Object.freeze({
  'P1+': 0,
  P1: 1,
  P2: 2,
  P3: 3,
  P4: 4,
  Unscored: 255,
});

/** The CVSS version codes of scores.bin (0 means no score). */
export const VERSION_BY_CODE = Object.freeze({
  0: null,
  2: '2.0',
  30: '3.0',
  31: '3.1',
  40: '4.0',
});

/**
 * The severity band of a CVSS base score, as the format-2 Result table gives
 * it: version 3 and 4 are 0 NONE, below 4 LOW, below 7 MEDIUM, below 9 HIGH,
 * else CRITICAL; version 2 is below 4 LOW, below 7 MEDIUM, else HIGH (no NONE).
 * It never raises; a null score gives null.
 */
export function severityOf(score, version) {
  if (score == null) return null;
  if (version === '2.0') {
    if (score < 4) return 'LOW';
    if (score < 7) return 'MEDIUM';
    return 'HIGH';
  }
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

function badNumber(what) {
  return new LocalError(
    ERROR_CODES.VALIDATION,
    'The data holds ' + what + ' the page cannot read.'
  );
}

function checkNumber(value, what) {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw badNumber(what);
  return value;
}

/**
 * A number written the way Python writes a float: str(9.8) is "9.8", str(6.0)
 * is "6.0". JavaScript's String() agrees for the values the data holds, except
 * whole numbers, which Python still writes with their .0.
 */
export function formatScore(value) {
  checkNumber(value, 'a score');
  if (Number.isInteger(value)) return value.toFixed(1);
  return String(value);
}

// The exact binary value of a double as mant * 2^exp, with mant a BigInt.
const f64 = new Float64Array(1);
const u64 = new BigUint64Array(f64.buffer);

function decompose(x) {
  f64[0] = x;
  const bits = u64[0];
  const exp = Number((bits >> 52n) & 0x7ffn);
  let mant = bits & 0xfffffffffffffn;
  let e2;
  if (exp === 0) {
    e2 = -1074; // a subnormal: mant without the hidden bit
  } else {
    mant |= 1n << 52n;
    e2 = exp - 1075;
  }
  return { mant, e2 };
}

/**
 * Round the exact binary value of x to two decimals, halves to even, the way
 * Python's f"{x:.2f}" does. JavaScript's toFixed rounds halves up, so on an
 * exact tie (0.15625 * 100 = 15.625 sits exactly between 15.62 and 15.63) the
 * two differ by one in the last place; the description says the Python way is
 * right. Returns a string with exactly two decimals, like "15.62".
 */
function roundHalfEvenTwo(x) {
  const { mant, e2 } = decompose(x);
  // x * 100 exactly, as num / den with den a power of two.
  let num = mant * 100n;
  let den = 1n;
  if (e2 < 0) den = 1n << BigInt(-e2);
  else num <<= BigInt(e2);
  let q = num / den;
  const r = num % den;
  const twice = r * 2n;
  if (twice > den || (twice === den && q % 2n === 1n)) q += 1n; // halves to even
  const whole = q / 100n;
  const frac = q % 100n;
  return whole.toString() + '.' + frac.toString().padStart(2, '0');
}

/**
 * The percentage of a probability, the way the reasons write it:
 * below 0.0001 "<0.01%"; otherwise the value times 100 to two decimals with
 * trailing zeros and a trailing dot stripped (0.19 is "19%", 0.1234 is
 * "12.34%"); a value below 1 whose formatting would be "100" shows ">99.99%",
 * so the output never claims certainty.
 */
export function formatPercent(value) {
  checkNumber(value, 'a percentage');
  if (value < 0.0001) return '<0.01%';
  let text = roundHalfEvenTwo(value * 100).replace(/\.?0+$/, '');
  if (value < 1 && text === '100') return '>99.99%';
  return text + '%';
}

/**
 * The thresholds of one request, checked: both finite numbers, else a
 * validation error with the one sentence; without thresholds the defaults
 * stand. This is input validation, not a priority rule: prioritize is the
 * rule, and it checks what it uses.
 */
export function limitsOf(thresholds, defaults) {
  if (!thresholds) return defaults;
  const cvss = thresholds.cvss_threshold;
  const epss = thresholds.epss_threshold;
  if (
    typeof cvss !== 'number' ||
    !Number.isFinite(cvss) ||
    typeof epss !== 'number' ||
    !Number.isFinite(epss)
  ) {
    throw new LocalError(ERROR_CODES.VALIDATION, 'The thresholds are wrong.');
  }
  return { cvss_threshold: cvss, epss_threshold: epss };
}

/**
 * prioritize(kev, attacked, cvss, epss, cvss_threshold, epss_threshold) gives
 * {priority, reason}. The rules, in order:
 *
 * 1. kev or attacked true: P1+, even with no scores at all.
 * 2. cvss or epss missing (null): Unscored, the reason naming what is missing.
 * 3. Otherwise the ladder against the two thresholds; a score exactly equal
 *    to its threshold counts as meeting it, and 0.0 is a real score.
 *
 * attacked is true only for a CVSS 4.0 vector whose components include exactly
 * E:A; in the export it is always false, but the rule is here in full.
 */
export function prioritize(kev, attacked, cvss, epss, cvss_threshold, epss_threshold) {
  const kevBit = Boolean(kev);
  const attackedBit = Boolean(attacked);
  checkNumber(cvss_threshold, 'a threshold');
  checkNumber(epss_threshold, 'a threshold');

  if (kevBit || attackedBit) {
    if (kevBit && attackedBit) {
      return {
        priority: 'P1+',
        reason:
          'Listed in CISA KEV: attackers are known to use it, and the CVSS vector shows active exploitation',
      };
    }
    if (kevBit) {
      return {
        priority: 'P1+',
        reason: 'Listed in CISA KEV: attackers are known to use it',
      };
    }
    return {
      priority: 'P1+',
      reason: 'CVSS vector shows active exploitation (E:A)',
    };
  }

  const hasCvss = cvss != null;
  const hasEpss = epss != null;
  if (hasCvss) checkNumber(cvss, 'a score');
  if (hasEpss) checkNumber(epss, 'a score');
  if (!hasCvss || !hasEpss) {
    const missing =
      !hasCvss && !hasEpss
        ? 'CVSS and EPSS score missing'
        : !hasCvss
          ? 'CVSS score missing'
          : 'EPSS score missing';
    return { priority: 'Unscored', reason: missing };
  }

  const score = formatScore(cvss);
  const limit = formatScore(cvss_threshold);
  const chance = formatPercent(epss);
  const chanceLimit = formatPercent(epss_threshold);
  const cvssMeets = cvss >= cvss_threshold;
  const epssMeets = epss >= epss_threshold;
  if (cvssMeets && epssMeets) {
    return {
      priority: 'P1',
      reason: 'CVSS ' + score + ' meets ' + limit + ' and EPSS ' + chance + ' meets ' + chanceLimit,
    };
  }
  if (cvssMeets) {
    return {
      priority: 'P2',
      reason: 'CVSS ' + score + ' meets ' + limit + ', but EPSS ' + chance + ' is below ' + chanceLimit,
    };
  }
  if (epssMeets) {
    return {
      priority: 'P3',
      reason: 'CVSS ' + score + ' is below ' + limit + ', but EPSS ' + chance + ' meets ' + chanceLimit,
    };
  }
  return {
    priority: 'P4',
    reason: 'CVSS ' + score + ' is below ' + limit + ' and EPSS ' + chance + ' is below ' + chanceLimit,
  };
}
