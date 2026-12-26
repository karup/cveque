// One error for everything the local reader meets. It carries the code the
// page already knows from the API contract (docs/api-contract.md) and a plain
// sentence for the screen: no path, no file name, no data, never exception text.

/**
 * ApiError is the error the page client (site/local.js) raises: every catch
 * in the page works with it.
 * - status: the HTTP-like status (0 for a worker or network failure).
 * - code: one of ERROR_CODES below.
 * - message: a plain sentence, safe to show.
 */
export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

/**
 * LocalError is the one error class of the local reader.
 * - code: one of ERROR_CODES below, the same words the contract uses.
 * - message: a plain sentence, safe to show.
 */
export class LocalError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'LocalError';
    this.code = code;
  }
}

/**
 * The one sentence for a failed load of the data, held here so every place
 * that tells it names the same words: the worker's wire, the page client, the
 * banner of the page and the offline line of the environment and the compare.
 * The page shows it with a Retry; the sentence says it once.
 */
export const LOAD_FAILED = 'The data files could not be loaded.';
export const LOAD_FAILED_LINE = LOAD_FAILED + ' Try again.';

/**
 * The codes the page already has: the local client raises "network" and
 * "internal", and the contract (docs/api-contract.md) names the rest. The
 * local reader uses these and no others.
 */
export const ERROR_CODES = Object.freeze({
  NETWORK: 'network',
  NOT_FOUND: 'not_found',
  VALIDATION: 'validation',
  TOO_MANY_CVES: 'too_many_cves',
  INTERNAL: 'internal',
});

/** True when err is a LocalError with one of the known codes. */
export function isLocalError(err) {
  return err instanceof LocalError && Object.values(ERROR_CODES).includes(err.code);
}

/** Throw a LocalError with the code and the plain sentence. */
export function fail(code, message) {
  throw new LocalError(code, message);
}

/** The error an aborted ask carries, under the name the DOM gives it. */
export function abortError() {
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

/** Throw the abort error when the signal is already aborted. */
export function checkNotAborted(signal) {
  if (signal && signal.aborted) throw abortError();
}
