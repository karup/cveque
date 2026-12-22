// One error for everything the local reader meets. It carries the code the
// page already knows from site/api.js and the API contract (docs/api-contract.md)
// and a plain sentence for the screen: no path, no file name, no data, never
// exception text.

/**
 * LocalError is the one error class of the local reader.
 * - code: one of ERROR_CODES below, the same words the API uses.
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
 * The codes the page already has: api.js raises "network" and "internal", and
 * the contract (docs/api-contract.md) names the rest. The local reader uses
 * these and no others.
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
