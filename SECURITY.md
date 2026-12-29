# Security policy

## Reporting a vulnerability

Please report security issues through GitHub's private vulnerability reporting
for this repository: open the **Security** tab and choose **Report a
vulnerability**. This keeps the report private until a fix is ready. Please do
not open a public issue for security problems, and do not report by email.

Please include:

- what you found, in a sentence or two;
- steps to reproduce, with a small example list of CVE IDs if relevant;
- what you think the impact is.

## What is in scope

- The worker and the reading of the data (`site/local/` and `site/local.js`):
  checksums, sizes and paths of the data files, the error sentences, and
  anything that could make data leave the browser or the page show something
  it did not read.
- The page in `site/`: XSS, data leaking past the page's boundaries, anything
  that makes a submitted CVE list, a drawing or a search leave the machine.
  Nothing the reader types or runs leaves the browser; the page only loads
  public data files.
- The dev server in `dev.mjs`: path traversal, caching or exposing answers it
  should not, CSP bypasses, the loopback-only rule.
- The tests and tooling, where a flaw would hide a real problem.

## What is out of scope

- The library that makes the data files (CVEQue-lib, `python -m cveque_lib
  export`): a separate project; report there instead.
- Bugs in the CVE data itself, or disagreement with a ranking.
- Reports from automated scanners without a reproduction.

## Supported versions

Only the latest version is supported. Fixes land on the main branch, which is
what the public site shows.
