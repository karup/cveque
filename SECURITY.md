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

- The page in `site/`: XSS, data leaking past the page's boundaries, anything
  that makes a submitted CVE list leave the machine other than to the API it
  talks to.
- The dev server in `dev.mjs`: path traversal, caching or exposing answers it
  should not, CSP bypasses.
- The tests and tooling, where a flaw would hide a real problem.

## What is out of scope

- The API server itself. It is a separate project; report there instead.
- Bugs in the CVE data itself, or disagreement with a ranking.
- Reports from automated scanners without a reproduction.

## Supported versions

The project is pre-release. Fixes land on the current main branch only.
