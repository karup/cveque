# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

## 0.1.0, 2026-12-21

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | CVSS, EPSS and KEV were not explained anywhere on the page | Fixed: "What do CVSS, EPSS and KEV mean?" under both maps |
| Low | More than 100 unreadable IDs disappeared without a count | Fixed: the total is shown |
| Low | Vendor and product names in odd case | Fixed: names from the KEV entry where there is one |
| Low | The description in an open row was squeezed into one column | Fixed |
| Low | Export buttons wrapped unevenly on phones | Fixed |
| Low | The header has no GitHub link, the percent sign sits beside its field | Accepted: differs from the first design on purpose, the project link is in the footer |
| Low | The "not recognised" line shows on both screens | Accepted: each screen has to make sense alone |
| Low | CSV holds the raw product names (`Windows_7`) | Accepted: an export keeps the source values |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The development server answered any Host header | Fixed: 403 unless the host is this machine |
| Low | Answers passed on by the development server missed two headers in the review's reading | No change: they were already sent, a test now covers it |

Tried without a finding: markup and script in every API field, path tricks, bodies over 1 MiB. In a full session the page
asked only its own server for anything. The one way out is a link the user clicks (NVD, or the project link in the footer).

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The browser tests passed silently when Chrome was missing | Fixed: they fail unless skipping is asked for |
| Medium | Late answers, paging and exports had no browser test | Fixed |
| Medium | No test noticed when the guard against late answers was removed | Fixed: tested alone, without the request being cancelled |
| Low | No test noticed a broken file-slice join or a changed EPSS scale | Fixed: both are plain functions with unit tests |
| Low | Filter and page changes were not announced to screen readers, one `aria-controls` pointed nowhere | Fixed |
| Low | The mock used another error code for wrong methods than the contract | Fixed |
| Low | README left out the footer link and `docs/mocks`, `package.json` had no Node version | Fixed |

### Checks

- 68 unit tests and 67 browser checks pass on Windows with Node 24 and Chrome. Linux, macOS and Node 22 run in CI only and have not run yet.
- Used with the real API and data: 9 CVEs, and 25,001 CVEs ranked in under 2 seconds on the maintainer's machine.
- Not tested in Firefox or Safari.
