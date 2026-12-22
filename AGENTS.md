# cve_prioritizer_view

Front end for the CVE prioritizer. It talks only to its own backend API.

- No calls to NVD, EPSS or KEV, and no general priority rules: P1+ to P4 come from the API.
- `site/env/` reads the user's drawing, which never leaves the browser. It looks deadlines up in the table the API
  delivers (`environment.decision`) and holds no table of its own.
- All data reaches the page as text, never as markup.
- Do not commit or push.
