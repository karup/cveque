// The one sentence the footer shows about what leaves the browser. It is a
// single constant because it changes when the lookup moves into the browser:
// today CVE IDs, product names and versions go to the server of this page to be
// looked up; tomorrow, when the lookup is local, the sentence says so. Keep it
// in one place so the footer, the help and any notice never drift apart.

export const PRIVACY_NOTE =
  'Your files are read in this browser. CVE IDs, product names and versions are sent to the server of this page to look them up; nothing is stored.';
