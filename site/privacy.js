// The one sentence the footer shows about what leaves the browser. Everything
// is worked out here: the list, the drawing and the searches stay in this
// browser, and only the buttons that check repos ask others (GitHub and OSV):
// "Check repos" on the list, "Check" and "Check again" on the environment, and
// the Check in the "+ Git repos" list of the top bar. It is a single constant
// so the footer, the help and any notice never drift apart, and it changes
// only when what leaves the browser changes.

export const PRIVACY_NOTE =
  'Your list, your systems and your searches stay in this browser. Only the buttons that check repos ask others: GitHub and OSV.';