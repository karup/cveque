// The names as people write them, and the "also …" note of a joined product
// search hit (task 64). Pure: no DOM, no fetch. The page's add fields and the
// first page name a product through prettyName, so every field reads the same.

// Words a plain capital letter gets wrong, as their makers write them.
const NAME_WORDS = new Map(
  (
    'API ASP BIOS CMS CRM DB2 DNS ERP F5 FTP GNU HP HTTP HTTPS IBM IDE iOS IP iPadOS IPsec jQuery JSON JWT LDAP ' +
    'macOS MariaDB MongoDB MySQL .NET NAS nginx NTP OpenSSH OpenSSL OS PAN-OS PDF PHP phpMyAdmin PostgreSQL QNAP ' +
    'SAML SAP SDK SMTP SQL SQLite SSH SSL TLS UEFI UI URL USB VMware VPN WordPress XML YAML'
  )
    .split(' ')
    .map((w) => [w.toLowerCase(), w])
);

// The name as people write it: the slugs of the data ("tomcat_native",
// "apache") with their underscores as spaces and each word capitalised, so
// a suggestion reads "Tomcat Native (Apache)" and never like a file name.
export function prettyName(text) {
  return String(text ?? '')
    .split(/[\s_]+/)
    .filter(Boolean)
    .map((w) => NAME_WORDS.get(w.toLowerCase()) || w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

// The readable words of one joined name, an id of the data such as
// "todd_miller:sudo": the vendor and the product, each as people write it, and
// one word when the two are the same ("sudo:sudo" reads "Sudo", not
// "Sudo Sudo").
function alsoWords(id) {
  const colon = String(id).indexOf(':');
  const vendor = colon === -1 ? '' : id.slice(0, colon);
  const product = colon === -1 ? id : id.slice(colon + 1);
  const v = prettyName(vendor);
  const p = prettyName(product);
  if (v && p.toLowerCase() === v.toLowerCase()) return p;
  return [v, p].filter(Boolean).join(' ');
}

/**
 * The "also …" note of a product search hit that stands for a joined group:
 * the other names the data holds for it, at most two, then "and N more". A
 * name whose words are the same as the hit's own name is left out, so the note
 * never repeats the name it stands beside, and the note is empty when nothing
 * is left to say. The hit is kept as the search gave it: the system made from
 * the hit carries the id of the hit, never these other names.
 */
export function joinedNamesText(hit) {
  const names = (hit && hit.also) || [];
  if (!names.length) return '';
  const own = prettyName(hit.product).toLowerCase();
  const words = [];
  for (const id of names) {
    const w = alsoWords(id);
    if (!w || w.toLowerCase() === own) continue;
    words.push(w);
  }
  if (!words.length) return '';
  const shown = words.slice(0, 2);
  let text = 'also ' + shown.join(', ');
  if (words.length > 2) text += ' and ' + (words.length - 2) + ' more';
  return text;
}
