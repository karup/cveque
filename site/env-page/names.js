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

// The two halves of a product id ("linux:linux_kernel"): the data writes them
// as lower-case slugs of letters, digits and the marks an id may hold. A name
// the data gives in words ("Linux Kernel", "Red Hat Polkit", as CISA writes
// them) is not written like that, and is told apart from an id by it.
const ID_PART_RE = /^[a-z0-9][a-z0-9_.+/-]*$/;

/**
 * Whether a vendor/product pair is only the two halves of a product id: both
 * sides present and both written the way the data writes an id. Such a row has
 * no name of its own, and says the name the search writes for the id (task
 * 73); a name the data gives in words stays as it is.
 */
export function fromIds(vendor, product) {
  return (
    typeof vendor === 'string' &&
    vendor !== '' &&
    typeof product === 'string' &&
    product !== '' &&
    ID_PART_RE.test(vendor) &&
    ID_PART_RE.test(product)
  );
}

/**
 * The name a product known only by its id gets, as the search writes it (task
 * 73): the product on its own when it begins with the vendor's name ("linux"
 * and "linux_kernel" read "Linux Kernel", never "linux linux kernel"), and the
 * vendor in brackets when it does not ("gnu" and "glibc" read "Glibc (GNU)").
 * One function for the search and for every row that has only ids, so a
 * product never says two names.
 */
export function idName(vendor, product) {
  const v = prettyName(vendor);
  const p = prettyName(product);
  if (!p) return v;
  if (!v) return p;
  if (p.toLowerCase().startsWith(v.toLowerCase())) return p;
  return p + ' (' + v + ')';
}

/**
 * The name a row of the list gives its product: the id-name when the row has
 * only the halves of a product id, else the vendor and the product as the data
 * writes them, one after another, as today.
 */
export function rowProductName(vendor, product) {
  if (fromIds(vendor, product)) return idName(vendor, product);
  return [vendor, product].filter(Boolean).join(' ');
}

/**
 * The product of a system on the drawing, for the list of task 72 and for its
 * button: the ids it runs (its own, else the cpe list of its kind from the
 * knowledge) and the name the environment data writes for them, or the last
 * part of the id as people write it. null when the system runs no product at
 * all. `state` is the store's state; pure.
 */
export function systemProduct(system, state) {
  if (!system) return null;
  const own = Array.isArray(system.products)
    ? system.products.filter((id) => typeof id === 'string' && id)
    : [];
  const entry = state && state.knowledge ? state.knowledge.get(system.kind) : null;
  const ids = own.length ? own : ((entry && entry.cpe) || []).filter((id) => typeof id === 'string' && id);
  if (!ids.length) return null;
  const env = state && state.environment;
  if (env && Array.isArray(env.products)) {
    for (const id of ids) {
      const hit = env.products.find((p) => (p.cpe || []).includes(id));
      if (hit && hit.name) return { product: ids[0], name: String(hit.name) };
    }
  }
  return { product: ids[0], name: prettyName(ids[0].split(':').pop()) };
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
