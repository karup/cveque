// The keys of what the page saves in localStorage. What people saved under
// the old cpv- keys is still read; new saves use the cveque- keys, so the
// drawing and the settings survive the new name. Pure: the storage goes in.

export const OLD_PREFIX = 'cpv-';
export const NEW_PREFIX = 'cveque-';

// The one read: the new key first, the old one when the new is not there.
export function readStored(storage, key) {
  try {
    const now = storage.getItem(key);
    if (now !== null) return now;
    return storage.getItem(OLD_PREFIX + key.slice(NEW_PREFIX.length));
  } catch {
    return null;
  }
}

// The one write: the new key only, so the old is left as a fallback for a
// page that never saves again.
export function writeStored(storage, key, value) {
  try {
    storage.setItem(key, value);
  } catch {
    // never fatal
  }
}

// Both of the broken keys go away together, so the report is really gone.
export function removeStored(storage, key) {
  try {
    storage.removeItem(key);
    storage.removeItem(OLD_PREFIX + key.slice(NEW_PREFIX.length));
  } catch {
    // never fatal
  }
}