import type { CodeFix, FullScan, ScanDetails } from '../types';

/**
 * This browser's own database. Before/after excerpts contain source code, so they never go to Firestore
 * and stay in `fixes`, keyed by user and scan. `full` holds complete scans of signed-in users, whose cloud record
 * may be shortened. `demo` holds the real scans of people without an account; its name is older than that.
 */
type Fixes = Record<string, CodeFix>;
type StoreName = 'fixes' | 'demo' | 'full';

const open = (): Promise<IDBDatabase> => new Promise((resolve, reject) => {
  const req = indexedDB.open('codesentinel', 3);
  req.onupgradeneeded = () => {
    for (const name of ['fixes', 'demo', 'full']) if (!req.result.objectStoreNames.contains(name)) req.result.createObjectStore(name);
  };
  req.onsuccess = () => {
    // Lets another tab with a newer version upgrade the database.
    req.result.onversionchange = () => req.result.close();
    resolve(req.result);
  };
  req.onerror = () => reject(req.error);
  req.onblocked = () => reject(new Error('Another tab holds an older version of the database'));
});

async function tx<T>(name: StoreName, mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const t = db.transaction(name, mode);
      const req = fn(t.objectStore(name));
      // A write only counts once the transaction is complete: a full disk fails at the end.
      t.oncomplete = () => resolve(req.result);
      t.onerror = t.onabort = () => reject(t.error ?? req.error);
    });
  } finally {
    db.close();
  }
}

/** Private windows can block IndexedDB. Findings still work then, without diffs. */
const quiet = <T>(p: Promise<T>): Promise<T | undefined> => p.catch(() => undefined);

const key = (uid: string, scanId: string) => `${uid}/${scanId}`;
export const saveFixes = (uid: string, scanId: string, fixes: Fixes) => quiet(tx('fixes', 'readwrite', (s) => s.put(fixes, key(uid, scanId))));
export const loadFixes = async (uid: string, scanId: string): Promise<Fixes> => (await quiet(tx<Fixes>('fixes', 'readonly', (s) => s.get(key(uid, scanId))))) ?? {};
export const deleteFixes = (uid: string, scanId: string) => quiet(tx('fixes', 'readwrite', (s) => s.delete(key(uid, scanId))));

export const saveFull = (uid: string, scanId: string, details: ScanDetails) => quiet(tx('full', 'readwrite', (s) => s.put(details, key(uid, scanId))));
export const loadFull = (uid: string, scanId: string): Promise<ScanDetails | undefined> => quiet(tx<ScanDetails | undefined>('full', 'readonly', (s) => s.get(key(uid, scanId))));
export const deleteFull = (uid: string, scanId: string) => quiet(tx('full', 'readwrite', (s) => s.delete(key(uid, scanId))));
/** Ask the browser not to clear the database when the disk fills up. It may say no. */
export const keepStorage = () => { try { void navigator.storage?.persist?.().catch(() => undefined); } catch { /* Not supported. */ } };

/** These reject when the browser has no database, so the caller can fall back. */
export const localDb = {
  all: () => tx<FullScan[]>('demo', 'readonly', (s) => s.getAll()),
  put: (scan: FullScan) => tx('demo', 'readwrite', (s) => s.put(scan, scan.summary.scanId)),
  remove: (id: string) => tx('demo', 'readwrite', (s) => s.delete(id)),
  clear: () => tx('demo', 'readwrite', (s) => s.clear()),
};
