import { deleteApp, initializeApp } from 'firebase/app';
import { collection, connectFirestoreEmulator, deleteDoc, doc, getDoc, getDocs, getFirestore, orderBy, query, setDoc, updateDoc, where } from 'firebase/firestore';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { demoScans } from '../src/data/demoData';

/** Needs the Firestore emulator: run with `npm run test:rules`. */
const apps: ReturnType<typeof initializeApp>[] = [];
function client(uid: string | null) {
  const app = initializeApp({ projectId: 'demo-codesentinel', apiKey: 'x' }, `${uid}-${apps.length}`);
  apps.push(app);
  const db = getFirestore(app);
  connectFirestoreEmulator(db, '127.0.0.1', 8085, uid ? { mockUserToken: { sub: uid } } : {});
  return db;
}
afterAll(() => Promise.all(apps.map((a) => deleteApp(a))));

const alice = client('alice');
const mallory = client('mallory');
const anon = client(null);
vi.mock('../src/services/firebase', () => ({ get db() { return alice; } }));

const denied = (p: Promise<unknown>) => expect(p).rejects.toMatchObject({ code: 'permission-denied' });
const scan = demoScans()[0]!;
const id = scan.summary.scanId;

describe('firestore.rules', () => {
  it('lets an owner use every store operation', async () => {
    const { createFirestoreStore } = await import('../src/services/firestoreStore');
    const store = createFirestoreStore('alice');
    await store.save({ ...scan, details: { ...scan.details, live: { target: 'http://localhost:3000/', checkedAt: '2027-01-01', requests: 1, checks: [{ name: 'CORS', status: 'pass', detail: '' }] } } });
    expect((await store.list()).map((s) => s.scanId)).toEqual([id]);
    await store.setFindingStatus(id, 'F_001', 'Fixed', { healthScore: 50, severityCounts: scan.summary.severityCounts, categoryCounts: scan.summary.categoryCounts });
    await store.setUatStatus(id, scan.details.uatCases, 'UAT_001', 'Fail');
    const d = (await store.details(id))!;
    expect(d.findingStatus).toEqual({ F_001: 'Fixed' });
    expect(d.uatCases[0]!.status).toBe('Fail');
    await store.setUatCases(id, []);
    expect((await store.list())[0]).toMatchObject({ uatCount: 0, healthScore: 50 });
  });

  it.each([['another user', mallory], ['a visitor', anon]])('blocks %s', async (_n, db) => {
    for (const c of ['scans', 'scanDetails']) {
      await denied(getDoc(doc(db, c, id)));
      await denied(getDocs(collection(db, c)));
      await denied(updateDoc(doc(db, c, id), { userId: 'mallory' }));
      await denied(deleteDoc(doc(db, c, id)));
      await denied(setDoc(doc(db, c, id), { userId: 'mallory', scanId: id }));
    }
    await denied(getDocs(query(collection(db, 'scans'), where('userId', '==', 'alice'), orderBy('createdAt', 'desc'))));
  });

  it('blocks forged owners, ownership transfer, extra fields and other collections', async () => {
    const valid = { ...scan.summary, scanId: 'new' };
    await denied(setDoc(doc(mallory, 'scans', 'new'), { ...valid, userId: 'alice' }));
    await denied(updateDoc(doc(alice, 'scans', id), { userId: 'mallory' }));
    await denied(setDoc(doc(alice, 'scans', 'new'), { ...valid, userId: 'alice', sourceCode: 'x' }));
    await denied(setDoc(doc(alice, 'other', 'x'), { userId: 'alice' }));
  });

  it('accepts scans without the newer reports, and refuses oversized ones', async () => {
    const { summary, details: { accessibility, hygiene: _h, ...old } } = scan;
    const save = async (sid: string, details: object) => {
      await setDoc(doc(alice, 'scans', sid), { ...summary, scanId: sid, userId: 'alice' });
      const { prepareDetails } = await import('../src/services/firestoreStore');
      await setDoc(doc(alice, 'scanDetails', sid), { ...prepareDetails(details as typeof scan.details).doc, scanId: sid, userId: 'alice' });
    };
    await save('old', old);
    await denied(save('big', { ...old, accessibility: { ...accessibility!, issues: Array.from({ length: 201 }, () => accessibility!.issues[0]!) } }));
    await deleteDoc(doc(alice, 'scans', 'old'));
    await deleteDoc(doc(alice, 'scans', 'big'));
  });

  it('lets an owner delete', async () => {
    const { createFirestoreStore } = await import('../src/services/firestoreStore');
    await createFirestoreStore('alice').remove(id);
    expect(await createFirestoreStore('alice').list()).toEqual([]);
  });
});
