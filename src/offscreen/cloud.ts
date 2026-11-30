import { getRemoteConfig, fetchAndActivate, getValue } from 'firebase/remote-config';
import { addDoc, collection, getFirestore, serverTimestamp } from 'firebase/firestore/lite';
import { getAuth, signInAnonymously } from 'firebase/auth/web-extension';
import { getApp, isFirebaseConfigured } from './firebase';
import { DEFAULT_REMOTE_CONFIG } from '../shared/config';
import type { RemoteConfigValues } from '../shared/types';

/** Remote Config (F12): thresholds, brand list, emergency blocklist, risky extensions, cloud model. */
export async function fetchRemoteConfig(): Promise<Partial<RemoteConfigValues>> {
  if (!isFirebaseConfigured) return {};
  const rc = getRemoteConfig(getApp());
  rc.settings.minimumFetchIntervalMillis = import.meta.env.DEV ? 0 : 15 * 60 * 1000;
  rc.defaultConfig = {
    confidence_threshold: DEFAULT_REMOTE_CONFIG.confidence_threshold,
    block_threshold: DEFAULT_REMOTE_CONFIG.block_threshold,
    protected_brands: JSON.stringify(DEFAULT_REMOTE_CONFIG.protected_brands),
    emergency_blocklist: '[]',
    risky_extensions: JSON.stringify(DEFAULT_REMOTE_CONFIG.risky_extensions),
    cloud_model: DEFAULT_REMOTE_CONFIG.cloud_model,
  };
  await fetchAndActivate(rc);
  const json = <T>(k: string, fb: T): T => {
    try { return JSON.parse(getValue(rc, k).asString()) as T; } catch { return fb; }
  };
  const out: Partial<RemoteConfigValues> = {
    confidence_threshold: getValue(rc, 'confidence_threshold').asNumber() || DEFAULT_REMOTE_CONFIG.confidence_threshold,
    block_threshold: getValue(rc, 'block_threshold').asNumber() || DEFAULT_REMOTE_CONFIG.block_threshold,
    protected_brands: json('protected_brands', DEFAULT_REMOTE_CONFIG.protected_brands),
    emergency_blocklist: json('emergency_blocklist', []),
    risky_extensions: json('risky_extensions', DEFAULT_REMOTE_CONFIG.risky_extensions),
    cloud_model: getValue(rc, 'cloud_model').asString() || DEFAULT_REMOTE_CONFIG.cloud_model,
  };
  return out;
}

/** Community report (F13): registrable domain, verdict and reason only, plus an anonymous auth uid. */
export async function submitReport(r: { domain: string; kind: string; verdict: string; reason: string }): Promise<void> {
  const app = getApp();
  const auth = getAuth(app);
  const cred = auth.currentUser ? { user: auth.currentUser } : await signInAnonymously(auth);
  await addDoc(collection(getFirestore(app), 'reports'), {
    domain: r.domain.slice(0, 253),
    kind: r.kind === 'false_alarm' ? 'false_alarm' : 'missed_phish',
    verdict: r.verdict.slice(0, 20),
    reason: r.reason.slice(0, 300),
    createdAt: serverTimestamp(),
    uid: cred.user.uid,
  });
}
