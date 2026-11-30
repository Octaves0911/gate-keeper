import { DEFAULT_REMOTE_CONFIG, DEFAULT_SETTINGS, LIMITS } from './config';
import type {
  BlockedEntry, RemoteConfigValues, Settings, StoredCustomRule, Verdict,
} from './types';

export interface AllowEntry {
  mode: 'once' | 'always';
  ts: number;
}
export type AllowMap = Record<string, AllowEntry>;

const local = () => chrome.storage.local;

// In-memory read cache: navigations and requests hit these keys constantly, and every
// chrome.storage round trip costs a few ms. Entries are dropped when another context changes them.
const cache = new Map<string, unknown>();
try {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local') for (const k of Object.keys(changes)) cache.delete(k);
  });
} catch { /* not in an extension context (unit tests) */ }

async function get<T>(key: string, fallback: T): Promise<T> {
  if (cache.has(key)) return (cache.get(key) as T | undefined) ?? fallback;
  const r = await local().get(key);
  cache.set(key, r[key]);
  return (r[key] as T | undefined) ?? fallback;
}
async function set(key: string, value: unknown): Promise<void> {
  cache.set(key, value);
  await local().set({ [key]: value });
}

export const getSettings = async (): Promise<Settings> => ({ ...DEFAULT_SETTINGS, ...(await get<Partial<Settings>>('settings', {})) });
export const setSettings = (s: Settings) => set('settings', s);

export const getAllowlist = () => get<AllowMap>('allowlist', {});
export const setAllowlist = (a: AllowMap) => set('allowlist', a);

export const getRemoteConfig = async (): Promise<RemoteConfigValues> => ({
  ...DEFAULT_REMOTE_CONFIG,
  ...(await get<Partial<RemoteConfigValues>>('remote_config', {})),
});
export const setRemoteConfig = (c: Partial<RemoteConfigValues>) => set('remote_config', c);

export const getCustomRules = () => get<StoredCustomRule[]>('custom_rules', []);
export const setCustomRules = (r: StoredCustomRule[]) => set('custom_rules', r);

// One storage key per domain: O(1) reads for the content script and no rewrite of a big map.
export const verdictKey = (domain: string) => `verdict:${domain}`;

export async function getVerdict(domain: string): Promise<Verdict | null> {
  const v = await get<Verdict | null>(verdictKey(domain), null);
  if (!v) return null;
  if (Date.now() - (v.ts ?? 0) > LIMITS.verdictTtlMs) return null;
  return v;
}
export async function putVerdict(domain: string, v: Verdict): Promise<void> {
  await set(verdictKey(domain), { ...v, ts: Date.now() });
}

/** Drop expired verdicts and cap the total; run from an alarm, never on the hot path. */
export async function pruneVerdicts(): Promise<void> {
  const all = await local().get(null);
  const entries = Object.entries(all).filter(([k]) => k.startsWith('verdict:')) as Array<[string, Verdict]>;
  const now = Date.now();
  const stale = entries.filter(([, v]) => now - (v.ts ?? 0) > LIMITS.verdictTtlMs).map(([k]) => k);
  const fresh = entries.filter(([k]) => !stale.includes(k)).sort((a, b) => (b[1].ts ?? 0) - (a[1].ts ?? 0));
  const overflow = fresh.slice(500).map(([k]) => k);
  const drop = [...stale, ...overflow];
  if (drop.length) await local().remove(drop);
}

export const getBlockedLog = async (): Promise<BlockedEntry[]> => {
  const cutoff = Date.now() - LIMITS.blockedLogDays * 86400_000;
  return (await get<BlockedEntry[]>('log:blocked', [])).filter((e) => e.time >= cutoff);
};
export const setBlockedLog = (l: BlockedEntry[]) => set('log:blocked', l);

let writeChain: Promise<unknown> = Promise.resolve();
/** Serialised append so concurrent log writes don't clobber each other. */
export function appendBlocked(entry: BlockedEntry): Promise<void> {
  writeChain = writeChain.then(async () => {
    const log = await getBlockedLog();
    log.unshift(entry);
    await setBlockedLog(log.slice(0, 2000));
  });
  return writeChain as Promise<void>;
}

export function updateBlocked(id: string, patch: Partial<BlockedEntry>): Promise<void> {
  writeChain = writeChain.then(async () => {
    const log = await getBlockedLog();
    const i = log.findIndex((e) => e.id === id);
    if (i >= 0) log[i] = { ...log[i], ...patch };
    await setBlockedLog(log);
  });
  return writeChain as Promise<void>;
}
