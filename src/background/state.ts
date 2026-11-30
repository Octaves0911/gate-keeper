import { LIMITS } from '../shared/config';
import { countStat } from './stats';
import type { PageSignals, PageState, RequestRecord, TabStats, TabStatus, Verdict } from '../shared/types';

export interface TabState {
  tabId: number;
  url: string;
  domain: string;
  state: PageState;
  verdict?: Verdict;
  stats: TabStats;
  requests: RequestRecord[];
  signals?: PageSignals;
  tier1Flags: string[];
  strongTier1: boolean;
  seq: number;
}

const tabs = new Map<number, TabState>();
let persistTimer: ReturnType<typeof setTimeout> | undefined;
const dirty = new Set<number>();

export function getTab(tabId: number): TabState {
  let t = tabs.get(tabId);
  if (!t) {
    t = { tabId, url: '', domain: '', state: 'checking', stats: { seen: 0, flagged: 0, blocked: 0 }, requests: [], tier1Flags: [], strongTier1: false, seq: 0 };
    tabs.set(tabId, t);
  }
  return t;
}
/** Increment a per-tab counter and the persistent daily counter together. */
export function bump(t: TabState, k: keyof TabStats): void {
  t.stats[k]++;
  countStat(k);
}
export const hasTab = (id: number) => tabs.has(id);
export const allTabs = () => [...tabs.values()];
export const dropTab = (id: number) => { tabs.delete(id); dirty.delete(id); void chrome.storage.session.remove('tab:' + id).catch(() => {}); };

/** Called on a new top-level navigation: fresh stats and request log for the new page. */
export function resetTab(tabId: number, url: string, domain: string): TabState {
  const t = getTab(tabId);
  t.url = url; t.domain = domain; t.state = 'checking'; t.verdict = undefined; t.signals = undefined;
  t.stats = { seen: 0, flagged: 0, blocked: 0 }; t.requests = []; t.tier1Flags = []; t.strongTier1 = false; t.seq++;
  schedulePersist(tabId);
  return t;
}

export function addRequest(tabId: number, rec: RequestRecord): void {
  const t = getTab(tabId);
  t.requests.push(rec);
  if (t.requests.length > LIMITS.requestLogPerTab) t.requests.splice(0, t.requests.length - LIMITS.requestLogPerTab);
  bump(t, 'seen');
  schedulePersist(tabId);
}

export function toStatus(t: TabState): TabStatus {
  return { tabId: t.tabId, url: t.url, domain: t.domain, state: t.state, verdict: t.verdict, stats: t.stats };
}

/** Mirror to storage.session lazily: only changed tabs, at most every 3 s, last 200 requests each. */
function schedulePersist(tabId: number) {
  dirty.add(tabId);
  if (persistTimer) return;
  persistTimer = setTimeout(async () => {
    persistTimer = undefined;
    const snap: Record<string, unknown> = {};
    for (const id of dirty) {
      const t = tabs.get(id);
      if (t) snap['tab:' + id] = { ...t, requests: t.requests.slice(-200), signals: undefined };
    }
    dirty.clear();
    try { await chrome.storage.session.set(snap); } catch { /* memory copy still works */ }
  }, 3000);
}

/** Restore after the service worker was suspended (MV3). */
export async function restoreTabs(): Promise<void> {
  try {
    const all = await chrome.storage.session.get(null);
    for (const [k, v] of Object.entries(all)) {
      if (k.startsWith('tab:')) tabs.set(Number(k.slice(4)), v as TabState);
    }
  } catch { /* ignore */ }
}
