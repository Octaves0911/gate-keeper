// Persistent daily counters behind the Statistics tab. Per-tab stats reset on every navigation;
// these survive, so the dashboard can show totals over days. Counts start from install time.
export type StatKind = 'seen' | 'flagged' | 'blocked';
export type DailyStats = Record<string, { seen: number; flagged: number; blocked: number }>;

const KEY = 'stats:daily';
let daily: DailyStats | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;
let loading: Promise<DailyStats> | null = null;

export const dayKey = (t = Date.now()) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};

function load(): Promise<DailyStats> {
  if (daily) return Promise.resolve(daily);
  loading ??= chrome.storage.local.get(KEY).then((r) => (daily = (r[KEY] as DailyStats) ?? {}));
  return loading;
}

function flush() {
  if (timer || !daily) return;
  timer = setTimeout(() => {
    timer = undefined;
    const keep = Object.keys(daily!).sort().slice(-60);
    for (const k of Object.keys(daily!)) if (!keep.includes(k)) delete daily![k];
    void chrome.storage.local.set({ [KEY]: daily });
  }, 3000);
}

/** Hot path: synchronous once loaded; the very first counts before the load resolves are queued. */
const queue: StatKind[] = [];
export function countStat(kind: StatKind): void {
  if (!daily) {
    queue.push(kind);
    void load().then(() => { for (const k of queue.splice(0)) countStat(k); });
    return;
  }
  const d = (daily[dayKey()] ??= { seen: 0, flagged: 0, blocked: 0 });
  d[kind]++;
  flush();
}

export async function getDailyStats(): Promise<DailyStats> {
  return { ...(await load()) };
}
