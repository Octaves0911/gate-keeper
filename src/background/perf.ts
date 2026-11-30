import type { VerdictSource } from '../shared/types';

// Tier 1 timings are kept in memory only (microsecond-scale, thousands per page load).
const tier1: number[] = [];
export function recordTier1(ms: number): void {
  tier1.push(ms);
  if (tier1.length > 2000) tier1.splice(0, 1000);
}

interface VerdictSample { ms: number; source: VerdictSource; ts: number }
let verdicts: VerdictSample[] | null = null;
let saveTimer: ReturnType<typeof setTimeout> | undefined;

async function load(): Promise<VerdictSample[]> {
  if (!verdicts) verdicts = ((await chrome.storage.local.get('perf:verdicts'))['perf:verdicts'] as VerdictSample[]) ?? [];
  return verdicts;
}

export async function recordVerdict(ms: number, source: VerdictSource): Promise<void> {
  const v = await load();
  v.push({ ms: Math.round(ms), source, ts: Date.now() });
  if (v.length > 200) v.splice(0, v.length - 200);
  if (!saveTimer) saveTimer = setTimeout(() => { saveTimer = undefined; void chrome.storage.local.set({ 'perf:verdicts': verdicts }); }, 5000);
}

const pct = (a: number[], p: number) => {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  return s[Math.min(s.length - 1, Math.floor(p * s.length))];
};

export async function getPerf() {
  const v = await load();
  const by = (src: VerdictSource) => v.filter((x) => x.source === src).map((x) => x.ms);
  const ai = v.filter((x) => x.source !== 'rules');
  return {
    tier1: { samples: tier1.length, medianMs: pct(tier1, 0.5), p95Ms: pct(tier1, 0.95) },
    verdict: {
      samples: v.length, medianMs: pct(v.map((x) => x.ms), 0.5), p95Ms: pct(v.map((x) => x.ms), 0.95),
      onDeviceMedianMs: pct(by('on-device'), 0.5), cloudMedianMs: pct(by('cloud'), 0.5), rulesMedianMs: pct(by('rules'), 0.5),
    },
    onDeviceShare: ai.length ? ai.filter((x) => x.source === 'on-device').length / ai.length : null,
  };
}
