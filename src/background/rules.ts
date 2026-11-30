import { hostnameOf } from '../shared/domain';
import {
  broadRuleWarning, describeRule, isRuleEmpty, validateRule,
} from '../shared/prompts';
import { matchDownload, matchRequest } from '../shared/rulematch';
import { getBlockedLog, getCustomRules, setCustomRules } from '../shared/storage';
import type { CustomRuleSpec, StoredCustomRule } from '../shared/types';
import { callOffscreen } from './ai';
import { getConfig } from './config';
import { installCustomRule, removeCustomDnr } from './dnr';
import { refreshMonitorCache } from './monitor';
import { allTabs } from './state';
import { uid } from './router';

export interface RulePreview {
  spec?: CustomRuleSpec;
  summary?: string;
  warning?: string | null;
  matches?: number;
  clarification?: string;
  source?: string;
  error?: string;
}

/** Offline fallback for the most common phrasings so rules still work without any model. */
export function fallbackTranslate(text: string): CustomRuleSpec | null {
  const t = text.toLowerCase();
  const exts = [...t.matchAll(/\.([a-z0-9]{2,5})\b/g)].map((m) => m[1]).filter((e) => !['com', 'org', 'net', 'xyz', 'top', 'io', 'in'].includes(e) || /download|file/.test(t));
  const tlds = /download|file/.test(t) ? [] : [...t.matchAll(/\.(xyz|top|tk|ml|ga|cf|gq|zip|click|work|loan)\b/g)].map((m) => m[1]);
  const except = [...t.matchAll(/except (?:from )?([a-z0-9.-]+\.[a-z]{2,})/g)].map((m) => m[1]);
  const action = /\bwarn\b/.test(t) ? 'warn' : /\bask\b/.test(t) ? 'ask' : 'block';
  const base = { description: text.slice(0, 200), except: { domains: except }, action: action as CustomRuleSpec['action'], needs_clarification: null };
  const empty = { domains: [], tlds: [], resourceTypes: [], methods: [], crossDomain: false, extensions: [], mimeTypes: [], fieldTypes: [] };
  if (/download/.test(t) && exts.length) return { ...base, target: 'download', match: { ...empty, extensions: exts } };
  if (tlds.length) return { ...base, target: 'request', match: { ...empty, tlds } };
  if (/post|form data/.test(t) && /other|different|another|cross/.test(t)) return { ...base, target: 'request', match: { ...empty, methods: ['POST'], crossDomain: true } };
  if (/card|aadhaar|password|otp/.test(t)) {
    const f = [/card/.test(t) && 'card', /aadhaar|national/.test(t) && 'national_id', /password/.test(t) && 'password', /otp/.test(t) && 'otp'].filter(Boolean) as string[];
    return { ...base, target: 'page', match: { ...empty, fieldTypes: f } };
  }
  return null;
}

async function countMatches(spec: CustomRuleSpec): Promise<number> {
  const weekAgo = Date.now() - 7 * 86400_000;
  let n = 0;
  for (const e of await getBlockedLog()) {
    if (e.time < weekAgo) continue;
    if (spec.target === 'download' && e.type === 'download' &&
      matchDownload(spec, { filename: e.detail ?? '', mime: '', domain: e.domain })) n++;
  }
  if (spec.target === 'request') {
    for (const t of allTabs()) for (const r of t.requests) {
      if (r.time >= weekAgo && matchRequest(spec, { url: r.url, domain: r.domain, initiatorDomain: r.initiator, method: r.method, type: r.type })) n++;
    }
  }
  return n;
}

export async function previewFor(spec: CustomRuleSpec, source?: string): Promise<RulePreview> {
  if (spec.needs_clarification) return { clarification: spec.needs_clarification, source };
  if (isRuleEmpty(spec)) return { clarification: 'Which websites, file types or actions should this cover? Please be a bit more specific.', source };
  return { spec, summary: describeRule(spec), warning: broadRuleWarning(spec), matches: await countMatches(spec), source };
}

export async function translateRule(text: string, seed?: string): Promise<RulePreview> {
  text = text.trim();
  if (!text) return { error: 'Describe what you want blocked.' };
  try {
    const cfg = await getConfig();
    const r = await callOffscreen<{ rule: CustomRuleSpec; source: string }>({ type: 'translate-rule', text, seed, cfg: { cloud_model: cfg.cloud_model } }, 25000);
    return previewFor(validateRule(r.rule), r.source === 'on-device' ? 'on-device' : 'cloud');
  } catch {
    const fb = fallbackTranslate(text);
    if (fb) return previewFor(validateRule(fb), 'rules');
    return { clarification: 'I could not understand that. Which sites, file types or actions do you want to cover?', source: 'rules' };
  }
}

export async function confirmRule(spec: CustomRuleSpec, original: string): Promise<StoredCustomRule> {
  const clean = validateRule(spec);
  if (clean.needs_clarification || isRuleEmpty(clean)) throw new Error('Rule is incomplete');
  const rules = await getCustomRules();
  if (rules.length >= 50) throw new Error('Rule limit reached');
  const stored: StoredCustomRule = { id: uid(), spec: clean, original: original.slice(0, 400), enabled: true, dnrIds: [], createdAt: Date.now() };
  stored.dnrIds = await installCustomRule(stored);
  rules.push(stored);
  await setCustomRules(rules);
  await refreshMonitorCache();
  return stored;
}

export async function toggleRule(id: string, enabled: boolean): Promise<void> {
  const rules = await getCustomRules();
  const r = rules.find((x) => x.id === id);
  if (!r) return;
  r.enabled = enabled;
  if (!enabled) { await removeCustomDnr(r.dnrIds); r.dnrIds = []; } else r.dnrIds = await installCustomRule(r);
  await setCustomRules(rules);
  await refreshMonitorCache();
}

export async function deleteRule(id: string): Promise<void> {
  const rules = await getCustomRules();
  const r = rules.find((x) => x.id === id);
  if (r) await removeCustomDnr(r.dnrIds);
  await setCustomRules(rules.filter((x) => x.id !== id));
  await refreshMonitorCache();
}

export { hostnameOf };
