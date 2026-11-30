import type { OffscreenRequest, OffscreenResponse } from '../shared/messages';
import {
  buildDownloadPrompt, buildExplainPrompt, buildRequestReviewPrompt, buildRulePrompt, buildSpoofPrompt,
  parseExplanation, parseVerdict, validateRule,
} from '../shared/prompts';
import { runAi, nanoAvailability, warmup, type Route } from './ai';
import { fetchRemoteConfig, submitReport } from './cloud';
import { appCheckStatus, isFirebaseConfigured, limitedTokenStatus, rawCloudCall } from './firebase';

// At most 2 concurrent AI calls (PRD performance NFR).
const MAX = 2;
let active = 0;
const waiters: Array<() => void> = [];
async function limited<T>(fn: () => Promise<T>): Promise<T> {
  if (active >= MAX) await new Promise<void>((r) => waiters.push(r));
  active++;
  try { return await fn(); } finally { active--; waiters.shift()?.(); }
}

let warming: Promise<string> | null = null;

async function handle(msg: OffscreenRequest): Promise<unknown> {
  switch (msg.type) {
    case 'ping': return 'pong';
    case 'status':
      return { configured: isFirebaseConfigured, nano: await nanoAvailability() };
    case 'get-config': return fetchRemoteConfig();
    case 'diag': {
      const race = <T,>(p: Promise<T>, ms: number, label: string) =>
        Promise.race([p, new Promise<never>((_, rej) => setTimeout(() => rej(new Error(`${label} timed out after ${ms / 1000} s`)), ms))]);
      const out: Record<string, string> = { firebaseConfigured: String(isFirebaseConfigured), online: String(navigator.onLine), cloudModel: msg.cfg.cloud_model };
      try { out.appCheck = await race(appCheckStatus(), 12000, 'App Check token'); } catch (e) { out.appCheck = 'FAILED: ' + (e as Error).message; }
      try { out.limitedUseToken = await race(limitedTokenStatus(), 25000, 'Single-use App Check token'); } catch (e) { out.limitedUseToken = 'FAILED: ' + (e as Error).message; }
      try { out.limitedUseTokenSecondTry = await race(limitedTokenStatus(), 30000, 'Single-use App Check token (2nd)'); } catch (e) { out.limitedUseTokenSecondTry = 'FAILED: ' + (e as Error).message; }
      try {
        const t0 = performance.now();
        const res = await race(fetch('https://firebasevertexai.googleapis.com/', { method: 'GET' }), 8000, 'Reach firebasevertexai.googleapis.com');
        out.reachApi = `HTTP ${res.status} in ${Math.round(performance.now() - t0)} ms`;
      } catch (e) { out.reachApi = 'FAILED: ' + String((e as Error).message ?? e); }
      out.rawCallSameModel = await rawCloudCall(msg.cfg.cloud_model, 40000);
      out.rawCallOtherModel = await rawCloudCall('gemini-3-flash-preview', 40000);
      try {
        const t0 = performance.now();
        const r = await race(runAi('verdict', 'cloud', msg.cfg.cloud_model, 'Reply with verdict "safe", spoof false, brand "", confidence 1, reason "ok".'), 40000, 'Cloud call');
        out.cloud = `ok in ${Math.round(performance.now() - t0)} ms (source: ${r.source})`;
      } catch (e) { out.cloud = 'FAILED: ' + String((e as Error).message ?? e); }
      return out;
    }
    case 'warmup': {
      // Deliberately outside limited(): a slow model load must never queue behind or block real requests.
      warming ??= warmup(msg.cfg.cloud_model, true).finally(() => { warming = null; });
      return warming;
    }
    case 'report': return submitReport(msg);
    case 'spoof': {
      const route: Route = msg.deep ? 'cloud' : 'hybrid';
      const r = await limited(() => runAi('verdict', route, msg.cfg.cloud_model, buildSpoofPrompt(msg.signals, msg.cfg.protected_brands, msg.deep)));
      return parseVerdict(r.text, r.source);
    }
    case 'review-request': {
      const r = await limited(() => runAi('verdict', 'hybrid', msg.cfg.cloud_model, buildRequestReviewPrompt(msg.payload)));
      return parseVerdict(r.text, r.source);
    }
    case 'download-context': {
      const r = await limited(() => runAi('verdict', 'hybrid', msg.cfg.cloud_model, buildDownloadPrompt(msg.payload)));
      return parseVerdict(r.text, r.source);
    }
    case 'explain': {
      const r = await limited(() => runAi('explain', 'hybrid', msg.cfg.cloud_model, buildExplainPrompt(msg.verdict, msg.signals)));
      return { explanation: parseExplanation(r.text), source: r.source };
    }
    case 'translate-rule': {
      const prompt = buildRulePrompt(msg.text, msg.seed);
      // On-device first; cloud if the JSON fails validation (PRD AI tasks table).
      try {
        const r = await limited(() => runAi('rule', 'hybrid', msg.cfg.cloud_model, prompt));
        return { rule: validateRule(r.text), source: r.source };
      } catch {
        const r = await limited(() => runAi('rule', 'cloud', msg.cfg.cloud_model, prompt));
        return { rule: validateRule(r.text), source: r.source };
      }
    }
    default: throw new Error('unknown message');
  }
}

chrome.runtime.onMessage.addListener((msg: OffscreenRequest, _sender, sendResponse) => {
  if (!msg || msg.target !== 'offscreen') return false;
  handle(msg).then(
    (data) => sendResponse({ ok: true, data } satisfies OffscreenResponse),
    (e) => sendResponse({ ok: false, error: String(e?.message ?? e) } satisfies OffscreenResponse),
  );
  return true;
});
