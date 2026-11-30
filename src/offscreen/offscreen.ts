import type { OffscreenRequest, OffscreenResponse } from '../shared/messages';
import {
  buildDownloadPrompt, buildExplainPrompt, buildRequestReviewPrompt, buildRulePrompt, buildSpoofPrompt,
  parseExplanation, parseVerdict, validateRule,
} from '../shared/prompts';
import { runAi, nanoAvailability, warmup, type Route } from './ai';
import { fetchRemoteConfig, submitReport } from './cloud';
import { isFirebaseConfigured } from './firebase';

// At most 2 concurrent AI calls (PRD performance NFR).
const MAX = 2;
let active = 0;
const waiters: Array<() => void> = [];
async function limited<T>(fn: () => Promise<T>): Promise<T> {
  if (active >= MAX) await new Promise<void>((r) => waiters.push(r));
  active++;
  try { return await fn(); } finally { active--; waiters.shift()?.(); }
}

async function handle(msg: OffscreenRequest): Promise<unknown> {
  switch (msg.type) {
    case 'ping': return 'pong';
    case 'status':
      return { configured: isFirebaseConfigured, nano: await nanoAvailability() };
    case 'get-config': return fetchRemoteConfig();
    case 'warmup': return limited(() => warmup(msg.cfg.cloud_model, true));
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
