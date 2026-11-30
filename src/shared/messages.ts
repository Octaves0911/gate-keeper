import type {
  CustomRuleSpec, PageSignals, PageState, RemoteConfigValues, TabStatus, Verdict,
} from './types';

/** Messages sent to the service worker. */
export type BgMessage =
  | { type: 'page-hello'; url: string }
  | { type: 'page-signals'; signals: PageSignals }
  | { type: 'page-rule-hit'; ruleId: string; url: string }
  | { type: 'get-tab-status'; tabId: number }
  | { type: 'allow-site'; domain: string; mode: 'once' | 'always'; tabId?: number }
  | { type: 'remove-allow'; domain: string }
  | { type: 'report'; domain: string; kind: 'missed_phish' | 'false_alarm'; entryId?: string }
  | { type: 'explain'; domain: string }
  | { type: 'interstitial-proceed'; tabId: number; url: string }
  | { type: 'interstitial-back'; tabId: number }
  | { type: 'interstitial-newtab'; tabId: number }
  | { type: 'rule-proceed'; tabId: number; url: string }
  | { type: 'download-decision'; downloadId: number; keep: boolean }
  | { type: 'get-download-info'; downloadId: number }
  | { type: 'translate-rule'; text: string; seedRequest?: string }
  | { type: 'confirm-rule'; spec: CustomRuleSpec; original: string }
  | { type: 'preview-rule'; spec: CustomRuleSpec }
  | { type: 'toggle-rule'; id: string; enabled: boolean }
  | { type: 'delete-rule'; id: string }
  | { type: 'get-requests'; tabId: number }
  | { type: 'ai-status' }
  | { type: 'ai-test'; cloud?: boolean }
  | { type: 'ai-diag' }
  | { type: 'refresh-config' }
  | { type: 'settings-changed' }
  | { type: 'enable-deep-scan'; tabId: number }
  | { type: 'get-perf' }
  | { type: 'get-stats' }
  | { type: 'clear-log' };

/** Messages sent from the service worker to the offscreen document. */
export type OffscreenRequest =
  | { target: 'offscreen'; type: 'spoof'; signals: PageSignals; deep: boolean; cfg: Pick<RemoteConfigValues, 'protected_brands' | 'cloud_model'> }
  | { target: 'offscreen'; type: 'review-request'; payload: Record<string, unknown>; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'download-context'; payload: Record<string, unknown>; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'explain'; verdict: Verdict; signals?: Partial<PageSignals>; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'translate-rule'; text: string; seed?: string; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'get-config' }
  | { target: 'offscreen'; type: 'report'; domain: string; kind: string; verdict: string; reason: string }
  | { target: 'offscreen'; type: 'status' }
  | { target: 'offscreen'; type: 'warmup'; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'diag'; cfg: Pick<RemoteConfigValues, 'cloud_model'> }
  | { target: 'offscreen'; type: 'ping' };

export type OffscreenResponse<T = unknown> = { ok: true; data: T } | { ok: false; error: string };

/** Messages pushed from the service worker to a content script. */
export type ContentMessage =
  | { type: 'set-state'; state: PageState; verdict?: Verdict; realDomain?: string }
  | { type: 'show-banner'; text: string; tone: 'info' | 'warn' }
  | { type: 'collect-signals' };

export type TabStatusResponse = TabStatus | null;

export async function sendBg<T = unknown>(msg: BgMessage): Promise<T> {
  return (await chrome.runtime.sendMessage(msg)) as T;
}
