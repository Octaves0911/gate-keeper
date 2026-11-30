import { LIMITS } from '../shared/config';
import type { OffscreenRequest, OffscreenResponse } from '../shared/messages';

let creating: Promise<void> | null = null;
let ready = false;

export async function ensureOffscreen(): Promise<void> {
  if (ready) return;
  const ctx = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT' as chrome.runtime.ContextType] });
  if (ctx.length) { ready = true; return; }
  if (!creating) {
    creating = chrome.offscreen
      .createDocument({
        url: 'src/offscreen/offscreen.html',
        reasons: ['LOCAL_STORAGE' as chrome.offscreen.Reason],
        justification: 'Hosts the Firebase AI Logic SDK, which needs a window context for Gemini Nano and IndexedDB.',
      })
      .finally(() => { creating = null; });
  }
  await creating;
  ready = true;
}

type Distribute<T> = T extends unknown ? Omit<T, 'target'> : never;

export async function callOffscreen<T>(req: Distribute<OffscreenRequest>, timeoutMs: number = LIMITS.aiTimeoutMs): Promise<T> {
  await ensureOffscreen();
  const send = () => chrome.runtime.sendMessage({ ...req, target: 'offscreen' }) as Promise<OffscreenResponse<T>>;
  // If Chrome closed the offscreen document, recreate it once and retry.
  const call = send().catch(async (e) => {
    if (!String(e?.message ?? e).includes('Receiving end')) throw e;
    ready = false;
    await ensureOffscreen();
    return send();
  });
  let timer: ReturnType<typeof setTimeout>;
  const timeout = new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error('AI timeout')), timeoutMs); });
  try {
    const res = await Promise.race([call, timeout]);
    if (!res || !res.ok) throw new Error(res && !res.ok ? res.error : 'no response');
    return res.data;
  } finally {
    clearTimeout(timer!);
  }
}
