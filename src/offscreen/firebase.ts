import { initializeApp, type FirebaseApp } from 'firebase/app';
import { CustomProvider, getLimitedUseToken, getToken, initializeAppCheck, type AppCheck } from 'firebase/app-check';
import { GoogleAIBackend, getAI, type AI } from 'firebase/ai';

const env = import.meta.env;

export const firebaseConfig = {
  apiKey: env.VITE_FIREBASE_API_KEY as string,
  authDomain: env.VITE_FIREBASE_AUTH_DOMAIN as string,
  projectId: env.VITE_FIREBASE_PROJECT_ID as string,
  storageBucket: env.VITE_FIREBASE_STORAGE_BUCKET as string,
  messagingSenderId: env.VITE_FIREBASE_MESSAGING_SENDER_ID as string,
  appId: env.VITE_FIREBASE_APP_ID as string,
};

export const isFirebaseConfigured = Boolean(firebaseConfig.apiKey && firebaseConfig.projectId && firebaseConfig.appId);

let app: FirebaseApp | null = null;
let ai: AI | null = null;
let appCheck: AppCheck | null = null;

export function getApp(): FirebaseApp {
  if (!isFirebaseConfigured) throw new Error('Firebase is not configured (see .env.example)');
  if (!app) {
    app = initializeApp(firebaseConfig);
    // App Check for the hackathon build uses a debug token injected at build time from a
    // gitignored .env (never committed). The SDK swaps in the debug provider when the token
    // global is set; the CustomProvider keeps the bundle free of remotely hosted reCAPTCHA code.
    const token = env.VITE_APPCHECK_DEBUG_TOKEN as string | undefined;
    (self as unknown as { FIREBASE_APPCHECK_DEBUG_TOKEN?: string | boolean }).FIREBASE_APPCHECK_DEBUG_TOKEN = token || true;
    appCheck = initializeAppCheck(app, {
      provider: new CustomProvider({
        getToken: async () => { throw new Error('App Check attestation is only available through the debug token in this build'); },
      }),
      isTokenAutoRefreshEnabled: true,
    });
  }
  return app;
}

export function getAi(): AI {
  if (!ai) ai = getAI(getApp(), { backend: new GoogleAIBackend(), useLimitedUseAppCheckTokens: true });
  return ai;
}

/** Diagnostic: can this extension get an App Check token right now? */
export async function appCheckStatus(): Promise<string> {
  getApp();
  try {
    await getToken(appCheck!, false);
    return 'ok (token issued)';
  } catch (e) {
    return `error: ${String((e as Error).message ?? e)}`;
  }
}

/** Diagnostic: AI Logic asks for a fresh single-use token on every call; can we get one? */
export async function limitedTokenStatus(): Promise<string> {
  getApp();
  const t0 = performance.now();
  try {
    await getLimitedUseToken(appCheck!);
    return `ok in ${Math.round(performance.now() - t0)} ms`;
  } catch (e) {
    return `error after ${Math.round(performance.now() - t0)} ms: ${String((e as Error).message ?? e)}`;
  }
}

/** Diagnostic: send the same request the SDK sends, by hand, and report the raw HTTP outcome. */
export async function rawCloudCall(model: string, timeoutMs: number): Promise<string> {
  getApp();
  const t0 = performance.now();
  const ms = () => Math.round(performance.now() - t0);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const tok = await getLimitedUseToken(appCheck!);
    const res = await fetch(`https://firebasevertexai.googleapis.com/v1beta/projects/${firebaseConfig.projectId}/models/${model}:generateContent`, {
      method: 'POST', signal: ctl.signal,
      headers: {
        'Content-Type': 'application/json', 'x-goog-api-key': firebaseConfig.apiKey,
        'X-Firebase-Appid': firebaseConfig.appId, 'X-Firebase-AppCheck': tok.token,
      },
      body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'Reply with the single word ok.' }] }], generationConfig: { maxOutputTokens: 50 } }),
    });
    const text = await res.text();
    return `HTTP ${res.status} in ${ms()} ms: ${text.replace(/\s+/g, ' ').slice(0, 350)}`;
  } catch (e) {
    return `FAILED after ${ms()} ms: ${(e as Error).name}: ${(e as Error).message}`;
  } finally {
    clearTimeout(timer);
  }
}
