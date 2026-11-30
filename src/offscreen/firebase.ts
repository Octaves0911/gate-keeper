import { initializeApp, type FirebaseApp } from 'firebase/app';
import { CustomProvider, initializeAppCheck } from 'firebase/app-check';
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

export function getApp(): FirebaseApp {
  if (!isFirebaseConfigured) throw new Error('Firebase is not configured (see .env.example)');
  if (!app) {
    app = initializeApp(firebaseConfig);
    // App Check for the hackathon build uses a debug token injected at build time from a
    // gitignored .env (never committed). The SDK swaps in the debug provider when the token
    // global is set; the CustomProvider keeps the bundle free of remotely hosted reCAPTCHA code.
    const token = env.VITE_APPCHECK_DEBUG_TOKEN as string | undefined;
    (self as unknown as { FIREBASE_APPCHECK_DEBUG_TOKEN?: string | boolean }).FIREBASE_APPCHECK_DEBUG_TOKEN = token || true;
    initializeAppCheck(app, {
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
