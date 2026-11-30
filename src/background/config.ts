import { DEFAULT_REMOTE_CONFIG, SENSITIVITY_OFFSETS, UNRESPONSIVE_CLOUD_MODELS } from '../shared/config';
import { getRemoteConfig, getSettings, setRemoteConfig } from '../shared/storage';
import type { RemoteConfigValues } from '../shared/types';
import { callOffscreen } from './ai';

export interface EffectiveConfig extends RemoteConfigValues {
  effectiveConfidence: number;
  effectiveBlock: number;
}

let cached: EffectiveConfig | null = null;

export async function getConfig(): Promise<EffectiveConfig> {
  if (cached) return cached;
  const [rc, s] = await Promise.all([getRemoteConfig(), getSettings()]);
  const off = SENSITIVITY_OFFSETS[s.sensitivity];
  cached = {
    ...rc,
    cloud_model: UNRESPONSIVE_CLOUD_MODELS.includes(rc.cloud_model) ? DEFAULT_REMOTE_CONFIG.cloud_model : rc.cloud_model,
    effectiveConfidence: clamp(rc.confidence_threshold + off.confidence),
    effectiveBlock: clamp(rc.block_threshold + off.block),
  };
  return cached;
}
const clamp = (n: number) => Math.min(0.99, Math.max(0.3, n));
export const invalidateConfig = () => { cached = null; };

/** Pull Remote Config through the offscreen SDK and store it locally; failures keep the last good copy. */
export async function refreshRemoteConfig(): Promise<boolean> {
  try {
    const fresh = await callOffscreen<Partial<RemoteConfigValues>>({ type: 'get-config' }, 15000);
    if (Object.keys(fresh).length) {
      await setRemoteConfig({ ...DEFAULT_REMOTE_CONFIG, ...fresh });
      invalidateConfig();
      return true;
    }
  } catch { /* offline or Firebase not configured */ }
  return false;
}
