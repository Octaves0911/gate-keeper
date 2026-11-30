import {
  GenerativeModel, InferenceMode, Schema, ThinkingLevel, getGenerativeModel, type ModelParams,
} from 'firebase/ai';
import { getAi } from './firebase';
import {
  EXPLAIN_JSON_SCHEMA, RULE_JSON_SCHEMA, VERDICT_JSON_SCHEMA,
} from '../shared/prompts';

type JsonSchema = { type: string; properties?: Record<string, JsonSchema>; items?: JsonSchema; enum?: readonly string[]; required?: readonly string[] };

/** Mirror a plain JSON schema into the Firebase AI Logic `Schema` helpers (cloud path). */
function toSchema(s: JsonSchema): Schema {
  switch (s.type) {
    case 'object': {
      const props: Record<string, Schema> = {};
      for (const [k, v] of Object.entries(s.properties ?? {})) props[k] = toSchema(v);
      const optional = Object.keys(props).filter((k) => !(s.required ?? []).includes(k));
      return Schema.object({ properties: props, optionalProperties: optional });
    }
    case 'array': return Schema.array({ items: toSchema(s.items as JsonSchema) });
    case 'number': return Schema.number();
    case 'boolean': return Schema.boolean();
    default: return s.enum ? Schema.enumString({ enum: [...s.enum] }) : Schema.string();
  }
}

export type Kind = 'verdict' | 'explain' | 'rule';
const JSON_SCHEMAS: Record<Kind, JsonSchema> = {
  verdict: VERDICT_JSON_SCHEMA as unknown as JsonSchema,
  explain: EXPLAIN_JSON_SCHEMA as unknown as JsonSchema,
  rule: RULE_JSON_SCHEMA as unknown as JsonSchema,
};

const cache = new Map<string, GenerativeModel>();

export type Route = 'hybrid' | 'cloud';

function modelFor(kind: Kind, route: Route, cloudModel: string): GenerativeModel {
  const key = `${kind}:${route}:${cloudModel}`;
  let m = cache.get(key);
  if (m) return m;
  const inCloudParams: ModelParams = {
    model: cloudModel,
    generationConfig: {
      temperature: 0.1,
      // Thinking tokens count against the output budget; a tiny budget came back empty (MAX_TOKENS).
      maxOutputTokens: kind === 'rule' ? 1200 : 800,
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: toSchema(JSON_SCHEMAS[kind]),
    },
  };
  m = getGenerativeModel(getAi(), {
    // Hybrid inference: Gemini Nano first, the SDK falls back to the cloud model when Nano is
    // unavailable. `cloud` route forces the cloud model for low-confidence "deep check" calls.
    mode: route === 'hybrid' ? InferenceMode.PREFER_ON_DEVICE : InferenceMode.ONLY_IN_CLOUD,
    onDeviceParams: {
      createOptions: {
        expectedInputs: [{ type: 'text', languages: ['en'] }],
        expectedOutputs: [{ type: 'text', languages: ['en'] }],
      },
      promptOptions: { responseConstraint: JSON_SCHEMAS[kind] },
    },
    inCloudParams,
  });
  cache.set(key, m);
  return m;
}

export interface AiResult {
  text: string;
  source: 'on-device' | 'cloud';
}

export async function runAi(kind: Kind, route: Route, cloudModel: string, prompt: string): Promise<AiResult> {
  const model = modelFor(kind, route, cloudModel);
  const result = await model.generateContent(prompt);
  // `source` is set from the SDK's inference path, never from the model's own output.
  const src = result.response.inferenceSource;
  return { text: result.response.text(), source: src === 'on_device' ? 'on-device' : 'cloud' };
}

export async function nanoAvailability(): Promise<string> {
  const LM = (self as unknown as { LanguageModel?: { availability: (o?: unknown) => Promise<string> } }).LanguageModel;
  if (!LM) return 'unsupported';
  try {
    return await LM.availability({ expectedInputs: [{ type: 'text', languages: ['en'] }], expectedOutputs: [{ type: 'text', languages: ['en'] }] });
  } catch {
    return 'unavailable';
  }
}

let warmed = false;
/**
 * Load Gemini Nano into memory before the first real page needs it (a cold load took ~8 s, longer than
 * the 5 s AI budget). Runs a tiny prompt through the hybrid model; does nothing unless Nano is ready.
 */
export async function warmup(cloudModel: string, force = false): Promise<string> {
  if (warmed && !force) return 'warm';
  const avail = await nanoAvailability();
  if (avail !== 'available') return avail;
  const model = modelFor('verdict', 'hybrid', cloudModel);
  await model.generateContent('Reply with verdict "safe", spoof false, brand "", confidence 1, reason "ok".');
  warmed = true;
  return 'warm';
}
