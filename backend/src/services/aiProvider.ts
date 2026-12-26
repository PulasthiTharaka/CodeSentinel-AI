import { z } from 'zod';
import { config } from '../config.js';

export const AI_PROVIDERS = ['none', 'gemini', 'groq', 'openrouter', 'ollama', 'anthropic'] as const;
export type ProviderId = (typeof AI_PROVIDERS)[number];

/** A failed AI call, with a message that is safe to show. */
export class AiError extends Error {}

export interface AskOptions<T extends z.ZodType> {
  /** `fast` is for ranking and summaries. Only Anthropic uses a different model for it. */
  tier: 'fast' | 'deep';
  system: string;
  prompt: string;
  schema: T;
  effort: 'low' | 'medium' | 'high';
  maxTokens: number;
  signal?: AbortSignal;
  /** Told which model answered, since a fallback can take over. */
  onModel?: (model: string) => void;
}

export interface AiLimits {
  /** Estimated source tokens per request. */
  chunkTokens: number;
  /** Estimated source tokens per scan. */
  budget: number;
  /** Requests in flight at once. */
  concurrency: number;
  maxOutput: number;
  /** File paths listed for context in each request. */
  treeFiles: number;
}

interface Provider {
  label: string;
  cost: 'free' | 'local' | 'paid';
  /** Where source code goes, shown before a scan starts. */
  privacy: string;
  keyVar: string | null;
  hasKey: () => boolean;
  model: () => string;
  limits: AiLimits;
}

// Free plans allow few tokens per minute, and local models have small context windows,
// so each provider gets request sizes it can actually accept.
const PROVIDERS: Record<Exclude<ProviderId, 'none'>, Provider> = {
  gemini: {
    label: 'Google Gemini', cost: 'free', keyVar: 'GEMINI_API_KEY', hasKey: () => config.geminiApiKey !== '', model: () => config.geminiModel,
    privacy: 'Code is sent to Google. On the free plan, Google may use it to improve its products.',
    limits: { chunkTokens: 25_000, budget: 400_000, concurrency: 1, maxOutput: 32_000, treeFiles: 400 },
  },
  groq: {
    label: 'Groq', cost: 'free', keyVar: 'GROQ_API_KEY', hasKey: () => config.groqApiKey !== '', model: () => config.groqModel,
    privacy: 'Code is sent to Groq.',
    limits: { chunkTokens: 3_000, budget: 15_000, concurrency: 1, maxOutput: 3_000, treeFiles: 30 },
  },
  openrouter: {
    label: 'OpenRouter', cost: 'free', keyVar: 'OPENROUTER_API_KEY', hasKey: () => config.openrouterApiKey !== '', model: () => config.openrouterModel,
    privacy: 'Code is sent to OpenRouter and the model host it picks. Some free hosts keep prompts.',
    limits: { chunkTokens: 12_000, budget: 60_000, concurrency: 1, maxOutput: 8_000, treeFiles: 200 },
  },
  ollama: {
    label: 'Ollama', cost: 'local', keyVar: null, hasKey: () => true, model: () => config.ollamaModel,
    privacy: 'Code goes only to your Ollama server.',
    limits: { chunkTokens: 4_000, budget: 24_000, concurrency: 1, maxOutput: 3_000, treeFiles: 50 },
  },
  anthropic: {
    label: 'Anthropic Claude', cost: 'paid', keyVar: 'ANTHROPIC_API_KEY', hasKey: () => config.anthropicApiKey !== '', model: () => config.deepModel,
    privacy: 'Code is sent to Anthropic.',
    limits: { chunkTokens: 25_000, budget: 400_000, concurrency: 3, maxOutput: 48_000, treeFiles: 400 },
  },
};

export interface AiStatus {
  provider: ProviderId;
  /** True when AI Enhanced scans can run. */
  ready: boolean;
  label: string | null;
  model: string | null;
  cost: Provider['cost'] | null;
  privacy: string | null;
  /** What to change in backend/.env when not ready. */
  setup: string | null;
}

const OFF = { ready: false, label: null, model: null, cost: null, privacy: null } as const;
const CHOICES = 'Set AI_PROVIDER in backend/.env to gemini, groq or openrouter (free plans, each needs its own API key), ollama (local, no key) or anthropic (paid), then restart the backend.';

export function aiStatus(): AiStatus {
  let id = config.aiProvider;
  // Without an explicit choice, use a provider whose key is present.
  if (!id) id = (['gemini', 'groq', 'openrouter', 'anthropic'] as const).find((p) => PROVIDERS[p].hasKey()) ?? 'none';
  if (id === 'none') return { provider: 'none', ...OFF, setup: CHOICES };
  if (!Object.hasOwn(PROVIDERS, id)) return { provider: 'none', ...OFF, setup: `AI_PROVIDER has an unknown value. ${CHOICES}` };
  const provider = id as Exclude<ProviderId, 'none'>;
  const p = PROVIDERS[provider];
  if (!p.hasKey()) return { provider, ...OFF, label: p.label, setup: `AI_PROVIDER is ${provider}, but ${p.keyVar} is empty. Add the key in backend/.env, then restart the backend.` };
  return { provider, ready: true, label: p.label, model: p.model(), cost: p.cost, privacy: p.privacy, setup: null };
}

export const aiEnabled = (): boolean => aiStatus().ready;

export function aiLimits(): AiLimits {
  const { provider } = aiStatus();
  const base = provider === 'none' ? { chunkTokens: 0, budget: 0, concurrency: 1, maxOutput: 0, treeFiles: 0 } : PROVIDERS[provider].limits;
  return { ...base, chunkTokens: config.aiChunkTokens || base.chunkTokens, budget: config.aiTokenBudget || base.budget };
}

/** One structured request to the configured provider. Throws AiError for every expected failure. */
export async function askAi<T extends z.ZodType>(opts: AskOptions<T>): Promise<z.infer<T>> {
  const { provider, ready, setup } = aiStatus();
  if (provider === 'none' || !ready) throw new AiError(setup ?? 'No AI provider is configured');
  const maxTokens = Math.min(opts.maxTokens, PROVIDERS[provider].limits.maxOutput);
  if (provider === 'anthropic') {
    // Loaded on demand, so the SDK is never touched in other modes.
    const { askClaude } = await import('./anthropicClient.js');
    return askClaude({ ...opts, maxTokens });
  }
  const { $schema: _drop, ...schema } = z.toJSONSchema(opts.schema) as Record<string, unknown>;
  const text = await { gemini, groq: openAiCompatible, openrouter: openAiCompatible, ollama }[provider]({ ...opts, maxTokens }, schema);
  const parsed = parseReply(text, opts.schema);
  if (provider !== 'gemini') opts.onModel?.(PROVIDERS[provider].model());
  return parsed;
}

/** Smaller models often wrap JSON in a code fence or add a sentence around it. */
export function parseReply<T extends z.ZodType>(text: string, schema: T): z.infer<T> {
  const body = text.replace(/<think>[\s\S]*?<\/think>/g, '').trim();
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    try {
      value = JSON.parse(body.slice(body.indexOf('{'), body.lastIndexOf('}') + 1));
    } catch {
      throw new AiError('The response was not valid JSON');
    }
  }
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new AiError('The response did not match the expected format');
  return parsed.data;
}

// ---------- HTTP providers ----------

type Request = Omit<AskOptions<z.ZodType>, 'schema'>;
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any -- foreign response bodies

const TIMEOUT_MS = 10 * 60_000;
const MAX_WAIT_MS = 65_000;
const RETRIES = 3;

const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  const stop = () => { clearTimeout(timer); reject(signal!.reason); };
  const timer = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve(); }, ms);
  signal?.addEventListener('abort', stop, { once: true });
});

/** Seconds to wait, from the standard header or Gemini's error details. */
function retryDelay(res: Response, body: Json | null, attempt: number): number {
  const header = Number.parseFloat(res.headers.get('retry-after') ?? '');
  const details = body?.error?.details;
  const detail = Number.parseFloat(Array.isArray(details) ? details.find((d: Json) => d?.retryDelay)?.retryDelay : '');
  const seconds = [header, detail].find((n) => Number.isFinite(n) && n >= 0) ?? 2 ** attempt * 2;
  return seconds * 1000 + 250;
}

class BadRequest extends AiError {}
/** This model cannot answer now, but another one might. */
class ModelUnavailable extends AiError {}

interface Patience { timeoutMs: number; retries: number; maxWaitMs: number }
const PATIENT: Patience = { timeoutMs: TIMEOUT_MS, retries: RETRIES, maxWaitMs: MAX_WAIT_MS };

async function post(label: string, url: string, headers: Record<string, string>, body: Json, signal?: AbortSignal, patience = PATIENT): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    let res: Response;
    try {
      res = await fetch(url, {
        method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
        // A redirect could carry the key and the code to another host.
        redirect: 'error', signal: AbortSignal.any([AbortSignal.timeout(patience.timeoutMs), ...(signal ? [signal] : [])]),
      });
    } catch (err) {
      if (signal?.aborted) throw err;
      if ((err as Error).name === 'TimeoutError') throw new ModelUnavailable(`${label} took too long to answer`);
      throw new AiError(`${label} could not be reached`);
    }
    if (res.ok) return res;
    const detail = await res.json().catch(() => null) as Json | null;
    if (attempt < patience.retries && [429, 500, 502, 503].includes(res.status)) {
      const wait = retryDelay(res, detail, attempt);
      // A longer wait means a daily quota, which retrying cannot fix.
      if (wait <= patience.maxWaitMs) {
        await sleep(wait, signal);
        continue;
      }
    }
    // Provider messages can echo parts of the request, so only the status is passed on.
    const badKey = JSON.stringify(detail ?? '').includes('API_KEY_INVALID');
    if (res.status === 401 || badKey) throw new AiError(`${label} rejected the API key`);
    if (res.status === 402) throw new AiError(`${label} needs credit for this model`);
    if (res.status === 403) throw new AiError(`${label} does not allow this key to use the model`);
    if (res.status === 404) throw new ModelUnavailable(`${label} does not offer the configured model`);
    if (res.status === 413) throw new AiError(`The request was too large for ${label}. Lower AI_CHUNK_TOKENS`);
    if (res.status === 429) throw new ModelUnavailable(`The ${label} usage limit was reached`);
    if (res.status === 400) throw new BadRequest(`${label} returned an error (400)`);
    if (res.status === 503) throw new ModelUnavailable(`${label} is overloaded right now`);
    throw new (res.status >= 500 ? ModelUnavailable : AiError)(`${label} returned an error (${res.status})`);
  }
}

async function json(res: Response, label: string): Promise<Json> {
  try {
    return await res.json() as Json;
  } catch (err) {
    if ((err as Error).name === 'TimeoutError') throw new ModelUnavailable(`${label} took too long to answer`);
    if ((err as Error).name === 'AbortError') throw err;
    throw new AiError(`The response from ${label} could not be read`);
  }
}

/** Models that failed recently, so later requests in a scan do not wait for them again. */
const restingUntil = new Map<string, number>();
const REST_MS = 5 * 60_000;

async function gemini(opts: Request, schema: Json): Promise<string> {
  const all = [...new Set([config.geminiModel, ...config.geminiFallbackModels].map((m) => m.replace(/^models\//, '')))];
  const rested = all.filter((m) => (restingUntil.get(m) ?? 0) <= Date.now());
  const models = rested.length ? rested : all;
  // Overloaded models often hang instead of refusing. Larger requests get more time.
  const timeoutMs = 45_000 + Math.round(opts.prompt.length / 1000) * 1000;
  for (const [i, model] of models.entries()) {
    const last = i === models.length - 1;
    try {
      const text = await askGemini(model, opts, schema, last ? { ...PATIENT, timeoutMs: timeoutMs * 2 } : { timeoutMs, retries: 1, maxWaitMs: 5_000 });
      opts.onModel?.(model);
      return text;
    } catch (err) {
      if (!(err instanceof ModelUnavailable)) throw err;
      restingUntil.set(model, Date.now() + REST_MS);
      if (last) throw err;
    }
  }
  throw new AiError('No Gemini model is configured');
}

async function askGemini(model: string, opts: Request, schema: Json, patience: Patience): Promise<string> {
  const label = PROVIDERS.gemini.label;
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
  const body = await json(await post(label, url, { 'x-goog-api-key': config.geminiApiKey }, {
    systemInstruction: { parts: [{ text: opts.system }] },
    contents: [{ role: 'user', parts: [{ text: opts.prompt }] }],
    generationConfig: { maxOutputTokens: opts.maxTokens, responseMimeType: 'application/json', responseJsonSchema: schema },
  }, opts.signal, patience), label);
  const candidate = body.candidates?.[0];
  if (body.promptFeedback?.blockReason || ['SAFETY', 'PROHIBITED_CONTENT', 'BLOCKLIST', 'SPII'].includes(candidate?.finishReason)) throw new AiError(`${label} declined to analyze this content`);
  if (candidate?.finishReason === 'MAX_TOKENS') throw new AiError('The response was cut off at the output limit');
  const text = (candidate?.content?.parts ?? []).filter((p: Json) => !p.thought).map((p: Json) => p.text ?? '').join('');
  if (!text) throw new AiError(`${label} returned no usable response`);
  return text;
}

const inPrompt = (system: string, schema: Json) => `${system}\n\nReply with one JSON object and nothing else. It must match this JSON Schema:\n${JSON.stringify(schema)}`;

/** Groq and OpenRouter share the OpenAI chat format. */
async function openAiCompatible(opts: Request, schema: Json): Promise<string> {
  const groq = aiStatus().provider === 'groq';
  const { label } = PROVIDERS[groq ? 'groq' : 'openrouter'];
  const url = groq ? 'https://api.groq.com/openai/v1/chat/completions' : 'https://openrouter.ai/api/v1/chat/completions';
  const send = (structured: boolean) => post(label, url, { authorization: `Bearer ${groq ? config.groqApiKey : config.openrouterApiKey}` }, {
    model: groq ? config.groqModel : config.openrouterModel,
    messages: [{ role: 'system', content: structured ? opts.system : inPrompt(opts.system, schema) }, { role: 'user', content: opts.prompt }],
    max_tokens: opts.maxTokens,
    ...(structured ? { response_format: { type: 'json_schema', json_schema: { name: 'result', strict: true, schema } } } : {}),
    // Hidden reasoning counts against the small output allowance.
    ...(groq && config.groqModel.startsWith('openai/gpt-oss') ? { reasoning_effort: 'low' } : {}),
  }, opts.signal);
  let res: Response;
  try {
    res = await send(true);
  } catch (err) {
    // Many models lack schema support and answer 400; ask again in plain text.
    if (!(err instanceof BadRequest)) throw err;
    res = await send(false);
  }
  const body = await json(res, label);
  const choice = body.choices?.[0];
  if (choice?.finish_reason === 'length') throw new AiError('The response was cut off at the output limit');
  if (choice?.finish_reason === 'content_filter' || choice?.message?.refusal) throw new AiError(`${label} declined to analyze this content`);
  if (typeof choice?.message?.content !== 'string' || !choice.message.content) throw new AiError(`${label} returned no usable response`);
  return choice.message.content;
}

/** Streams, because a slow local model can exceed fetch's header timeout before a whole reply is ready. */
async function ollama(opts: Request, schema: Json): Promise<string> {
  const { label, limits } = PROVIDERS.ollama;
  let res: Response;
  try {
    res = await post(label, `${config.ollamaUrl}/api/chat`, {}, {
      model: config.ollamaModel, stream: true, format: schema,
      messages: [{ role: 'system', content: opts.system }, { role: 'user', content: opts.prompt }],
      // Ollama silently drops the start of prompts longer than its context, which is 4k by default.
      options: { temperature: 0, num_predict: opts.maxTokens, num_ctx: aiLimits().chunkTokens + limits.maxOutput + 4_000 },
    }, opts.signal);
  } catch (err) {
    if (err instanceof AiError && /could not be reached/.test(err.message)) throw new AiError('Ollama could not be reached. Start it with "ollama serve" and check OLLAMA_URL');
    if (err instanceof AiError && /does not offer/.test(err.message)) throw new AiError(`Ollama does not have the model. Run "ollama pull ${config.ollamaModel}"`);
    throw err;
  }
  let text = '';
  let done: string | null = null;
  let buffer = '';
  const read = (line: string) => {
    if (!line.trim()) return;
    const part = JSON.parse(line) as Json;
    if (part.error) throw new AiError('Ollama stopped with an error');
    text += part.message?.content ?? '';
    if (part.done) done = part.done_reason ?? 'stop';
  };
  try {
    const decoder = new TextDecoder();
    for await (const chunk of res.body!) {
      buffer += decoder.decode(chunk as Uint8Array, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop()!;
      lines.forEach(read);
    }
    read(buffer);
  } catch (err) {
    if (opts.signal?.aborted || err instanceof AiError) throw err;
    throw new AiError('The response from Ollama could not be read');
  }
  if (done === 'length') throw new AiError('The response was cut off at the output limit');
  if (done === null || !text) throw new AiError('Ollama returned no usable response');
  return text;
}
