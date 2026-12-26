import os from 'node:os';
import path from 'node:path';

try {
  process.loadEnvFile(path.resolve(process.cwd(), '.env'));
} catch {
  // No .env file: rely on the real environment.
}

const int = (name: string, fallback: number): number => {
  const value = Number.parseInt(process.env[name] ?? '', 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
};
const bool = (name: string): boolean => process.env[name]?.trim().toLowerCase() === 'true';
const text = (name: string, fallback = ''): string => process.env[name]?.trim() || fallback;
const list = (name: string, fallback: string): string[] =>
  (process.env[name] ?? fallback).split(',').map((s) => s.trim()).filter(Boolean);

const MB = 1024 * 1024;
const LOOPBACK = ['127.0.0.1', 'localhost', '::1'];

export const config = {
  port: int('PORT', 4000),
  host: process.env.HOST?.trim() || '127.0.0.1',
  corsOrigins: list('CORS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173'),
  /** Number of reverse proxies in front of the server; 0 ignores X-Forwarded-For. */
  trustProxy: Number.parseInt(process.env.TRUST_PROXY ?? '0', 10) || 0,

  firebaseProjectId: process.env.FIREBASE_PROJECT_ID?.trim() || '',
  allowUnauthenticated: bool('ALLOW_UNAUTHENTICATED'),

  /** Raw value; services/aiProvider.ts validates it. */
  aiProvider: text('AI_PROVIDER').toLowerCase(),
  geminiApiKey: text('GEMINI_API_KEY'),
  geminiModel: text('GEMINI_MODEL', 'gemini-3.5-flash'),
  /** Tried in order when the first model is overloaded, out of quota or retired. */
  geminiFallbackModels: list('GEMINI_FALLBACK_MODELS', 'gemini-3.5-flash-lite,gemini-3.8-flash'),
  groqApiKey: text('GROQ_API_KEY'),
  groqModel: text('GROQ_MODEL', 'openai/gpt-oss-120b'),
  openrouterApiKey: text('OPENROUTER_API_KEY'),
  openrouterModel: text('OPENROUTER_MODEL', 'openrouter/free'),
  ollamaUrl: text('OLLAMA_URL', 'http://localhost:11434').replace(/\/+$/, ''),
  ollamaModel: text('OLLAMA_MODEL', 'qwen2.5-coder:7b'),
  anthropicApiKey: text('ANTHROPIC_API_KEY'),
  fastModel: text('CLAUDE_FAST_MODEL', 'claude-haiku-5-5'),
  deepModel: text('CLAUDE_DEEP_MODEL', 'claude-sonnet-5-6'),
  /** 0 means "use the provider's own default". */
  aiTokenBudget: int('AI_TOKEN_BUDGET', 0),
  aiChunkTokens: int('AI_CHUNK_TOKENS', 0),

  scanRoot: path.join(os.tmpdir(), 'codesentinel', 'scans'),
  maxUploadBytes: int('MAX_UPLOAD_MB', 200) * MB,
  maxExtractedBytes: int('MAX_EXTRACTED_MB', 400) * MB,
  maxZipEntries: int('MAX_ZIP_ENTRIES', 300_000),
  maxFiles: int('MAX_FILES', 20_000),
  maxFileBytes: 1 * MB,
  /** Source text normally shrinks 3 to 10 times. Far more than that is a decompression bomb. */
  maxZipRatio: 100,
  maxSnippetBytes: 200 * 1024,
  maxConcurrentScans: int('MAX_CONCURRENT_SCANS', 2),
  maxQueuedScans: 10,
  resultTtlMs: int('RESULT_TTL_MINUTES', 60) * 60_000,
  scansPerHour: int('SCANS_PER_HOUR', 20),
  generationsPerHour: int('GENERATIONS_PER_HOUR', 40),

  semgrepConfig: process.env.SEMGREP_CONFIG?.trim() || 'p/default',

  /** Hosts that the live check may contact when the server is shared. Local use may check any site the user confirms. */
  liveCheckHosts: list('LIVE_CHECK_ALLOWED_HOSTS', '').map((h) => h.toLowerCase()),

  k6RunnerEnabled: bool('K6_RUNNER_ENABLED'),
  k6AllowedHosts: list('K6_ALLOWED_HOSTS', 'localhost,127.0.0.1'),
  k6MaxVus: int('K6_MAX_VUS', 100),
  k6MaxDurationSec: int('K6_MAX_DURATION_SEC', 300),
};

/** Reading folders on this computer is only for its own user: no sign-in, and never reachable from the network. */
export const localPathScans = (): boolean => config.allowUnauthenticated && !config.firebaseProjectId && LOOPBACK.includes(config.host);

/** Refuse configurations that would expose an unauthenticated server to the network. */
export function assertSafeConfig(): void {
  const loopback = LOOPBACK.includes(config.host);
  if (config.allowUnauthenticated && !loopback) {
    throw new Error('ALLOW_UNAUTHENTICATED=true is only permitted when HOST is a loopback address.');
  }
}
