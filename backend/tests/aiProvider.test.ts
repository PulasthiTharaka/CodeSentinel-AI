import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { config } from '../src/config.js';
import { aiEnabled, aiLimits, aiStatus, askAi, parseReply } from '../src/services/aiProvider.js';

const original = { ...config };
const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => { vi.stubGlobal('fetch', fetchMock); });
afterEach(() => { Object.assign(config, original); fetchMock.mockReset(); vi.unstubAllGlobals(); vi.useRealTimers(); });

const schema = z.object({ ok: z.boolean() });
const ask = (signal?: AbortSignal) => askAi({ tier: 'deep', effort: 'low', maxTokens: 1_000_000, system: 'SYS', prompt: 'PROMPT', schema, signal });
const reply = (body: unknown, status = 200, headers = {}) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
const sent = (i = 0) => { const [url, init] = fetchMock.mock.calls[i]!; return { url: String(url), init: init!, headers: init!.headers as Record<string, string>, body: JSON.parse(init!.body as string) }; };
const chat = (content: string, finish_reason = 'stop') => ({ choices: [{ message: { content }, finish_reason }] });

describe('none', () => {
  it('is the default without a key, and never touches the network', async () => {
    expect(aiStatus()).toMatchObject({ provider: 'none', ready: false, label: null });
    expect(aiStatus().setup).toContain('AI_PROVIDER');
    expect(aiEnabled()).toBe(false);
    await expect(ask()).rejects.toThrow(/AI_PROVIDER/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('wins over a key when chosen explicitly', () => {
    Object.assign(config, { aiProvider: 'none', geminiApiKey: 'k' });
    expect(aiEnabled()).toBe(false);
  });
});

describe('choosing a provider', () => {
  it('uses the key that is present when nothing is chosen', () => {
    config.anthropicApiKey = 'k';
    expect(aiStatus()).toMatchObject({ provider: 'anthropic', ready: true, cost: 'paid' });
    config.groqApiKey = 'k';
    expect(aiStatus()).toMatchObject({ provider: 'groq', cost: 'free' });
  });
  it.each([['gemini', 'GEMINI_API_KEY'], ['groq', 'GROQ_API_KEY'], ['openrouter', 'OPENROUTER_API_KEY'], ['anthropic', 'ANTHROPIC_API_KEY']])('names the missing key for %s', (id, key) => {
    config.aiProvider = id;
    expect(aiStatus()).toMatchObject({ provider: id, ready: false });
    expect(aiStatus().setup).toContain(key);
  });
  it('rejects unknown names, including object properties', () => {
    for (const id of ['chatgpt', 'constructor', '__proto__']) {
      config.aiProvider = id;
      expect(aiStatus()).toMatchObject({ provider: 'none', ready: false });
    }
  });
  it('sizes requests per provider, with overrides', () => {
    config.aiProvider = 'ollama';
    expect(aiLimits().chunkTokens).toBe(4000);
    config.aiChunkTokens = 9000;
    expect(aiLimits().chunkTokens).toBe(9000);
  });
});

describe('requests', () => {
  it('gemini: sends the key in a header and reads JSON', async () => {
    Object.assign(config, { aiProvider: 'gemini', geminiApiKey: 'KEY' });
    fetchMock.mockResolvedValue(reply({ candidates: [{ finishReason: 'STOP', content: { parts: [{ text: 'hmm', thought: true }, { text: '{"ok":true}' }] } }] }));
    expect(await ask()).toEqual({ ok: true });
    const s = sent();
    expect(s.url).toBe(`https://generativelanguage.googleapis.com/v1beta/models/${config.geminiModel}:generateContent`);
    expect(s.headers['x-goog-api-key']).toBe('KEY');
    expect(s.body.generationConfig).toMatchObject({ responseMimeType: 'application/json', maxOutputTokens: 32_000, responseJsonSchema: { type: 'object' } });
    expect(s.body.generationConfig.responseJsonSchema).not.toHaveProperty('$schema');
  });
  it.each([['groq', 'groqApiKey', 'https://api.groq.com/openai/v1/chat/completions'], ['openrouter', 'openrouterApiKey', 'https://openrouter.ai/api/v1/chat/completions']])('%s: uses the OpenAI chat format', async (id, key, url) => {
    Object.assign(config, { aiProvider: id, [key]: 'KEY' });
    fetchMock.mockResolvedValue(reply(chat('{"ok":true}')));
    expect(await ask()).toEqual({ ok: true });
    expect(sent()).toMatchObject({ url, headers: { authorization: 'Bearer KEY' }, body: { response_format: { type: 'json_schema' }, messages: [{ role: 'system', content: 'SYS' }, { role: 'user', content: 'PROMPT' }] } });
    expect(sent().init.redirect).toBe('error');
  });
  it('retries without a schema when the model does not support one', async () => {
    Object.assign(config, { aiProvider: 'openrouter', openrouterApiKey: 'KEY' });
    fetchMock.mockResolvedValueOnce(reply({ error: {} }, 400)).mockResolvedValueOnce(reply(chat('Sure!\n```json\n{"ok":true}\n```')));
    expect(await ask()).toEqual({ ok: true });
    expect(sent(1).body).not.toHaveProperty('response_format');
    expect(sent(1).body.messages[0].content).toContain('JSON Schema');
  });
  it('ollama: needs no key, streams, and sets the context size', async () => {
    config.aiProvider = 'ollama';
    fetchMock.mockResolvedValue(reply('{"message":{"content":"{\\"ok\\":"}}\n{"message":{"content":"true}"}}\n{"message":{"content":""},"done":true,"done_reason":"stop"}\n'));
    expect(await ask()).toEqual({ ok: true });
    expect(sent()).toMatchObject({ url: 'http://localhost:11434/api/chat', body: { format: { type: 'object' }, options: { num_ctx: 11_000 } } });
  });
});

describe('failures', () => {
  beforeEach(() => { Object.assign(config, { aiProvider: 'groq', groqApiKey: 'SECRETKEY' }); });
  it.each([[401, /rejected the API key/], [402, /credit/], [403, /does not allow/], [404, /configured model/], [413, /too large/]])('explains status %i without leaking details', async (status, message) => {
    fetchMock.mockImplementation(async () => reply({ error: { message: 'internal SECRETKEY' } }, status));
    const err = await ask().then(() => null, (e: Error) => e);
    expect(err!.message).toMatch(message);
    expect(err!.message).not.toMatch(/SECRETKEY|internal/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('waits as told after a 429, then succeeds', async () => {
    vi.useFakeTimers();
    fetchMock.mockResolvedValueOnce(reply({}, 429, { 'retry-after': '20' })).mockResolvedValueOnce(reply(chat('{"ok":true}')));
    const result = ask();
    await vi.advanceTimersByTimeAsync(19_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(await result).toEqual({ ok: true });
  });
  it('gives up at once when the wait means a daily limit', async () => {
    fetchMock.mockResolvedValue(reply({}, 429, { 'retry-after': '3600' }));
    await expect(ask()).rejects.toThrow(/usage limit/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('gemini: moves on from a busy model, and remembers it', async () => {
    vi.useFakeTimers();
    Object.assign(config, { aiProvider: 'gemini', geminiApiKey: 'KEY', geminiModel: 'busy-1', geminiFallbackModels: ['ready-1'] });
    fetchMock.mockImplementation(async (url) => (String(url).includes('busy') ? reply({}, 503) : reply({ candidates: [{ finishReason: 'STOP', content: { parts: [{ text: '{"ok":true}' }] } }] })));
    const onModel = vi.fn();
    const run = async () => { const p = askAi({ tier: 'deep', effort: 'low', maxTokens: 10, system: 'S', prompt: 'P', schema, onModel }); await vi.advanceTimersByTimeAsync(10_000); return p; };
    expect(await run()).toEqual({ ok: true });
    expect(onModel).toHaveBeenCalledExactlyOnceWith('ready-1');
    fetchMock.mockClear();
    await run();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('gemini: moves on from a model that hangs, a retired one and an empty quota', async () => {
    vi.useFakeTimers();
    Object.assign(config, { aiProvider: 'gemini', geminiApiKey: 'KEY', geminiModel: 'hangs-2', geminiFallbackModels: ['gone-2', 'quota-2', 'ready-2'] });
    vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => AbortSignal.abort(new DOMException('late', 'TimeoutError')));
    fetchMock.mockImplementation(async (url, init) => {
      if (String(url).includes('hangs')) throw init!.signal!.reason;
      if (String(url).includes('gone')) return reply({}, 404);
      if (String(url).includes('quota')) return reply({}, 429, { 'retry-after': '40' });
      return reply({ candidates: [{ finishReason: 'STOP', content: { parts: [{ text: '{"ok":true}' }] } }] });
    });
    expect(await ask()).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(4);
    vi.restoreAllMocks();
  });
  it('gemini: does not try other models with a rejected key', async () => {
    Object.assign(config, { aiProvider: 'gemini', geminiApiKey: 'KEY', geminiModel: 'a-3', geminiFallbackModels: ['b-3'] });
    fetchMock.mockImplementation(async () => reply({}, 401));
    await expect(ask()).rejects.toThrow(/rejected the API key/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('stops waiting when the scan is cancelled', async () => {
    fetchMock.mockResolvedValue(reply({}, 429, { 'retry-after': '30' }));
    const abort = new AbortController();
    const result = ask(abort.signal);
    setTimeout(() => abort.abort(), 20);
    await expect(result).rejects.toMatchObject({ name: 'AbortError' });
  });
  it('reports cut-off, malformed and unreachable', async () => {
    fetchMock.mockResolvedValueOnce(reply(chat('{"ok":', 'length')));
    await expect(ask()).rejects.toThrow(/cut off/);
    fetchMock.mockResolvedValueOnce(reply(chat('{"ok":"yes"}')));
    await expect(ask()).rejects.toThrow(/format/);
    config.aiProvider = 'ollama';
    fetchMock.mockRejectedValue(new TypeError('fetch failed'));
    await expect(ask()).rejects.toThrow(/ollama serve/);
    config.aiProvider = 'gemini';
    config.geminiApiKey = 'x';
    fetchMock.mockReset().mockResolvedValue(reply({ error: { details: [{ reason: 'API_KEY_INVALID' }] } }, 400));
    await expect(ask()).rejects.toThrow(/rejected the API key/);
  });
  it('parses replies wrapped in reasoning or prose', () => {
    expect(parseReply('<think>{x}</think>Here: {"ok":false} done', schema)).toEqual({ ok: false });
    expect(() => parseReply('no json', schema)).toThrow(/JSON/);
  });
});
