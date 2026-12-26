import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { z } from 'zod';

/** Runs the real SDK against a local server that speaks the streaming protocol. */
let server: http.Server;
let seen: { headers: http.IncomingHttpHeaders; body: Record<string, any> }[] = [];
let reply: { status?: number; text?: string; stop?: string } = {};
let askClaude: typeof import('../src/services/anthropicClient.js').askClaude;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => { raw += d; }).on('end', () => {
      seen.push({ headers: req.headers, body: JSON.parse(raw) });
      if (reply.status) {
        res.writeHead(reply.status, { 'content-type': 'application/json', 'x-should-retry': 'false' });
        res.end(JSON.stringify({ type: 'error', error: { type: 'x', message: 'internal detail' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const send = (type: string, data: object) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
      send('message_start', { message: { id: 'm', type: 'message', role: 'assistant', model: 'x', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } } });
      send('content_block_start', { index: 0, content_block: { type: 'text', text: '' } });
      send('content_block_delta', { index: 0, delta: { type: 'text_delta', text: reply.text ?? '' } });
      send('content_block_stop', { index: 0 });
      send('message_delta', { delta: { stop_reason: reply.stop ?? 'end_turn', stop_sequence: null }, usage: { output_tokens: 5 } });
      send('message_stop', {});
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const { config } = await import('../src/config.js');
  config.anthropicApiKey = 'test-key';
  ({ askClaude } = await import('../src/services/anthropicClient.js'));
});
afterAll(() => { server.close(); delete process.env.ANTHROPIC_BASE_URL; });
beforeEach(() => { seen = []; reply = {}; });

const ask = (tier: 'fast' | 'deep') => askClaude({ tier, effort: 'low', maxTokens: 1000, system: 's', prompt: 'p', schema: z.object({ ok: z.boolean() }) });

it('sends Sonnet for deep work and Haiku for fast work', async () => {
  reply = { text: '{"ok":true}' };
  expect(await ask('deep')).toEqual({ ok: true });
  expect(await ask('fast')).toEqual({ ok: true });
  expect(seen[0]!.body).toMatchObject({ model: 'claude-sonnet-5-6', stream: true, fallbacks: 'default', output_config: { effort: 'low', format: { type: 'json_schema' } } });
  expect(seen[0]!.headers['anthropic-beta']).toContain('server-side-fallback-2026-07-01');
  expect(seen[1]!.body.model).toBe('claude-haiku-5-5');
  expect(seen[1]!.body).not.toHaveProperty('fallbacks');
});

it.each([
  [{ stop: 'refusal' }, /declined/], [{ stop: 'max_tokens', text: '{"ok":' }, /cut off/], [{ stop: 'schema_enforcement_failed', text: 'x' }, /schema_enforcement_failed/],
  [{ text: '{"ok":"no"}' }, /format/], [{ text: 'nope' }, /JSON|format/], [{ status: 401 }, /key was rejected/], [{ status: 404 }, /model was not found/], [{ status: 429 }, /rate limit/], [{ status: 400 }, /returned an error \(400\)/],
])('turns %j into a safe message', async (r, message) => {
  reply = r;
  const err = await ask('deep').then(() => null, (e: Error) => e);
  expect(err?.constructor.name).toBe('AiError');
  expect(err!.message).toMatch(message);
  expect(err!.message).not.toContain('internal detail');
});
