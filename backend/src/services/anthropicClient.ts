import Anthropic from '@anthropic-ai/sdk';
import { betaZodOutputFormat } from '@anthropic-ai/sdk/helpers/beta/zod';
import type { z } from 'zod';
import { config } from '../config.js';
import { AiError, type AskOptions } from './aiProvider.js';

let client: Anthropic | null = null;
const getClient = (): Anthropic => (client ??= new Anthropic({ apiKey: config.anthropicApiKey, maxRetries: 3, timeout: 10 * 60_000 }));

/** One structured request to Claude. Throws AiError for every expected failure. */
export async function askClaude<T extends z.ZodType>(opts: AskOptions<T>): Promise<z.infer<T>> {
  const deep = opts.tier === 'deep';
  // Send only the schema. The helper's own parser throws on refusals and cut-off
  // replies before stop_reason can be read, so parsing happens below instead.
  const { type, schema } = betaZodOutputFormat(opts.schema);
  try {
    const message = await getClient().beta.messages.stream({
      model: deep ? config.deepModel : config.fastModel,
      max_tokens: opts.maxTokens,
      // The system prompt repeats across chunks of one scan, so cache it.
      system: [{ type: 'text', text: opts.system, cache_control: { type: 'ephemeral' } }],
      messages: [{ role: 'user', content: opts.prompt }],
      output_config: { effort: opts.effort, format: { type, schema } },
      // Security audits can trip safety classifiers; let the API retry on its default fallback model.
      ...(deep ? { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' as const } : {}),
    }, { signal: opts.signal }).finalMessage();

    if (message.stop_reason === 'refusal') throw new AiError('Claude declined to analyze this content');
    if (message.stop_reason === 'max_tokens') throw new AiError('The response was cut off at the output limit');
    if (message.stop_reason !== 'end_turn') throw new AiError(`No usable response (${message.stop_reason})`);
    const text = message.content.flatMap((b) => (b.type === 'text' ? [b.text] : [])).join('');
    const parsed = opts.schema.safeParse(JSON.parse(text));
    if (!parsed.success) throw new AiError('The response did not match the expected format');
    return parsed.data;
  } catch (err) {
    if (opts.signal?.aborted || err instanceof AiError) throw err;
    if (err instanceof Anthropic.AuthenticationError) throw new AiError('The Anthropic API key was rejected');
    if (err instanceof Anthropic.PermissionDeniedError) throw new AiError('The API key cannot use this model');
    if (err instanceof Anthropic.NotFoundError) throw new AiError('The configured Claude model was not found');
    if (err instanceof Anthropic.RateLimitError) throw new AiError('The Anthropic rate limit was reached');
    if (err instanceof Anthropic.APIConnectionError) throw new AiError('The Anthropic API could not be reached');
    if (err instanceof Anthropic.APIError) {
      console.error('Anthropic API error', err.status, err.requestID);
      throw new AiError(`The Anthropic API returned an error (${err.status ?? 'unknown'})`);
    }
    if (err instanceof SyntaxError) throw new AiError('The response was not valid JSON');
    if (err instanceof Anthropic.AnthropicError) throw new AiError('The response from Claude could not be read');
    throw err;
  }
}
