import { z } from 'zod';

export const EndpointSchema = z.object({
  method: z.string().max(10), path: z.string().max(500), file: z.string().max(500), line: z.number().int(), authHint: z.boolean(),
  bodyFields: z.array(z.string().max(100)).max(20).optional(),
  responseFields: z.array(z.string().max(100)).max(20).optional(),
  data: z.array(z.string().max(100)).max(20).optional(),
  components: z.array(z.string().max(100)).max(5).optional(),
  module: z.string().max(100).optional(),
});
export const FormSchema = z.object({ file: z.string().max(500), fields: z.array(z.string().max(100)).max(50), module: z.string().max(100).optional() });
export const MAX_ENDPOINTS = 2000;
export const MAX_FORMS = 300;
