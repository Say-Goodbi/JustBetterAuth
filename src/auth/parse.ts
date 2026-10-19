import type { z } from 'zod'
import { AuthError } from '../core/errors'

/** Validates a request body. Details name the failing fields, never echo their values. */
export function parseBody<T extends z.ZodType>(schema: T, body: unknown): z.output<T> {
  const result = schema.safeParse(body)
  if (result.success) return result.data
  throw new AuthError('VALIDATION_ERROR', undefined, {
    issues: result.error.issues.map((issue) => ({
      path: issue.path.join('.'),
      code: issue.code,
    })),
  })
}
