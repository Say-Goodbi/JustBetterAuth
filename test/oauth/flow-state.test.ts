import { describe, expect, it } from 'vitest'
import { createMemoryKv } from '../../src/adapters/memory'
import { AuthError } from '../../src/core/errors'
import { consumeFlow, createFlow, FLOW_TTL_MS, type NewFlow } from '../../src/oauth/flow-state'
import { createFakeClock } from '../../src/testing'

const flow: NewFlow = {
  provider: 'mock',
  verifier: 'v'.repeat(43),
  nonce: 'n'.repeat(43),
  intent: 'login',
  scopes: ['openid'],
  returnTo: '/dashboard',
}

const setup = () => {
  const clock = createFakeClock()
  return { clock, kv: createMemoryKv({ now: clock.now }) }
}

const expectInvalid = async (promise: Promise<unknown>) => {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  )
  expect(error).toBeInstanceOf(AuthError)
  expect((error as AuthError).code).toBe('OAUTH_STATE_INVALID')
}

describe('OAuth flow state', () => {
  it('round-trips a flow once, bound to the browser that started it', async () => {
    const { kv, clock } = setup()
    const { state, bindingToken } = await createFlow(kv, flow, clock.now())
    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(bindingToken).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(await consumeFlow(kv, state, bindingToken)).toMatchObject({
      ...flow,
      createdAt: clock.now().getTime(),
    })
  })

  it('stores a hash of the browser secret, never the secret itself', async () => {
    const { kv, clock } = setup()
    const { state, bindingToken } = await createFlow(kv, flow, clock.now())
    const raw = (await kv.get(`flow:${state}`))!
    expect(raw).not.toContain(bindingToken)
    expect(JSON.parse(raw).binding).toMatch(/^[0-9a-f]{64}$/)
  })

  it('works once: a second use of the same state fails even with the right cookie', async () => {
    const { kv, clock } = setup()
    const { state, bindingToken } = await createFlow(kv, flow, clock.now())
    await consumeFlow(kv, state, bindingToken)
    await expectInvalid(consumeFlow(kv, state, bindingToken))
  })

  it('refuses a missing or different browser secret, and the attempt still burns the state', async () => {
    const { kv, clock } = setup()
    const first = await createFlow(kv, flow, clock.now())
    await expectInvalid(consumeFlow(kv, first.state, null))
    await expectInvalid(consumeFlow(kv, first.state, first.bindingToken)) // burned by the attempt above
    const second = await createFlow(kv, flow, clock.now())
    await expectInvalid(consumeFlow(kv, second.state, 'someone-elses-cookie'))
  })

  it('expires after ten minutes', async () => {
    const { kv, clock } = setup()
    const { state, bindingToken } = await createFlow(kv, flow, clock.now())
    clock.advance(FLOW_TTL_MS + 1000)
    await expectInvalid(consumeFlow(kv, state, bindingToken))
  })

  it('refuses unknown, empty, oversized and oddly shaped states without touching the store', async () => {
    const { kv } = setup()
    for (const state of [
      null,
      '',
      'short',
      'x'.repeat(200),
      'a b c d e f g h i j k l m n',
      '../../etc/passwd-aaaaaaaa',
      'unknown'.padEnd(43, 'a'),
    ]) {
      await expectInvalid(consumeFlow(kv, state, 'cookie'))
    }
  })

  it('treats a corrupted record as invalid', async () => {
    const { kv } = setup()
    const state = 'a'.repeat(43)
    await kv.set(`flow:${state}`, '{not json', 60_000)
    await expectInvalid(consumeFlow(kv, state, 'cookie'))
    await kv.set(`flow:${state}`, JSON.stringify({ provider: 'x' }), 60_000)
    await expectInvalid(consumeFlow(kv, state, 'cookie'))
  })
})
