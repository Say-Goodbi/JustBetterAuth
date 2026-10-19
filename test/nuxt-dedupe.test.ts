import { describe, expect, it } from 'vitest'
import { dedupeFor } from '../src/nuxt/runtime/app/dedupe'

const deferred = <T>() => {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((res, rej) => ((resolve = res), (reject = rej)))
  return { promise, resolve, reject }
}

describe('dedupeFor', () => {
  it('shares one run between concurrent callers of the same owner', async () => {
    const owner = {}
    let runs = 0
    const gate = deferred<string>()
    const run = () => (runs++, gate.promise)
    const [a, b] = [dedupeFor(owner, run), dedupeFor(owner, run)]
    gate.resolve('one')
    expect(await Promise.all([a, b])).toEqual(['one', 'one'])
    expect(runs).toBe(1)
  })

  it('never hands one owner the result (or the failure) of another: two requests, two sessions', async () => {
    const visitorA = {}
    const visitorB = {}
    const gateA = deferred<string>()
    const gateB = deferred<string>()
    const a = dedupeFor(visitorA, () => gateA.promise)
    const b = dedupeFor(visitorB, () => gateB.promise)
    gateB.resolve('anonymous')
    expect(await b).toBe('anonymous')
    gateA.reject(new Error('A failed'))
    await expect(a).rejects.toThrow('A failed')
  })

  it('runs again once the previous run is over, whether it succeeded or failed', async () => {
    const owner = {}
    let runs = 0
    await dedupeFor(owner, async () => ++runs)
    await dedupeFor(owner, async () => {
      runs++
      throw new Error('x')
    }).catch(() => undefined)
    await dedupeFor(owner, async () => ++runs)
    expect(runs).toBe(3)
  })
})
