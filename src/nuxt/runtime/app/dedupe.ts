/**
 * Lets concurrent callers that belong to the SAME owner (one Nuxt app, i.e. one request on the
 * server or one browser tab) share a single in-flight promise. The owner is the key on purpose:
 * module scope is shared by every request of a server process, so a plain module variable would
 * hand one visitor's promise (and their session) to another.
 */
const inflight = new WeakMap<object, Promise<unknown>>()

export function dedupeFor<T>(owner: object, run: () => Promise<T>): Promise<T> {
  const running = inflight.get(owner) as Promise<T> | undefined
  if (running) return running
  const promise = run().finally(() => inflight.delete(owner))
  inflight.set(owner, promise)
  return promise
}
