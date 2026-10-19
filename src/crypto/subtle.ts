import { utf8 } from './encoding'

export type SubtleSource = Parameters<typeof crypto.subtle.digest>[1]

// Web Crypto typings reject views over SharedArrayBuffer; every array we
// create is backed by a plain ArrayBuffer, so the assertion holds.
export function asBuffer(data: Uint8Array | string): SubtleSource {
  return (typeof data === 'string' ? utf8(data) : data) as SubtleSource
}
