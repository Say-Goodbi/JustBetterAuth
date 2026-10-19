import { AuthError, ConfigError } from '../core/errors'
import { base64ToBytes, concatBytes, fromUtf8, utf8 } from '../crypto/encoding'
import { randomBytes } from '../crypto/random'
import { asBuffer } from '../crypto/subtle'

// Layout of every sealed value: iv(12) | tag(16) | ciphertext.
// AES-256-GCM through Web Crypto, which appends the tag to the ciphertext, so we reorder.
const IV_BYTES = 12
const TAG_BYTES = 16
const KEY_BYTES = 32

type AesKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>

export interface VaultConfig {
  /** Versioned keys: `{ "1": "<base64 of 32 random bytes>" }`. */
  keys: Record<string, string>
  /** Version used for new writes. Must exist in `keys`. */
  activeKeyVersion: number
}

export interface SealInput {
  /** Primary key of the row the value belongs to, generated before insert. */
  rowId: string
  /** Column name (`access`, `refresh`, `totp`, `secret`...). */
  column: string
  plaintext: string
}

export interface OpenInput {
  rowId: string
  column: string
  ciphertext: Uint8Array
  keyVersion: number
}

export interface Sealer {
  readonly activeKeyVersion: number
  seal(input: SealInput): Promise<{ ciphertext: Uint8Array; keyVersion: number }>
  open(input: OpenInput): Promise<string>
  /** True when a row sealed with `keyVersion` should be re-encrypted with the active key. */
  needsReencrypt(keyVersion: number): boolean
}

function parseKeys(config: VaultConfig): Map<number, Uint8Array> {
  const keys = new Map<number, Uint8Array>()
  for (const [rawVersion, encoded] of Object.entries(config.keys)) {
    const version = Number(rawVersion)
    if (!Number.isInteger(version) || version < 1 || version > 32767) {
      throw new ConfigError(`vault key version "${rawVersion}" must be an integer from 1 to 32767`)
    }
    let bytes: Uint8Array
    try {
      bytes = base64ToBytes(encoded)
    } catch {
      throw new ConfigError(`vault key ${version} is not valid base64`)
    }
    if (bytes.length !== KEY_BYTES) {
      throw new ConfigError(`vault key ${version} must be exactly ${KEY_BYTES} bytes`)
    }
    keys.set(version, bytes)
  }
  if (keys.size === 0) throw new ConfigError('vault needs at least one key')
  if (!keys.has(config.activeKeyVersion)) {
    throw new ConfigError(`vault activeKeyVersion ${config.activeKeyVersion} is not in keys`)
  }
  return keys
}

// AAD binds a ciphertext to its row and column. A separator inside either part
// would make two different pairs produce the same AAD, so forbid it.
function aad(rowId: string, column: string): Uint8Array {
  if (!rowId || !column || rowId.includes(':') || column.includes(':')) {
    throw new TypeError('rowId and column must be non-empty and must not contain ":"')
  }
  return utf8(`${rowId}:${column}`)
}

export function createSealer(config: VaultConfig): Sealer {
  const rawKeys = parseKeys(config)
  const cryptoKeys = new Map<number, Promise<AesKey>>()

  const keyFor = (version: number): Promise<AesKey> | undefined => {
    const raw = rawKeys.get(version)
    if (!raw) return undefined
    let key = cryptoKeys.get(version)
    if (!key) {
      key = crypto.subtle.importKey('raw', asBuffer(raw), 'AES-GCM', false, ['encrypt', 'decrypt'])
      cryptoKeys.set(version, key)
    }
    return key
  }

  return {
    activeKeyVersion: config.activeKeyVersion,

    needsReencrypt: (keyVersion) => keyVersion !== config.activeKeyVersion,

    async seal({ rowId, column, plaintext }) {
      const key = (await keyFor(config.activeKeyVersion))!
      const iv = randomBytes(IV_BYTES)
      const sealed = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: asBuffer(iv),
            additionalData: asBuffer(aad(rowId, column)),
            tagLength: 128,
          },
          key,
          asBuffer(plaintext),
        ),
      )
      const body = sealed.subarray(0, sealed.length - TAG_BYTES)
      const tag = sealed.subarray(sealed.length - TAG_BYTES)
      return { ciphertext: concatBytes(iv, tag, body), keyVersion: config.activeKeyVersion }
    },

    async open({ rowId, column, ciphertext, keyVersion }) {
      const keyPromise = keyFor(keyVersion)
      if (!keyPromise || ciphertext.length < IV_BYTES + TAG_BYTES)
        throw new AuthError('DECRYPT_FAILED')
      const iv = ciphertext.subarray(0, IV_BYTES)
      const tag = ciphertext.subarray(IV_BYTES, IV_BYTES + TAG_BYTES)
      const body = ciphertext.subarray(IV_BYTES + TAG_BYTES)
      try {
        const plain = await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: asBuffer(iv),
            additionalData: asBuffer(aad(rowId, column)),
            tagLength: 128,
          },
          await keyPromise,
          asBuffer(concatBytes(body, tag)),
        )
        return fromUtf8(new Uint8Array(plain))
      } catch (error) {
        if (error instanceof TypeError) throw error // programmer error from aad(), not a bad ciphertext
        throw new AuthError('DECRYPT_FAILED')
      }
    },
  }
}
