/**
 * Runtime checks for what comes from outside: server responses and stored
 * records. Nothing is saved, replaced or discarded on data that fails them.
 */

import { AgentAuthError } from './errors'
import type { AgentApproval, JWK, StoredCredential } from './types'

export type JsonObject = Record<string, unknown>

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** A nonempty identifier without spaces or control characters. */
export function isId(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{C}]{1,255}$/u.test(value)
}

export function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === 'string')
}

/**
 * Refuse to send credentials in clear text, except to this machine. Only loopback
 * addresses count, because a name could resolve to another machine. They must be
 * written in full: the URL parser also turns `2130706433` and `127.1` into one.
 */
export function assertSecureUrl(url: string): void {
  const parsed = URL.canParse(url) ? new URL(url) : null
  const written = /^http:\/\/([\d.]+|\[::1\])(?=[:/?#]|$)/.exec(url)?.[1]
  const isLoopback =
    written !== undefined &&
    written === parsed?.hostname &&
    (written === '[::1]' || written.startsWith('127.'))
  if (
    (parsed?.protocol === 'https:' || isLoopback) &&
    !parsed?.username &&
    !parsed?.password
  ) {
    return
  }
  throw new AgentAuthError(
    'insecure_url',
    'The server address must use https and must not contain a username or password. Plain http is allowed only for the loopback addresses 127.0.0.0/8 and [::1], written in full.'
  )
}

function isSecureUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false
  try {
    assertSecureUrl(value)
    return true
  } catch {
    return false
  }
}

/** Read an approval challenge, leaving out any part that is unusable. */
export function parseApproval(value: unknown): AgentApproval | undefined {
  if (!isObject(value)) return undefined
  const { verification_uri, verification_uri_complete, user_code } = value
  const seconds = value.expires_in
  const approval: AgentApproval = {}
  if (isSecureUrl(verification_uri)) {
    approval.verificationUri = new URL(verification_uri).href
  }
  if (isSecureUrl(verification_uri_complete)) {
    approval.verificationUriComplete = new URL(verification_uri_complete).href
  }
  if (typeof user_code === 'string' && /^[\w-]{1,32}$/.test(user_code)) {
    approval.userCode = user_code
  }
  if (typeof seconds === 'number' && seconds > 0 && seconds < 1e8) {
    approval.expiresAt = new Date(Date.now() + seconds * 1000).toISOString()
  }
  return approval
}

function isPrivateJwk(value: unknown): value is JWK {
  const isKeyPart = (part: unknown) =>
    typeof part === 'string' && /^[\w-]{43}$/.test(part)
  return (
    isObject(value) &&
    value.kty === 'OKP' &&
    value.crv === 'Ed25519' &&
    isKeyPart(value.x) &&
    isKeyPart(value.d)
  )
}

function isDate(value: unknown): boolean {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

function isApproval(value: unknown): boolean {
  return (
    isObject(value) &&
    [value.verificationUri, value.verificationUriComplete].every(
      (uri) => uri === undefined || isSecureUrl(uri)
    ) &&
    (value.userCode === undefined || isId(value.userCode)) &&
    (value.expiresAt === undefined || isDate(value.expiresAt))
  )
}

function isStoredCredential(value: unknown): value is StoredCredential {
  if (
    !isObject(value) ||
    !isSecureUrl(value.baseUrl) ||
    !isId(value.issuer) ||
    !isId(value.hostThumbprint) ||
    !isPrivateJwk(value.hostPrivateJwk) ||
    !isPrivateJwk(value.agentPrivateJwk) ||
    !isDate(value.createdAt)
  ) {
    return false
  }
  if ('agentId' in value) {
    return (
      isId(value.agentId) &&
      isId(value.hostId) &&
      (value.mode === 'delegated' || value.mode === 'autonomous')
    )
  }
  const { host, agent } = value
  return (
    isId(value.tokenHash) &&
    (host === undefined ||
      (isObject(host) &&
        isId(host.id) &&
        isStringArray(host.defaultCapabilities))) &&
    (agent === undefined ||
      (host !== undefined &&
        isObject(agent) &&
        isId(agent.id) &&
        (agent.approval === undefined || isApproval(agent.approval))))
  )
}

/**
 * Check that a value read from storage is a complete record. For use in a
 * {@link CredentialStore}'s `load()`. Throws if it is not.
 */
export function parseStoredCredential(value: unknown): StoredCredential {
  if (isStoredCredential(value)) return value
  throw new AgentAuthError(
    'credential_invalid',
    'The stored agent credential is damaged or incomplete.'
  )
}
