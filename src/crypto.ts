/**
 * Cryptographic primitives for the Agent Auth Protocol.
 *
 * All signing is Ed25519 (EdDSA). Keys are generated locally; only PUBLIC keys
 * are ever sent to the server. Runs anywhere `jose` + WebCrypto run (Node 20+,
 * Deno, modern browsers).
 */

import * as jose from 'jose'
import type { JWK, Keypair } from './types'

const ALG = 'EdDSA'
const CRV = 'Ed25519'

/** Short-lived per the protocol; tokens SHOULD expire within 60 seconds. */
const JWT_TTL = '60s'

function randomId(): string {
  // Available in Node 20+, Deno, and browsers.
  return globalThis.crypto.randomUUID()
}

/** Generate an extractable Ed25519 keypair as JWKs plus its SHA-256 thumbprint. */
export async function generateKeypair(): Promise<Keypair> {
  const { publicKey, privateKey } = await jose.generateKeyPair(ALG, {
    crv: CRV,
    extractable: true,
  })
  const publicJwk = await jose.exportJWK(publicKey)
  const privateJwk = await jose.exportJWK(privateKey)
  const thumbprint = await jose.calculateJwkThumbprint(publicJwk, 'sha256')
  return { publicJwk, privateJwk, thumbprint }
}

async function importPrivate(jwk: JWK) {
  return jose.importJWK(jwk, ALG)
}

/** SHA-256 of a string, base64url without padding. */
export async function sha256Base64Url(value: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(value)
  )
  return jose.base64url.encode(new Uint8Array(digest))
}

/**
 * Sign a `host-key-proof+jwt`, which shows that whoever redeems `credential`
 * (the enrollment token) holds the private half of the key it is redeemed for.
 * `audience` is the server issuer. A proof is valid for 60 seconds, so compute
 * it for each attempt. It is not unique: the same inputs within the same second
 * give the same proof.
 */
export async function signKeyProof(params: {
  privateJwk: JWK
  audience: string
  credential: string
}): Promise<string> {
  const key = await importPrivate(params.privateJwk)
  const iat = Math.floor(Date.now() / 1000)
  return new jose.SignJWT({
    aud: params.audience,
    iat,
    exp: iat + 60,
    ath: await sha256Base64Url(params.credential),
  })
    .setProtectedHeader({ alg: ALG, typ: 'host-key-proof+jwt' })
    .sign(key)
}

/**
 * The public half of an Ed25519 JWK. Only the members that define the key are
 * kept, in a fixed order: the server refuses others, and compares keys as text.
 */
export function publicJwkFromPrivate({ kty, crv, x }: JWK): JWK {
  return { kty, crv, x }
}

/**
 * Sign a `host+jwt` — the credential a host presents to register or rotate an
 * agent. `iss` is the host key's JWK thumbprint, `aud` is the server issuer.
 * `payload` typically carries `host_public_key` and `agent_public_key` (JWKs), of
 * which only the public members are used.
 */
export async function signHostJwt(params: {
  hostPrivateJwk: JWK
  issuerThumbprint: string
  audience: string
  payload?: Record<string, unknown>
}): Promise<string> {
  const key = await importPrivate(params.hostPrivateJwk)
  const payload = { ...params.payload }
  for (const name of ['host_public_key', 'agent_public_key']) {
    if (payload[name])
      payload[name] = publicJwkFromPrivate(payload[name] as JWK)
  }
  return new jose.SignJWT(payload)
    .setProtectedHeader({ alg: ALG, typ: 'host+jwt' })
    .setIssuer(params.issuerThumbprint)
    .setAudience(params.audience)
    .setIssuedAt()
    .setExpirationTime(JWT_TTL)
    .setJti(randomId())
    .sign(key)
}

/**
 * Sign an `agent+jwt` — the proof-of-possession token presented on every request.
 * `sub` is the agent id, `iss` is the host id (the UUID returned at
 * registration, NOT the thumbprint), `aud` is the server issuer.
 */
export async function signAgentJwt(params: {
  agentPrivateJwk: JWK
  agentId: string
  hostId: string
  audience: string
}): Promise<string> {
  const key = await importPrivate(params.agentPrivateJwk)
  return new jose.SignJWT({})
    .setProtectedHeader({ alg: ALG, typ: 'agent+jwt' })
    .setSubject(params.agentId)
    .setIssuer(params.hostId)
    .setAudience(params.audience)
    .setIssuedAt()
    .setExpirationTime(JWT_TTL)
    .setJti(randomId())
    .sign(key)
}
