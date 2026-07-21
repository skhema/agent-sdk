/**
 * Cryptographic primitives for the Agent Auth Protocol.
 *
 * All signing is Ed25519 (EdDSA). Keys are generated locally; only PUBLIC keys
 * are ever sent to the server. Runs anywhere `jose` + WebCrypto run (Node 18+,
 * Deno, modern browsers).
 */

import * as jose from 'jose'
import type { JWK, Keypair } from './types'

const ALG = 'EdDSA'
const CRV = 'Ed25519'

/** Short-lived per the protocol; tokens SHOULD expire within 60 seconds. */
const JWT_TTL = '60s'

function randomId(): string {
  // Available in Node 18+, Deno, and browsers.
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

/** Derive the public JWK from an OKP private JWK (drops the private scalar `d`). */
export function publicJwkFromPrivate(priv: JWK): JWK {
  const { d: _d, ...pub } = priv as JWK & { d?: string }
  return pub
}

/**
 * Sign a `host+jwt` — the credential a host presents to register or rotate an
 * agent. `iss` is the host key's JWK thumbprint, `aud` is the server issuer.
 * `payload` typically carries `host_public_key` and `agent_public_key` (JWKs).
 */
export async function signHostJwt(params: {
  hostPrivateJwk: JWK
  issuerThumbprint: string
  audience: string
  payload?: Record<string, unknown>
}): Promise<string> {
  const key = await importPrivate(params.hostPrivateJwk)
  return new jose.SignJWT(params.payload ?? {})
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
