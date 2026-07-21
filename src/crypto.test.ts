import * as jose from 'jose'
import { describe, expect, it } from 'vitest'
import { generateKeypair, signAgentJwt, signHostJwt } from './crypto'

const AUD = 'https://auth.skhema.com/api/auth'

describe('generateKeypair', () => {
  it('produces an Ed25519 OKP JWK pair with a thumbprint', async () => {
    const kp = await generateKeypair()
    expect(kp.publicJwk.kty).toBe('OKP')
    expect(kp.publicJwk.crv).toBe('Ed25519')
    expect(kp.privateJwk.d).toBeTruthy() // private component present
    expect(kp.publicJwk.d).toBeUndefined() // public JWK has no private component
    expect(kp.thumbprint.length).toBeGreaterThan(20)
  })

  it('generates a distinct keypair each call', async () => {
    const a = await generateKeypair()
    const b = await generateKeypair()
    expect(a.thumbprint).not.toBe(b.thumbprint)
  })
})

describe('signAgentJwt', () => {
  it('signs a verifiable agent+jwt with the expected claims and TTL', async () => {
    const kp = await generateKeypair()
    const jwt = await signAgentJwt({
      agentPrivateJwk: kp.privateJwk,
      agentId: 'agent-123',
      hostId: 'host-456',
      audience: AUD,
    })

    const header = jose.decodeProtectedHeader(jwt)
    expect(header.typ).toBe('agent+jwt')
    expect(header.alg).toBe('EdDSA')

    const pub = await jose.importJWK(kp.publicJwk, 'EdDSA')
    const { payload } = await jose.jwtVerify(jwt, pub, { audience: AUD })
    expect(payload.sub).toBe('agent-123')
    expect(payload.iss).toBe('host-456')
    expect(payload.jti).toBeTruthy()
    expect(payload.exp! - payload.iat!).toBeLessThanOrEqual(60)
  })

  it('rejects verification under the wrong key', async () => {
    const signer = await generateKeypair()
    const other = await generateKeypair()
    const jwt = await signAgentJwt({
      agentPrivateJwk: signer.privateJwk,
      agentId: 'a',
      hostId: 'h',
      audience: AUD,
    })
    const wrong = await jose.importJWK(other.publicJwk, 'EdDSA')
    await expect(jose.jwtVerify(jwt, wrong, { audience: AUD })).rejects.toThrow()
  })
})

describe('signHostJwt', () => {
  it('signs a verifiable host+jwt carrying embedded public keys', async () => {
    const host = await generateKeypair()
    const agent = await generateKeypair()
    const jwt = await signHostJwt({
      hostPrivateJwk: host.privateJwk,
      issuerThumbprint: host.thumbprint,
      audience: AUD,
      payload: {
        host_public_key: host.publicJwk,
        agent_public_key: agent.publicJwk,
      },
    })

    const header = jose.decodeProtectedHeader(jwt)
    expect(header.typ).toBe('host+jwt')

    const pub = await jose.importJWK(host.publicJwk, 'EdDSA')
    const { payload } = await jose.jwtVerify(jwt, pub, { audience: AUD })
    expect(payload.iss).toBe(host.thumbprint)
    expect(
      (payload as Record<string, unknown>).agent_public_key
    ).toBeTruthy()
  })
})
