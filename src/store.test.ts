import { describe, expect, it } from 'vitest'
import { MemoryCredentialStore } from './store'
import type { AgentCredential } from './types'

const sample: AgentCredential = {
  baseUrl: 'https://auth.skhema.com/api/auth',
  issuer: 'https://auth.skhema.com/api/auth',
  hostId: 'host-1',
  agentId: 'agent-1',
  mode: 'autonomous',
  hostThumbprint: 'tp',
  hostPrivateJwk: { kty: 'OKP', crv: 'Ed25519', d: 'd', x: 'x' },
  agentPrivateJwk: { kty: 'OKP', crv: 'Ed25519', d: 'd', x: 'x' },
  createdAt: '2026-06-26T00:00:00.000Z',
}

describe('MemoryCredentialStore', () => {
  it('roundtrips a credential and clears it', async () => {
    const store = new MemoryCredentialStore()
    expect(await store.load()).toBeNull()

    await store.save(sample)
    expect(await store.load()).toEqual(sample)

    await store.clear()
    expect(await store.load()).toBeNull()
  })
})
