import { describe, expect, it } from 'vitest'
import { AgentClient } from './client'
import { MemoryCredentialStore } from './store'

type Route = (body: Record<string, unknown> | undefined) => {
  status?: number
  json: unknown
}

/** Minimal path-suffix-matched fetch mock. */
function mockFetch(routes: Record<string, Route>): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString()
    const { pathname } = new URL(url)
    const key = Object.keys(routes).find((r) => pathname.endsWith(r))
    if (!key) return new Response('not found', { status: 404 })
    const body = init?.body ? JSON.parse(init.body as string) : undefined
    const { status = 200, json } = routes[key](body)
    return new Response(JSON.stringify(json), {
      status,
      headers: { 'content-type': 'application/json' },
    })
  }) as typeof fetch
}

const BASE = 'https://auth.test/api/auth'

describe('AgentClient.enroll (register strategy)', () => {
  it('discovers, enrolls the host, registers the agent, and persists a credential', async () => {
    const store = new MemoryCredentialStore()
    const fetchImpl = mockFetch({
      '/agent-configuration': () => ({
        json: {
          provider_name: 'Skhema',
          issuer: BASE,
          modes: ['autonomous'],
          algorithms: ['EdDSA'],
        },
      }),
      '/host/enroll': (b) => ({
        json: {
          hostId: 'host-1',
          name: (b?.name as string) ?? null,
          default_capabilities: ['element.read'],
          status: 'active',
        },
      }),
      '/agent/register': () => ({
        json: { agent_id: 'agent-1', host_id: 'host-1', status: 'active' },
      }),
      '/agent/session': () => ({
        json: {
          agent: {
            id: 'agent-1',
            name: 'A',
            mode: 'autonomous',
            hostId: 'host-1',
            capabilityGrants: [],
          },
          host: { id: 'host-1', userId: null },
        },
      }),
    })

    const client = new AgentClient({ baseUrl: BASE, store, fetchImpl })
    const cred = await client.enroll('enroll-token', {
      name: 'My Agent',
      mode: 'autonomous',
    })

    expect(cred.agentId).toBe('agent-1')
    expect(cred.hostId).toBe('host-1')
    expect(cred.agentPrivateJwk.d).toBeTruthy()
    expect(await store.load()).toEqual(cred)

    // Session signs an agent+jwt off the stored credential.
    const session = await client.session()
    expect(session.agent.id).toBe('agent-1')
  })

  it('rotate generates a new agent key, calls rotate-key, and persists it', async () => {
    const store = new MemoryCredentialStore()
    let rotateBody: Record<string, unknown> | undefined
    const fetchImpl = mockFetch({
      '/agent-configuration': () => ({
        json: { provider_name: 'Skhema', issuer: BASE, modes: ['autonomous'], algorithms: ['EdDSA'] },
      }),
      '/host/enroll': () => ({
        json: { hostId: 'host-1', name: null, default_capabilities: ['element.read'], status: 'active' },
      }),
      '/agent/register': () => ({
        json: { agent_id: 'agent-1', host_id: 'host-1', status: 'active' },
      }),
      '/agent/rotate-key': (b) => {
        rotateBody = b
        return { json: { agent_id: 'agent-1', status: 'active' } }
      },
    })
    const client = new AgentClient({ baseUrl: BASE, store, fetchImpl })
    const before = await client.enroll('tok')
    const after = await client.rotate()

    // New private key persisted; identity unchanged.
    expect(after.agentId).toBe('agent-1')
    expect(after.hostId).toBe('host-1')
    expect(after.agentPrivateJwk.d).toBeTruthy()
    expect(after.agentPrivateJwk).not.toEqual(before.agentPrivateJwk)
    expect(await store.load()).toEqual(after)
    // rotate-key was called with the new public key for the right agent.
    expect(rotateBody?.agent_id).toBe('agent-1')
    expect((rotateBody?.public_key as Record<string, unknown>)?.kty).toBe('OKP')
  })

  it('surfaces a typed error when the enrollment token is rejected', async () => {
    const fetchImpl = mockFetch({
      '/agent-configuration': () => ({
        json: { provider_name: 'Skhema', issuer: BASE, modes: ['autonomous'], algorithms: ['EdDSA'] },
      }),
      '/host/enroll': () => ({
        status: 410,
        json: { code: 'enrollment_token_expired', message: 'Enrollment token has expired' },
      }),
    })
    const client = new AgentClient({ baseUrl: BASE, fetchImpl })
    await expect(client.enroll('stale')).rejects.toMatchObject({
      code: 'enrollment_token_expired',
      status: 410,
    })
  })
})
