/**
 * Thin, typed wrappers over the Agent Auth Protocol HTTP endpoints
 * (`@better-auth/agent-auth`). All calls are plain `fetch`, so the SDK stays
 * isomorphic and the implementation can be injected for testing.
 */

import { AgentAuthError } from './errors'
import type { AgentSession, DiscoveryConfig, JWK } from './types'

export type FetchLike = typeof fetch

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/$/, '')}${path}`
}

async function readJson(res: Response): Promise<unknown> {
  return res.json().catch(() => ({}))
}

/** `GET /agent-configuration` — issuer, modes, algorithms. */
export async function discover(
  baseUrl: string,
  fetchImpl: FetchLike = fetch
): Promise<DiscoveryConfig> {
  const res = await fetchImpl(joinUrl(baseUrl, '/agent-configuration'))
  if (!res.ok) {
    throw new AgentAuthError('discovery_failed', `Discovery failed: ${res.status}`, res.status)
  }
  return (await res.json()) as DiscoveryConfig
}

/**
 * `POST /host/enroll` — redeem a one-time enrollment token, binding the host's
 * PUBLIC key to the admin-pre-registered (pending_enrollment) host.
 */
export async function enrollHost(params: {
  baseUrl: string
  token: string
  hostPublicJwk: JWK
  name?: string
  fetchImpl?: FetchLike
}): Promise<{
  hostId: string
  name: string | null
  default_capabilities: string[]
  status: string
}> {
  const { baseUrl, token, hostPublicJwk, name, fetchImpl = fetch } = params
  const res = await fetchImpl(joinUrl(baseUrl, '/host/enroll'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, public_key: hostPublicJwk, name }),
  })
  const data = await readJson(res)
  if (!res.ok) throw AgentAuthError.fromResponse(res.status, data)
  return data as {
    hostId: string
    name: string | null
    default_capabilities: string[]
    status: string
  }
}

/**
 * `POST /agent/register` — register a fresh agent under a host, authenticated by
 * a `host+jwt` that carries the agent's PUBLIC key. Returns the agent id and,
 * when approval is required, a device-authorization challenge.
 */
export async function registerAgent(params: {
  baseUrl: string
  hostJwt: string
  name: string
  capabilities: string[]
  mode: string
  fetchImpl?: FetchLike
}): Promise<{
  agent_id: string
  host_id: string
  status: string
  approval?: Record<string, unknown>
}> {
  const { baseUrl, hostJwt, name, capabilities, mode, fetchImpl = fetch } = params
  const res = await fetchImpl(joinUrl(baseUrl, '/agent/register'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${hostJwt}`,
    },
    body: JSON.stringify({ name, capabilities, mode }),
  })
  const data = await readJson(res)
  if (!res.ok) throw AgentAuthError.fromResponse(res.status, data)
  return data as {
    agent_id: string
    host_id: string
    status: string
    approval?: Record<string, unknown>
  }
}

/**
 * `POST /agent/claim` — claim a pre-existing (admin-created) agent identity,
 * authenticated by a `host+jwt`.
 *
 * @remarks The exact key-binding semantics of claim (vs {@link registerAgent})
 * are the open P3 decision for the host-centric pre-create flow and must be
 * confirmed against a live server before the SDK defaults to it.
 */
export async function claimAgent(params: {
  baseUrl: string
  hostJwt: string
  agentId: string
  bindingMessage?: string
  fetchImpl?: FetchLike
}): Promise<{
  agent_id: string
  host_id: string
  status: string
  approval?: Record<string, unknown>
}> {
  const { baseUrl, hostJwt, agentId, bindingMessage, fetchImpl = fetch } = params
  const res = await fetchImpl(joinUrl(baseUrl, '/agent/claim'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${hostJwt}`,
    },
    body: JSON.stringify({ agent_id: agentId, binding_message: bindingMessage }),
  })
  const data = await readJson(res)
  if (!res.ok) throw AgentAuthError.fromResponse(res.status, data)
  return data as {
    agent_id: string
    host_id: string
    status: string
    approval?: Record<string, unknown>
  }
}

/**
 * `POST /agent/rotate-key` — bind a new agent public key, authenticated by a
 * `host+jwt`. The old key stops working immediately. Returns the agent's status.
 */
export async function rotateAgentKey(params: {
  baseUrl: string
  hostJwt: string
  agentId: string
  newAgentPublicJwk: JWK
  fetchImpl?: FetchLike
}): Promise<{ agent_id: string; status: string }> {
  const { baseUrl, hostJwt, agentId, newAgentPublicJwk, fetchImpl = fetch } =
    params
  const res = await fetchImpl(joinUrl(baseUrl, '/agent/rotate-key'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${hostJwt}`,
    },
    body: JSON.stringify({ agent_id: agentId, public_key: newAgentPublicJwk }),
  })
  const data = await readJson(res)
  if (!res.ok) throw AgentAuthError.fromResponse(res.status, data)
  return data as { agent_id: string; status: string }
}

/** `GET /agent/session` — verify an `agent+jwt` and return the agent session. */
export async function getAgentSession(params: {
  baseUrl: string
  agentJwt: string
  fetchImpl?: FetchLike
}): Promise<AgentSession> {
  const { baseUrl, agentJwt, fetchImpl = fetch } = params
  const res = await fetchImpl(joinUrl(baseUrl, '/agent/session'), {
    headers: { Authorization: `Bearer ${agentJwt}` },
  })
  const data = await readJson(res)
  if (!res.ok) throw AgentAuthError.fromResponse(res.status, data)
  return data as AgentSession
}
