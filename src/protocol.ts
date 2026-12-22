/**
 * Thin, typed wrappers over the Agent Auth Protocol HTTP endpoints
 * (`@better-auth/agent-auth`). All calls are plain `fetch`, so the SDK stays
 * isomorphic and the implementation can be injected for testing.
 */

import { publicJwkFromPrivate, signKeyProof } from './crypto'
import { AgentAuthError } from './errors'
import type { AgentApproval, AgentSession, DiscoveryConfig, JWK } from './types'
import {
  assertSecureUrl,
  isId,
  isObject,
  isStringArray,
  parseApproval,
  type JsonObject,
} from './validate'

export type FetchLike = typeof fetch

interface Call {
  baseUrl: string
  route: string
  fetchImpl?: FetchLike
  /** Sent as `Authorization: Bearer`. */
  bearer?: string
  /** Sent as JSON with POST. Without it, the request is a GET. */
  body?: JsonObject
  /** Credentials in the body, which an error must not repeat. */
  secrets?: string[]
}

/** The only place that sends a request. Returns the parsed JSON object. */
async function call(params: Call): Promise<JsonObject> {
  const { baseUrl, route, bearer, body, fetchImpl = fetch } = params
  assertSecureUrl(baseUrl)
  const headers: Record<string, string> = {}
  if (body) headers['Content-Type'] = 'application/json'
  if (bearer) headers.Authorization = `Bearer ${bearer}`

  const res = await fetchImpl(`${baseUrl.replace(/\/$/, '')}${route}`, {
    method: body ? 'POST' : 'GET',
    headers,
    body: body && JSON.stringify(body),
    // Following one would hand the body, with its token, to another server.
    redirect: 'manual',
  })
  if (
    res.redirected ||
    res.type === 'opaqueredirect' ||
    (res.status >= 300 && res.status < 400)
  ) {
    throw new AgentAuthError(
      'redirect_refused',
      'The server answered with a redirect, which is not followed because the request carries credentials. Check the server address.',
      res.status
    )
  }
  const data: unknown = await res.json().catch(() => undefined)
  if (!res.ok) {
    const secrets = [...(params.secrets ?? []), ...(bearer ? [bearer] : [])]
    throw AgentAuthError.fromResponse(res.status, data, secrets)
  }
  if (!isObject(data)) throw invalidResponse(route)
  return data
}

function invalidResponse(route: string): AgentAuthError {
  return new AgentAuthError(
    'invalid_response',
    `The server's answer to ${route.split('?')[0]} is incomplete or malformed.`
  )
}

/** `GET /agent-configuration` — issuer, modes, algorithms. */
export async function discover(
  baseUrl: string,
  fetchImpl?: FetchLike
): Promise<DiscoveryConfig> {
  const route = '/agent-configuration'
  const { provider_name, issuer, modes, algorithms } = await call({
    baseUrl,
    route,
    fetchImpl,
  })
  if (
    typeof provider_name !== 'string' ||
    !isId(issuer) ||
    !isStringArray(modes) ||
    !isStringArray(algorithms)
  ) {
    throw invalidResponse(route)
  }
  return { provider_name, issuer, modes, algorithms }
}

/**
 * `POST /host/enroll` — redeem a one-time enrollment token, binding the host's
 * PUBLIC key to the admin-pre-registered (pending_enrollment) host. The private
 * key only signs the `key_proof` sent with it, and never leaves this process.
 */
export async function enrollHost(params: {
  baseUrl: string
  token: string
  hostPrivateJwk: JWK
  /** The server issuer from {@link discover}. */
  audience: string
  name?: string
  fetchImpl?: FetchLike
}): Promise<{ hostId: string; default_capabilities: string[] }> {
  const { baseUrl, token, hostPrivateJwk, audience, name, fetchImpl } = params
  const route = '/host/enroll'
  const keyProof = await signKeyProof({
    privateJwk: hostPrivateJwk,
    audience,
    credential: token,
  })
  const { hostId, default_capabilities, status } = await call({
    baseUrl,
    route,
    fetchImpl,
    body: {
      token,
      public_key: publicJwkFromPrivate(hostPrivateJwk),
      name,
      key_proof: keyProof,
    },
    secrets: [token, keyProof],
  })
  if (
    !isId(hostId) ||
    !isStringArray(default_capabilities) ||
    status !== 'active'
  ) {
    throw invalidResponse(route)
  }
  return { hostId, default_capabilities }
}

/**
 * `POST /agent/register` — register a delegated agent under a host, authenticated by
 * a `host+jwt` that carries the agent's PUBLIC key. With status `pending`, a
 * person has to approve the agent before it can act. Check `host_id`: a server
 * that no longer knows the host may register the agent under a new one.
 */
export async function registerAgent(params: {
  baseUrl: string
  hostJwt: string
  name: string
  capabilities: string[]
  fetchImpl?: FetchLike
}): Promise<{
  agent_id: string
  host_id: string
  status: 'active' | 'pending'
  approval?: AgentApproval
}> {
  const { baseUrl, hostJwt, name, capabilities, fetchImpl } = params
  const route = '/agent/register'
  const { agent_id, host_id, status, approval } = await call({
    baseUrl,
    route,
    fetchImpl,
    bearer: hostJwt,
    body: { name, capabilities, mode: 'delegated' },
  })
  if (
    !isId(agent_id) ||
    !isId(host_id) ||
    (status !== 'active' && status !== 'pending')
  ) {
    throw invalidResponse(route)
  }
  return { agent_id, host_id, status, approval: parseApproval(approval) }
}

/**
 * `GET /agent/status` — an agent's status, such as `active`, `pending`,
 * `rejected` or `revoked`, authenticated by a `host+jwt` from its host.
 */
export async function getAgentStatus(params: {
  baseUrl: string
  hostJwt: string
  agentId: string
  fetchImpl?: FetchLike
}): Promise<{ agent_id: string; host_id: string; status: string }> {
  const { baseUrl, hostJwt, agentId, fetchImpl } = params
  const route = `/agent/status?agent_id=${encodeURIComponent(agentId)}`
  const { agent_id, host_id, status } = await call({
    baseUrl,
    route,
    fetchImpl,
    bearer: hostJwt,
  })
  if (
    agent_id !== agentId ||
    !isId(host_id) ||
    typeof status !== 'string' ||
    !/^[a-z_]{1,32}$/.test(status)
  ) {
    throw invalidResponse(route)
  }
  return { agent_id: agentId, host_id, status }
}

/**
 * `POST /agent/rotate-key` — bind a new agent public key, authenticated by a
 * `host+jwt`. The old key stops working immediately. The server
 * need not name the host; check `host_id` if it does.
 */
export async function rotateAgentKey(params: {
  baseUrl: string
  hostJwt: string
  agentId: string
  newAgentPublicJwk: JWK
  fetchImpl?: FetchLike
}): Promise<{ agent_id: string; host_id?: string; status: string }> {
  const { baseUrl, hostJwt, agentId, newAgentPublicJwk, fetchImpl } = params
  const route = '/agent/rotate-key'
  const { agent_id, host_id, status } = await call({
    baseUrl,
    route,
    fetchImpl,
    bearer: hostJwt,
    body: {
      agent_id: agentId,
      public_key: publicJwkFromPrivate(newAgentPublicJwk),
    },
  })
  if (
    agent_id !== agentId ||
    status !== 'active' ||
    (host_id !== undefined && !isId(host_id))
  ) {
    throw invalidResponse(route)
  }
  return { agent_id: agentId, host_id, status }
}

/** `GET /agent/session` — verify an `agent+jwt` and return the agent session. */
export async function getAgentSession(params: {
  baseUrl: string
  agentJwt: string
  fetchImpl?: FetchLike
}): Promise<AgentSession> {
  const { baseUrl, agentJwt, fetchImpl } = params
  const route = '/agent/session'
  const session = await call({ baseUrl, route, fetchImpl, bearer: agentJwt })
  const { agent } = session
  if (
    !isObject(agent) ||
    !isId(agent.id) ||
    !isId(agent.hostId) ||
    typeof agent.name !== 'string' ||
    typeof agent.mode !== 'string' ||
    !isGrants(agent.capabilityGrants)
  ) {
    throw invalidResponse(route)
  }
  return session as unknown as AgentSession
}

function isGrants(value: unknown): boolean {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.every((g) => isObject(g) && typeof g.capability === 'string'))
  )
}
