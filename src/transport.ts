/**
 * A fetch wrapper that signs each outbound request as the agent. Use it to call
 * Skhema Platform APIs as the enrolled agent — every request gets a fresh
 * `Authorization: Bearer <agent+jwt>`.
 */

import type { AgentClient } from './client'

export function createAgentFetch(
  client: AgentClient,
  baseFetch: typeof fetch = fetch
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const jwt = await client.signRequestJwt()
    const headers = new Headers(init?.headers)
    headers.set('Authorization', `Bearer ${jwt}`)
    return baseFetch(input, { ...init, headers })
  }) as typeof fetch
}
