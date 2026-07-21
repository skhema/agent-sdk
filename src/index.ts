/**
 * @skhema/agent-sdk — client SDK for Skhema registered agents.
 *
 * Isomorphic core (`.`). The Node-only file credential store is at
 * `@skhema/agent-sdk/node`.
 */

export * from './types'
export { AgentAuthError } from './errors'
export {
  generateKeypair,
  signHostJwt,
  signAgentJwt,
  publicJwkFromPrivate,
} from './crypto'
export {
  discover,
  enrollHost,
  registerAgent,
  claimAgent,
  getAgentSession,
  rotateAgentKey,
} from './protocol'
export type { FetchLike } from './protocol'
export { MemoryCredentialStore } from './store'
export type { CredentialStore } from './store'
export { AgentClient, createAgentClient } from './client'
export type { AgentClientOptions, EnrollOptions } from './client'
export { createAgentFetch } from './transport'
