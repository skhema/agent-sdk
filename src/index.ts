/**
 * @skhema/agent-sdk — client SDK for Skhema registered agents.
 *
 * Isomorphic core (`.`). The Node-only file credential store is at
 * `@skhema/agent-sdk/node`.
 */

export { AgentClient, createAgentClient } from './client'
export type { AgentClientOptions, EnrollOptions } from './client'
export {
  generateKeypair,
  publicJwkFromPrivate,
  signAgentJwt,
  signHostJwt,
  signKeyProof,
} from './crypto'
export { AgentAuthError } from './errors'
export {
  discover,
  enrollHost,
  getAgentSession,
  getAgentStatus,
  registerAgent,
  rotateAgentKey,
} from './protocol'
export type { FetchLike } from './protocol'
export { MemoryCredentialStore } from './store'
export type { CredentialStore } from './store'
export { createAgentFetch } from './transport'
export * from './types'
export { parseStoredCredential } from './validate'
