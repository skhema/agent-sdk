/**
 * Shared types for @skhema/agent-sdk.
 *
 * The SDK intentionally defines its own types and depends only on `jose` so it
 * can be published public-access and installed by external agent runtimes
 * without pulling in private `@skhema/*` packages.
 */

import type { JWK } from 'jose'

export type { JWK }

/** Agent operating mode (Agent Auth Protocol). */
export type AgentMode = 'delegated' | 'autonomous'

/** Discovery document returned by `GET /agent-configuration`. */
export interface DiscoveryConfig {
  provider_name: string
  issuer: string
  modes: AgentMode[]
  algorithms: string[]
}

/** An Ed25519 keypair in JWK form, plus its RFC 7638 SHA-256 thumbprint. */
export interface Keypair {
  publicJwk: JWK
  privateJwk: JWK
  thumbprint: string
}

/**
 * The persisted agent credential. Contains the private keys, so a
 * {@link CredentialStore} must protect it (file mode 0600, secret manager, etc.).
 * The agent private key signs per-request `agent+jwt`s; the host private key is
 * retained for key rotation and re-binding.
 */
export interface AgentCredential {
  /** Auth server base, e.g. `https://auth.skhema.com/api/auth`. */
  baseUrl: string
  /** Server issuer from discovery (the JWT `aud`). */
  issuer: string
  hostId: string
  agentId: string
  mode: AgentMode
  /** Host key thumbprint (used as `iss` on host+jwt). */
  hostThumbprint: string
  hostPrivateJwk: JWK
  agentPrivateJwk: JWK
  /** ISO timestamp when the credential was created. */
  createdAt: string
}

/** Result of `GET /agent/session` (the verifier's view of the agent). */
export interface AgentSession {
  agent: {
    id: string
    name: string
    mode: AgentMode
    hostId: string
    capabilityGrants?: Array<{ capability: string; status: string }>
  }
  host?: { id: string; userId: string | null } | null
}

/** How the agent identity is bound after the host is enrolled. */
export type BindStrategy = 'register' | 'claim'
