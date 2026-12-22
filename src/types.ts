/**
 * Shared types for @skhema/agent-sdk.
 *
 * The SDK intentionally defines its own types and depends only on `jose` so it
 * can be published public-access and installed by external agent runtimes
 * without pulling in private `@skhema/*` packages.
 */

import type { JWK } from 'jose'

export type { JWK }

/** Discovery document returned by `GET /agent-configuration`. */
export interface DiscoveryConfig {
  provider_name: string
  issuer: string
  modes: string[]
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
  /**
   * The agent acts for the user who owns its host. Only a credential from before
   * 0.2.0 can be `autonomous`.
   */
  mode: 'delegated' | 'autonomous'
  /** Host key thumbprint (used as `iss` on host+jwt). */
  hostThumbprint: string
  hostPrivateJwk: JWK
  agentPrivateJwk: JWK
  /** ISO timestamp when the credential was created. */
  createdAt: string
}

/** Where a person can approve an agent that is waiting for approval. */
export interface AgentApproval {
  verificationUri?: string
  /** Like `verificationUri`, with the user code filled in. */
  verificationUriComplete?: string
  userCode?: string
  /** ISO timestamp after which `enroll()` asks for a new approval. */
  expiresAt?: string
}

/**
 * An enrollment that has started but has no usable agent yet. It is saved before the
 * one-time token is sent, so that a failure cannot lose the host key the server
 * may already have bound. Contains private keys, like {@link AgentCredential}.
 */
export interface PendingEnrollment {
  baseUrl: string
  issuer: string
  /** SHA-256 (base64url) of the enrollment token this enrollment belongs to. */
  tokenHash: string
  hostThumbprint: string
  hostPrivateJwk: JWK
  agentPrivateJwk: JWK
  /** Set once the server has bound the host key and spent the token. */
  host?: { id: string; defaultCapabilities: string[] }
  /** Set when the agent is registered but waits for a person's approval. */
  agent?: { id: string; approval?: AgentApproval }
  /** ISO timestamp when the enrollment was started. */
  createdAt: string
}

/** What a {@link CredentialStore} holds: a finished credential or a pending one. */
export type StoredCredential = AgentCredential | PendingEnrollment

/** Whether a stored record is an enrollment that has not finished. */
export function isPendingEnrollment(
  stored: StoredCredential
): stored is PendingEnrollment {
  return !('agentId' in stored)
}

/** Result of `GET /agent/session` (the verifier's view of the agent). */
export interface AgentSession {
  agent: {
    id: string
    name: string
    mode: string
    hostId: string
    capabilityGrants?: Array<{ capability: string; status: string }>
  }
  host?: { id: string; userId: string | null } | null
}
