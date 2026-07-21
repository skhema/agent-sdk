/**
 * Credential persistence. The store is the SDK's main extensibility seam: the
 * same client serves a developer laptop (file), your hosted runtime (env /
 * secret manager), or a customer's pod (bring-your-own) by swapping the store.
 */

import type { AgentCredential } from './types'

export interface CredentialStore {
  /** Return the persisted credential, or null if none. */
  load(): Promise<AgentCredential | null>
  /** Persist the credential. Implementations MUST protect the private keys. */
  save(credential: AgentCredential): Promise<void>
  /** Remove any persisted credential. */
  clear(): Promise<void>
}

/** In-memory store — non-persistent. Useful for tests and ephemeral runtimes. */
export class MemoryCredentialStore implements CredentialStore {
  private credential: AgentCredential | null = null

  async load(): Promise<AgentCredential | null> {
    return this.credential
  }

  async save(credential: AgentCredential): Promise<void> {
    this.credential = credential
  }

  async clear(): Promise<void> {
    this.credential = null
  }
}
