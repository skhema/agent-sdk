/**
 * Credential persistence. The store is the SDK's main extensibility seam: the
 * same client serves a developer laptop (file), your hosted runtime (env /
 * secret manager), or a customer's pod (bring-your-own) by swapping the store.
 */

import type { StoredCredential } from './types'

export interface CredentialStore {
  /**
   * Return the persisted record, or null if there is none. Throw if one exists
   * but cannot be read: null lets a new enrollment replace it.
   */
  load(): Promise<StoredCredential | null>
  /**
   * Replace the persisted record. Implementations MUST protect the private keys
   * and return only once the record is durable.
   */
  save(credential: StoredCredential): Promise<void>
  /** Remove any persisted credential. Throw if it could not be removed. */
  clear(): Promise<void>
  /**
   * Run `task` while no other process can enroll, rotate or clear on the same
   * record. Without it, a store must be used by one process at a time: the
   * client still refuses to overwrite a record that changed, but two processes
   * that enroll at once can lose the keys of one of them.
   */
  lock?<T>(task: () => Promise<T>): Promise<T>
}

/** In-memory store — non-persistent. Useful for tests and ephemeral runtimes. */
export class MemoryCredentialStore implements CredentialStore {
  private credential: StoredCredential | null = null
  private queue: Promise<unknown> = Promise.resolve()

  async load(): Promise<StoredCredential | null> {
    return this.credential
  }

  async save(credential: StoredCredential): Promise<void> {
    this.credential = credential
  }

  async clear(): Promise<void> {
    this.credential = null
  }

  lock<T>(task: () => Promise<T>): Promise<T> {
    const result = this.queue.then(task)
    this.queue = result.catch(() => {})
    return result
  }
}
