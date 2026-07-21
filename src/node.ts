/**
 * Node-only entry: a file-backed credential store. Kept out of the core entry so
 * `@skhema/agent-sdk` stays import-safe in browsers and Deno.
 *
 *   import { FileCredentialStore } from '@skhema/agent-sdk/node'
 */

import { promises as fs } from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import type { CredentialStore } from './store'
import type { AgentCredential } from './types'

/** Default credential location: `~/.skhema/agent.json`. */
export function defaultCredentialPath(): string {
  return path.join(os.homedir(), '.skhema', 'agent.json')
}

/** Persist the credential as a `0600` JSON file. */
export class FileCredentialStore implements CredentialStore {
  private readonly filePath: string

  constructor(filePath: string = defaultCredentialPath()) {
    this.filePath = filePath
  }

  async load(): Promise<AgentCredential | null> {
    try {
      const raw = await fs.readFile(this.filePath, 'utf8')
      return JSON.parse(raw) as AgentCredential
    } catch {
      return null
    }
  }

  async save(credential: AgentCredential): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true })
    await fs.writeFile(this.filePath, JSON.stringify(credential, null, 2), {
      mode: 0o600,
    })
  }

  async clear(): Promise<void> {
    try {
      await fs.unlink(this.filePath)
    } catch {
      // already absent
    }
  }
}
