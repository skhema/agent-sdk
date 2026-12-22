/**
 * Node-only entry: a file-backed credential store. Kept out of the core entry so
 * `@skhema/agent-sdk` stays import-safe in browsers and Deno.
 *
 *   import { FileCredentialStore } from '@skhema/agent-sdk/node'
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { randomUUID } from 'node:crypto'
import { constants, promises as fs } from 'node:fs'
import type { FileHandle } from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import type { CredentialStore } from './store'
import type { StoredCredential } from './types'
import { parseStoredCredential } from './validate'

/** Default credential location: `~/.skhema/agent.json`. */
export function defaultCredentialPath(): string {
  return path.join(os.homedir(), '.skhema', 'agent.json')
}

export interface FileCredentialStoreOptions {
  /** How long to wait for another process before giving up. Default 30 s. */
  lockTimeoutMs?: number
  /**
   * How long a lock may go without a sign of life before it is taken over, for
   * example because its process was killed. Default 10 s.
   */
  staleLockMs?: number
  /** How often a lock shows a sign of life. Default 1 s. */
  heartbeatMs?: number
}

function hasCode(error: unknown, ...codes: string[]): boolean {
  return codes.includes((error as NodeJS.ErrnoException)?.code ?? '')
}

/**
 * Persist the credential as an owner-only JSON file in a directory that only
 * its owner can write to. Every write and removal holds a lock, which
 * `<file>.lock` represents, so processes that share the file take turns.
 */
export class FileCredentialStore implements CredentialStore {
  private readonly filePath: string
  private readonly directory: string
  private readonly lockPath: string
  private readonly options: Required<FileCredentialStoreOptions>
  /** The lock that the current task holds, and the directory it was taken in. */
  private readonly held = new AsyncLocalStorage<{
    id: string
    directory: string
  }>()

  constructor(
    filePath: string = defaultCredentialPath(),
    options: FileCredentialStoreOptions = {}
  ) {
    this.filePath = path.resolve(filePath)
    this.directory = path.dirname(this.filePath)
    this.lockPath = `${this.filePath}.lock`
    this.options = {
      lockTimeoutMs: options.lockTimeoutMs ?? 30_000,
      staleLockMs: options.staleLockMs ?? 10_000,
      heartbeatMs: options.heartbeatMs ?? 1_000,
    }
  }

  async load(): Promise<StoredCredential | null> {
    const directory = await this.identifyDirectory()
    if (directory === null) return null
    await this.refuseUnsafeParent()
    let reason = 'It is damaged or incomplete'
    let text: string
    try {
      await this.refuseHardLinks()
      text = await readWithoutFollowing(this.filePath)
      await this.assertSameDirectory(directory)
      return parseStoredCredential(JSON.parse(text))
    } catch (error) {
      if (error instanceof UnsafePathError) throw error
      if (hasCode(error, 'ENOENT')) return null
      if (hasCode(error, 'ELOOP')) reason = 'It is a symbolic link'
      else if (hasCode(error, 'EACCES', 'EPERM')) reason = 'Access was denied'
      throw new Error(
        `The agent credential at ${this.filePath} cannot be used. ${reason}. Repair or remove the file.`
      )
    }
  }

  async save(credential: StoredCredential): Promise<void> {
    await this.lock(async () => {
      // Written beside the target and renamed, so an interrupted save leaves the
      // previous record, and its keys, intact.
      const temporary = this.temporaryPath()
      await this.refuseHardLinks()
      const directory = await this.assertLockHeld()
      await this.assertSameDirectory(directory)
      try {
        const file = await fs.open(temporary, 'wx', 0o600)
        try {
          await file.writeFile(JSON.stringify(credential, null, 2))
          await file.sync()
        } finally {
          await file.close()
        }
        await this.assertLockHeld()
        await this.rename(temporary, this.filePath, directory)
      } catch (error) {
        // Why it failed matters more than whether this could be cleaned up.
        await this.remove(temporary, directory).catch(() => {})
        throw error
      }
      await this.syncDirectory()
    })
  }

  /** Remove the file. Throws if it is still there afterwards. */
  async clear(): Promise<void> {
    await this.lock(async () => {
      await this.refuseHardLinks()
      await this.remove(this.filePath, await this.assertLockHeld())
      await this.syncDirectory()
    })
  }

  /** Run `task` while no other process holds the lock on this file. */
  async lock<T>(task: () => Promise<T>): Promise<T> {
    if (this.held.getStore()) return task()
    const directory = await this.secureDirectory()
    const lock = await this.acquire(directory)
    try {
      await this.assertSameDirectory(directory)
      await this.removeAbandonedFiles(directory)
      return await this.held.run({ id: lock.id, directory }, task)
    } finally {
      await lock.release()
    }
  }

  private temporaryPath(): string {
    return `${this.filePath}.${randomUUID()}.tmp`
  }

  /**
   * Make sure other users cannot swap the files in the directory. The default
   * directory is Skhema's own, so its permissions are corrected. Any other
   * directory may be shared on purpose, so it is refused instead. Returns the
   * identity of the directory that was checked.
   */
  private async secureDirectory(): Promise<string> {
    await this.identifyDirectory()
    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 })
    await this.refuseUnsafeParent()
    const uid = process.getuid?.()
    if (uid === undefined) {
      // Windows has no such permissions, and cannot open a directory.
      return (await this.identifyDirectory()) ?? ''
    }
    // Checked and changed through one handle, which cannot be a link, so that
    // both apply to the same directory.
    const directory = await fs.open(
      this.directory,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW
    )
    try {
      await this.securePermissions(directory, uid)
      return identityOf(await directory.stat({ bigint: true }))
    } finally {
      await directory.close()
    }
  }

  /**
   * What tells the directory from any other, or null if there is none. It must
   * not be a link, but those above it may be, as `/home` is on some systems.
   */
  private async identifyDirectory(): Promise<string | null> {
    const found = await fs
      .lstat(this.directory, { bigint: true })
      .catch((error: unknown) => {
        if (hasCode(error, 'ENOENT')) return null
        throw error
      })
    if (found?.isSymbolicLink()) {
      throw new UnsafePathError(
        `The credential directory ${this.directory} is a symbolic link. Use a real directory.`
      )
    }
    return found && identityOf(found)
  }

  /**
   * Files are named by path, so whoever can rename the directory decides which
   * files are used. The sticky bit, as on `/tmp`, leaves that to its owner.
   */
  private async refuseUnsafeParent(): Promise<void> {
    const uid = process.getuid?.()
    if (uid === undefined) return
    const parent = path.dirname(this.directory)
    const { uid: owner, mode } = await fs.stat(parent)
    const othersCanWrite = (mode & 0o022) !== 0 && (mode & 0o1000) === 0
    if (othersCanWrite || (owner !== uid && owner !== 0)) {
      throw new UnsafePathError(
        `Other users could replace the credential directory ${this.directory}. The directory above it, ${parent}, must belong to you or root, and others must not be able to write to it.`
      )
    }
  }

  /**
   * Remove a file, if it exists. As in rename(), nothing may come between the
   * check of the directory and the change. Node cannot name a file relative to
   * an open directory, so a swap right between the two still goes unnoticed,
   * which is why others must not be able to write to the parent.
   */
  private async remove(target: string, directory: string): Promise<void> {
    await this.assertSameDirectory(directory)
    await fs.unlink(target).catch((error: unknown) => {
      if (!hasCode(error, 'ENOENT')) throw error
    })
  }

  private async rename(
    from: string,
    to: string,
    directory: string
  ): Promise<void> {
    await this.assertSameDirectory(directory)
    await fs.rename(from, to)
  }

  private async assertSameDirectory(expected: string): Promise<void> {
    const found = await this.identifyDirectory().catch(() => null)
    if (found !== expected) {
      throw new UnsafePathError(
        `The credential directory ${this.directory} was replaced while it was in use, so nothing was changed.`
      )
    }
  }

  /** Under its other name, the keys would outlive a removal. */
  private async refuseHardLinks(): Promise<void> {
    const found = await fs.lstat(this.filePath).catch((error: unknown) => {
      if (hasCode(error, 'ENOENT')) return null
      throw error
    })
    if (found?.isFile() && found.nlink > 1) {
      throw new UnsafePathError(
        `The agent credential at ${this.filePath} has another hard link, which would keep its keys. Remove the other link first.`
      )
    }
  }

  private async securePermissions(
    directory: FileHandle,
    uid: number
  ): Promise<void> {
    const { uid: owner, mode } = await directory.stat()
    if (owner !== uid && owner !== 0) {
      throw new Error(
        `The credential directory ${this.directory} belongs to another user.`
      )
    }
    if (this.filePath === defaultCredentialPath() && owner === uid) {
      if (mode & 0o077) await directory.chmod(0o700)
    } else if (mode & 0o022) {
      throw new Error(
        `The credential directory ${this.directory} is one that other users can write to. Use a directory with mode 0700.`
      )
    }
  }

  private async acquire(directory: string): Promise<{
    id: string
    release: () => Promise<void>
  }> {
    const { lockTimeoutMs, staleLockMs, heartbeatMs } = this.options
    const id = randomUUID()
    const start = performance.now()
    let seen: string | null = null
    let seenSince = start
    for (;;) {
      const file = await fs
        .open(this.lockPath, 'wx', 0o600)
        .catch((error: unknown) => {
          if (hasCode(error, 'EEXIST')) return null
          throw error
        })
      if (file) {
        await file.writeFile(id)
        // On the open file, so it can never keep another owner's lock alive.
        const heartbeat = setInterval(() => {
          const now = new Date()
          file.utimes(now, now).catch(() => {})
        }, heartbeatMs)
        heartbeat.unref()
        const release = async () => {
          clearInterval(heartbeat)
          await file.close().catch(() => {})
          // What the task did is done. A lock left behind goes stale.
          if ((await this.lockOwner()) === id) {
            await this.remove(this.lockPath, directory).catch(() => {})
          }
        }
        return { id, release }
      }

      // Staleness is judged by watching for changes, not by comparing clocks.
      const now = performance.now()
      const state = await lockState(this.lockPath)
      if (state !== seen) {
        seen = state
        seenSince = now
      } else if (state !== null && now - seenSince >= staleLockMs) {
        await this.breakLock(state, directory)
        seen = null
        continue
      }
      if (now - start >= lockTimeoutMs) {
        throw new Error(
          `Another process is using the agent credential. Try again when it has finished. If none is running, remove ${this.lockPath}.`
        )
      }
      await delay(Math.min(50, staleLockMs / 4))
    }
  }

  /** Remove the lock last seen in `state`, unless it changed hands since. */
  private async breakLock(state: string, directory: string): Promise<void> {
    const aside = this.temporaryPath()
    try {
      await this.rename(this.lockPath, aside, directory)
    } catch (error) {
      if (hasCode(error, 'ENOENT')) return
      throw error
    }
    if ((await lockState(aside)) !== state) {
      // Another process replaced the stale lock first. Give its lock back. If
      // that fails, assertLockHeld() stops it from writing.
      await fs.link(aside, this.lockPath).catch(() => {})
    }
    await this.remove(aside, directory)
  }

  private lockOwner(): Promise<string | null> {
    return readWithoutFollowing(this.lockPath).catch(() => null)
  }

  /**
   * A process that was paused may have been taken for dead. Returns the identity
   * of the directory that the lock was taken in.
   */
  private async assertLockHeld(): Promise<string> {
    const held = this.held.getStore()
    if (!held || (await this.lockOwner()) !== held.id) {
      throw new Error(
        'The agent credential was taken over by another process, so nothing was written.'
      )
    }
    return held.directory
  }

  /** Delete the private keys that a killed process left in temporary files. */
  private async removeAbandonedFiles(directory: string): Promise<void> {
    const prefix = `${path.basename(this.filePath)}.`
    for (const name of await fs.readdir(this.directory)) {
      if (
        name.startsWith(prefix) &&
        /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.tmp$/.test(
          name.slice(prefix.length)
        )
      ) {
        await this.remove(path.join(this.directory, name), directory)
      }
    }
  }

  /** Make a rename or removal survive a power loss, where that is supported. */
  private async syncDirectory(): Promise<void> {
    try {
      const directory = await fs.open(this.directory, 'r')
      try {
        await directory.sync()
      } finally {
        await directory.close()
      }
    } catch (error) {
      if (!hasCode(error, 'EINVAL', 'EPERM', 'EISDIR', 'ENOTSUP')) throw error
    }
  }
}

/** The path itself cannot be trusted, whatever the file contains. */
class UnsafePathError extends Error {}

function identityOf({ dev, ino }: { dev: bigint; ino: bigint }): string {
  return `${dev}:${ino}`
}

async function readWithoutFollowing(filePath: string): Promise<string> {
  const file = await fs.open(
    filePath,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
  )
  try {
    return await file.readFile('utf8')
  } finally {
    await file.close()
  }
}

/** Changes whenever the lock changes hands or its owner shows a sign of life. */
async function lockState(lockPath: string): Promise<string | null> {
  try {
    const { ino, mtimeMs } = await fs.lstat(lockPath)
    return `${ino} ${mtimeMs} ${await readWithoutFollowing(lockPath)}`
  } catch (error) {
    if (hasCode(error, 'ENOENT')) return null
    throw error
  }
}
