/**
 * High-level facade composing the protocol primitives into the two operations a
 * runtime needs: `enroll` once, then `signRequestJwt` / `session` per request.
 */

import { generateKeypair, signAgentJwt, signHostJwt } from './crypto'
import { AgentAuthError } from './errors'
import {
  claimAgent,
  discover,
  enrollHost,
  getAgentSession,
  registerAgent,
  rotateAgentKey,
} from './protocol'
import { MemoryCredentialStore } from './store'
import type { CredentialStore } from './store'
import type { AgentCredential, AgentMode, AgentSession, BindStrategy } from './types'

export interface AgentClientOptions {
  /** Auth server base, e.g. `https://auth.skhema.com/api/auth`. */
  baseUrl: string
  /** Where the credential is persisted. Defaults to in-memory. */
  store?: CredentialStore
  /** Injectable fetch (testing / custom transports). */
  fetchImpl?: typeof fetch
}

export interface EnrollOptions {
  name?: string
  mode?: AgentMode
  /** Override the host's default capability envelope (must be a subset). */
  capabilities?: string[]
  /**
   * How to bind the agent identity after the host is enrolled. `register`
   * creates a fresh agent under the host (verified). `claim` binds a pre-created
   * agent and requires {@link EnrollOptions.agentId} — its key-binding semantics
   * are pending live verification (P3). Default `register`.
   */
  bindStrategy?: BindStrategy
  /** Required when `bindStrategy` is `claim`: the pre-created agent id. */
  agentId?: string
}

export class AgentClient {
  private readonly baseUrl: string
  private readonly store: CredentialStore
  private readonly fetchImpl: typeof fetch

  constructor(opts: AgentClientOptions) {
    this.baseUrl = opts.baseUrl
    this.store = opts.store ?? new MemoryCredentialStore()
    this.fetchImpl = opts.fetchImpl ?? fetch
  }

  /**
   * Redeem an enrollment token: generate host + agent keypairs locally, bind the
   * host public key (`/host/enroll`), bind the agent identity, and persist the
   * credential. Private keys never leave this process.
   */
  async enroll(token: string, opts: EnrollOptions = {}): Promise<AgentCredential> {
    // Default to `delegated`: registered-agent hosts are created by an admin (an
    // OWNED host with a userId). The protocol rejects `autonomous` registration on
    // an owned host (`mode === 'autonomous' && userId` → UNSUPPORTED_MODE);
    // `delegated` makes the agent a distinct principal delegated by the host owner.
    const mode: AgentMode = opts.mode ?? 'delegated'
    const config = await discover(this.baseUrl, this.fetchImpl)

    const host = await generateKeypair()
    const agent = await generateKeypair()

    const enrolled = await enrollHost({
      baseUrl: this.baseUrl,
      token,
      hostPublicJwk: host.publicJwk,
      name: opts.name,
      fetchImpl: this.fetchImpl,
    })

    const hostJwt = await signHostJwt({
      hostPrivateJwk: host.privateJwk,
      issuerThumbprint: host.thumbprint,
      audience: config.issuer,
      payload: {
        host_public_key: host.publicJwk,
        agent_public_key: agent.publicJwk,
      },
    })

    const strategy: BindStrategy = opts.bindStrategy ?? 'register'
    let agentId: string
    if (strategy === 'claim') {
      if (!opts.agentId) {
        throw new AgentAuthError(
          'agent_id_required',
          "bindStrategy 'claim' requires opts.agentId"
        )
      }
      const claimed = await claimAgent({
        baseUrl: this.baseUrl,
        hostJwt,
        agentId: opts.agentId,
        fetchImpl: this.fetchImpl,
      })
      agentId = claimed.agent_id
    } else {
      const registered = await registerAgent({
        baseUrl: this.baseUrl,
        hostJwt,
        name: opts.name ?? 'Skhema Agent',
        capabilities: opts.capabilities ?? enrolled.default_capabilities,
        mode,
        fetchImpl: this.fetchImpl,
      })
      agentId = registered.agent_id
    }

    const credential: AgentCredential = {
      baseUrl: this.baseUrl,
      issuer: config.issuer,
      hostId: enrolled.hostId,
      agentId,
      mode,
      hostThumbprint: host.thumbprint,
      hostPrivateJwk: host.privateJwk,
      agentPrivateJwk: agent.privateJwk,
      createdAt: new Date().toISOString(),
    }
    await this.store.save(credential)
    return credential
  }

  /** Load the persisted credential, throwing if not enrolled. */
  async getCredential(): Promise<AgentCredential> {
    const c = await this.store.load()
    if (!c) {
      throw new AgentAuthError(
        'not_enrolled',
        'No agent credential found. Run enroll() first.'
      )
    }
    return c
  }

  /**
   * Mint a FRESH short-lived `agent+jwt` for the current credential. Not cached:
   * the server enforces one-time `jti` (proof-of-possession replay protection), so
   * every request must carry a unique token. Ed25519 signing is sub-millisecond.
   */
  async signRequestJwt(): Promise<string> {
    const c = await this.getCredential()
    return signAgentJwt({
      agentPrivateJwk: c.agentPrivateJwk,
      agentId: c.agentId,
      hostId: c.hostId,
      audience: c.issuer,
    })
  }

  /** Verify the current credential against `/agent/session`. */
  async session(): Promise<AgentSession> {
    const c = await this.getCredential()
    const agentJwt = await this.signRequestJwt()
    return getAgentSession({
      baseUrl: c.baseUrl,
      agentJwt,
      fetchImpl: this.fetchImpl,
    })
  }

  /**
   * Rotate the agent's signing key: generate a new agent keypair, bind its public
   * key via `/agent/rotate-key` (authenticated by the retained host key), and
   * persist the new private key. The previous key stops working immediately. The
   * agent's identity, org, and grants are unchanged.
   */
  async rotate(): Promise<AgentCredential> {
    const c = await this.getCredential()
    const newAgent = await generateKeypair()
    // A post-enrollment host JWT identifies the host by its server-assigned id
    // (the host-session middleware does `findHostById(iss)`), NOT the key
    // thumbprint used during initial registration. The signature is still
    // verified against the host's bound public key.
    const hostJwt = await signHostJwt({
      hostPrivateJwk: c.hostPrivateJwk,
      issuerThumbprint: c.hostId,
      audience: c.issuer,
    })
    await rotateAgentKey({
      baseUrl: c.baseUrl,
      hostJwt,
      agentId: c.agentId,
      newAgentPublicJwk: newAgent.publicJwk,
      fetchImpl: this.fetchImpl,
    })

    const updated: AgentCredential = {
      ...c,
      agentPrivateJwk: newAgent.privateJwk,
    }
    await this.store.save(updated)
    return updated
  }

  /** Remove the persisted credential. */
  async clear(): Promise<void> {
    await this.store.clear()
  }
}

export function createAgentClient(opts: AgentClientOptions): AgentClient {
  return new AgentClient(opts)
}
