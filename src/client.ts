/**
 * High-level facade composing the protocol primitives into the two operations a
 * runtime needs: `enroll` once, then `signRequestJwt` / `session` per request.
 */

import {
  generateKeypair,
  publicJwkFromPrivate,
  sha256Base64Url,
  signAgentJwt,
  signHostJwt,
} from './crypto'
import { AgentAuthError } from './errors'
import {
  discover,
  enrollHost,
  getAgentSession,
  getAgentStatus,
  registerAgent,
  rotateAgentKey,
} from './protocol'
import type { CredentialStore } from './store'
import { MemoryCredentialStore } from './store'
import type {
  AgentApproval,
  AgentCredential,
  AgentSession,
  PendingEnrollment,
  StoredCredential,
} from './types'
import { isPendingEnrollment } from './types'
import { parseStoredCredential } from './validate'

/** Answers after which the server will never accept this enrollment token. */
const TOKEN_REFUSED = [
  'enrollment_token_invalid',
  'enrollment_token_expired',
  'host_not_pending_enrollment',
]

function hasCode(error: unknown, ...codes: string[]): error is AgentAuthError {
  return error instanceof AgentAuthError && codes.includes(error.code)
}

/** A pending enrollment whose host key the server has accepted. */
type BoundEnrollment = PendingEnrollment &
  Required<Pick<PendingEnrollment, 'host'>>

function isBound(pending: PendingEnrollment): pending is BoundEnrollment {
  return pending.host !== undefined
}

function approvalRequired(approval?: AgentApproval): AgentAuthError {
  return new AgentAuthError(
    'approval_required',
    'The agent is registered but waits for approval in Skhema. Approve it, then enroll again with the same token to finish.',
    undefined,
    approval
  )
}

/** What the server says about one agent. */
interface AgentAnswer {
  agent_id: string
  /** May be absent from the answer to a key rotation, which the host signed. */
  host_id?: string
  status: string
  approval?: AgentApproval
}

/** Refuse an answer about another agent, or about one under another host. */
function assertSameAgent(
  answer: AgentAnswer,
  hostId: string,
  agentId: string
): void {
  // A server that no longer knows the host registers the agent under a new one,
  // which this credential could not sign for.
  if (answer.host_id !== undefined && answer.host_id !== hostId) {
    throw new AgentAuthError('host_mismatch')
  }
  if (answer.agent_id !== agentId) {
    throw new AgentAuthError(
      'invalid_response',
      'The server answered about another agent.'
    )
  }
}

/** Equal for equal records, whatever order a store returns their keys in. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    typeof v === 'object' && v !== null && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))
        )
      : v
  )
}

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
  /** Override the host's default capability envelope (must be a subset). */
  capabilities?: string[]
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
   * host public key (`/host/enroll`), register the agent, and persist the
   * credential. Private keys never leave this process.
   *
   * Each step is persisted before the next one runs. If enrollment fails, call
   * this again with the same token: it continues from the last completed step.
   * It cannot continue if the server used the token, or registered the agent,
   * but its answer never arrived. The error then says how to start again.
   *
   * Throws `approval_required` if a person has to approve the agent first. Call
   * this again with the same token after they have.
   */
  async enroll(
    token: string,
    opts: EnrollOptions = {}
  ): Promise<AgentCredential> {
    if (!token) {
      throw new AgentAuthError(
        'enrollment_token_missing',
        'An enrollment token is required.'
      )
    }
    return this.exclusively(async () => {
      const { pending, resumed } = await this.beginEnrollment(token)
      const bound = isBound(pending)
        ? pending
        : await this.bindHost(pending, token, opts.name, resumed)
      return bound.agent
        ? this.checkApproval(bound, bound.agent, opts)
        : this.settle(bound, await this.register(bound, opts))
    })
  }

  /** Continue the stored enrollment for this token, or start and store one. */
  private async beginEnrollment(
    token: string
  ): Promise<{ pending: PendingEnrollment; resumed: boolean }> {
    const tokenHash = await sha256Base64Url(token)
    const stored = await this.load()
    if (stored) {
      if (!isPendingEnrollment(stored)) {
        throw new AgentAuthError(
          'already_enrolled',
          `Already enrolled as agent ${stored.agentId}. Clear the credential before enrolling again.`
        )
      }
      if (stored.tokenHash !== tokenHash || stored.baseUrl !== this.baseUrl) {
        throw new AgentAuthError(
          'enrollment_pending',
          'An earlier enrollment has not finished. Enroll again with its token and server to continue, or discard it first.'
        )
      }
      return { pending: stored, resumed: true }
    }

    const config = await discover(this.baseUrl, this.fetchImpl)
    const host = await generateKeypair()
    const agent = await generateKeypair()
    const pending: PendingEnrollment = {
      baseUrl: this.baseUrl,
      issuer: config.issuer,
      tokenHash,
      hostThumbprint: host.thumbprint,
      hostPrivateJwk: host.privateJwk,
      agentPrivateJwk: agent.privateJwk,
      createdAt: new Date().toISOString(),
    }
    await this.replace(null, pending)
    return { pending, resumed: false }
  }

  /** Redeem the token for the pending host key, and store the host it names. */
  private async bindHost(
    pending: PendingEnrollment,
    token: string,
    name: string | undefined,
    resumed: boolean
  ): Promise<BoundEnrollment> {
    const enrolled = await enrollHost({
      baseUrl: this.baseUrl,
      token,
      hostPrivateJwk: pending.hostPrivateJwk,
      audience: pending.issuer,
      name,
      fetchImpl: this.fetchImpl,
    }).catch(async (error: unknown) => {
      if (!hasCode(error, ...TOKEN_REFUSED)) throw error
      // No attempt with this token can succeed now, so do not hold on to it.
      await this.replace(pending, null)
      if (resumed && error.code === 'enrollment_token_invalid') {
        throw new AgentAuthError(
          error.code,
          'The enrollment token is no longer valid. An earlier attempt may have used it without receiving the response. Revoke the agent in Skhema (Account, Organization, Users), register it again, and enroll with the new token.',
          error.status
        )
      }
      throw error
    })
    const bound = {
      ...pending,
      host: {
        id: enrolled.hostId,
        defaultCapabilities: enrolled.default_capabilities,
      },
    }
    await this.replace(pending, bound)
    return bound
  }

  /** Ask the server to register the agent under its bound host. */
  private async register(
    pending: BoundEnrollment,
    opts: EnrollOptions
  ): Promise<AgentAnswer> {
    const hostJwt = await signHostJwt({
      hostPrivateJwk: pending.hostPrivateJwk,
      issuerThumbprint: pending.hostThumbprint,
      audience: pending.issuer,
      payload: {
        host_public_key: publicJwkFromPrivate(pending.hostPrivateJwk),
        agent_public_key: publicJwkFromPrivate(pending.agentPrivateJwk),
      },
    })
    return registerAgent({
      baseUrl: this.baseUrl,
      hostJwt,
      name: opts.name ?? 'Skhema Agent',
      capabilities: opts.capabilities ?? pending.host.defaultCapabilities,
      fetchImpl: this.fetchImpl,
    })
  }

  /** Ask the server for the status of an agent that waited for approval. */
  private async status(
    pending: BoundEnrollment,
    agentId: string
  ): Promise<AgentAnswer> {
    return getAgentStatus({
      baseUrl: this.baseUrl,
      hostJwt: await signHostJwt({
        hostPrivateJwk: pending.hostPrivateJwk,
        issuerThumbprint: pending.host.id,
        audience: pending.issuer,
      }),
      agentId,
      fetchImpl: this.fetchImpl,
    })
  }

  /** Continue an enrollment whose agent was waiting for a person's approval. */
  private async checkApproval(
    pending: BoundEnrollment,
    agent: NonNullable<PendingEnrollment['agent']>,
    opts: EnrollOptions
  ): Promise<AgentCredential> {
    const answer = await this.status(pending, agent.id)
    assertSameAgent(answer, pending.host.id, agent.id)
    const expiresAt = agent.approval?.expiresAt
    const expired = expiresAt && Date.parse(expiresAt) <= Date.now()
    if (answer.status !== 'pending' || !expired) {
      return this.settle(pending, answer)
    }
    // Registering a waiting agent again returns it with a new approval.
    const renewed = await this.register(pending, opts).catch(
      (error: unknown) => {
        // It is not waiting any more, which does not mean that it is active.
        if (hasCode(error, 'agent_exists')) {
          return this.status(pending, agent.id)
        }
        throw error
      }
    )
    return this.settle(pending, renewed)
  }

  /** Store what the server said about the agent of an unfinished enrollment. */
  private async settle(
    pending: BoundEnrollment,
    answer: AgentAnswer
  ): Promise<AgentCredential> {
    // Until the server names the agent for the first time, any id is right.
    const agentId = pending.agent?.id ?? answer.agent_id
    assertSameAgent(answer, pending.host.id, agentId)
    if (answer.status === 'pending') {
      const approval = answer.approval ?? pending.agent?.approval
      await this.replace(pending, {
        ...pending,
        agent: { id: agentId, approval },
      })
      throw approvalRequired(approval)
    }
    return this.saveActive(pending, answer, {
      baseUrl: this.baseUrl,
      issuer: pending.issuer,
      hostId: pending.host.id,
      agentId,
      mode: 'delegated',
      hostThumbprint: pending.hostThumbprint,
      hostPrivateJwk: pending.hostPrivateJwk,
      agentPrivateJwk: pending.agentPrivateJwk,
      createdAt: new Date().toISOString(),
    })
  }

  /**
   * The only place that stores a finished credential. The server must have said
   * that this very agent, under this host, is active.
   */
  private async saveActive(
    current: BoundEnrollment | AgentCredential,
    answer: AgentAnswer,
    credential: AgentCredential
  ): Promise<AgentCredential> {
    assertSameAgent(answer, credential.hostId, credential.agentId)
    if (answer.status !== 'active') {
      throw new AgentAuthError(`agent_${answer.status}`)
    }
    await this.replace(current, credential)
    return credential
  }

  private exclusively<T>(task: () => Promise<T>): Promise<T> {
    return this.store.lock ? this.store.lock(task) : task()
  }

  private async load(): Promise<StoredCredential | null> {
    const stored = await this.store.load()
    return stored === null ? null : parseStoredCredential(stored)
  }

  /** Save `next`, or clear, but only while the store still holds `current`. */
  private async replace(
    current: StoredCredential | null,
    next: StoredCredential | null
  ): Promise<void> {
    if (canonical(await this.load()) !== canonical(current)) {
      throw new AgentAuthError(
        'credential_changed',
        'Another process changed the stored credential meanwhile, so it was left as it is. Check its state before trying again.'
      )
    }
    await (next ? this.store.save(next) : this.store.clear())
  }

  /** Load the persisted credential, throwing if enrollment has not finished. */
  async getCredential(): Promise<AgentCredential> {
    const c = await this.load()
    if (!c) {
      throw new AgentAuthError(
        'not_enrolled',
        'No agent credential found. Run enroll() first.'
      )
    }
    if (isPendingEnrollment(c)) {
      throw new AgentAuthError(
        'enrollment_pending',
        'Enrollment has not finished. Run enroll() again with the same token.'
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
    const session = await getAgentSession({
      baseUrl: c.baseUrl,
      agentJwt,
      fetchImpl: this.fetchImpl,
    })
    if (session.agent.id !== c.agentId || session.agent.hostId !== c.hostId) {
      throw new AgentAuthError(
        'invalid_response',
        'The server answered with the session of another agent.'
      )
    }
    return session
  }

  /**
   * Rotate the agent's signing key: generate a new agent keypair, bind its public
   * key via `/agent/rotate-key` (authenticated by the retained host key), and
   * persist the new private key. The previous key stops working immediately. The
   * agent's identity, org, and grants are unchanged. If this fails, call it
   * again: the host key that authenticates it does not change.
   */
  async rotate(): Promise<AgentCredential> {
    return this.exclusively(() => this.rotateKey())
  }

  private async rotateKey(): Promise<AgentCredential> {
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
    const answer = await rotateAgentKey({
      baseUrl: c.baseUrl,
      hostJwt,
      agentId: c.agentId,
      newAgentPublicJwk: newAgent.publicJwk,
      fetchImpl: this.fetchImpl,
    })

    return this.saveActive(c, answer, {
      ...c,
      agentPrivateJwk: newAgent.privateJwk,
    })
  }

  /** Remove the persisted credential, or discard an unfinished enrollment. */
  async clear(): Promise<void> {
    await this.exclusively(() => this.store.clear())
  }
}

export function createAgentClient(opts: AgentClientOptions): AgentClient {
  return new AgentClient(opts)
}
