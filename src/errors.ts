import type { AgentApproval } from './types'

const REPLACE =
  'Revoke the agent in Skhema (Account, Organization, Users), call clear() to discard the stored keys, then register the agent again and enroll with the new token.'
const NEW_KEY =
  'Call clear() to discard it, then enroll again. If the enrollment token was already used, first revoke the agent in Skhema (Account, Organization, Users) and register it again for a new token.'
const CLOCK = "Check that this machine's clock is right, then try again."

/**
 * Wording for the codes a caller can act on. These replace the server's text,
 * which could repeat what was sent to it.
 */
const MESSAGES = new Map<string, string>(
  Object.entries({
    agent_exists: `This agent was already registered, but the response was lost, so its id is unknown. ${REPLACE}`,
    agent_expired: 'This agent has expired.',
    agent_rejected: `This agent was not approved. ${REPLACE}`,
    agent_revoked: `This agent was revoked. ${REPLACE}`,
    enrollment_token_expired:
      'The enrollment token has expired. Register the agent again in Skhema and use the new token.',
    enrollment_token_invalid:
      'The enrollment token is wrong or was already used. Register the agent again in Skhema and use the new token.',
    host_expired: `This host has expired, so its keys no longer work. ${REPLACE}`,
    host_key_in_use: `This host key already belongs to another host. ${NEW_KEY}`,
    host_key_invalid: `The server does not accept this host key. ${NEW_KEY}`,
    host_kid_not_allowed: `The server does not accept the id of this host key. ${NEW_KEY}`,
    host_key_proof_invalid: `The server refused the proof of the host key, which is valid for 60 seconds. ${CLOCK}`,
    host_key_proof_required:
      'The server requires a proof of the host key. Update @skhema/agent-sdk or @skhema/cli.',
    host_mismatch: `The server registered this agent under a different host, so the enrolled host was probably deleted. ${REPLACE}`,
    host_not_pending_enrollment:
      'This enrollment token can no longer be used. Register the agent again in Skhema and use the new token.',
    host_owner_not_member: `The owner of this host has left the organization, so a current member has to register the agent. ${REPLACE}`,
    host_revoked: `This host was revoked, so its keys no longer work. ${REPLACE}`,
    invalid_jwt: `The server refused a signed request. ${CLOCK}`,
    plan_limit_exceeded:
      'The organization has reached its agent limit. Remove an agent or change the plan, then try again.',
  })
)

/** Error raised for any Agent Auth Protocol failure (network or server-side). */
export class AgentAuthError extends Error {
  readonly code: string
  readonly status?: number
  /** With `approval_required`: where a person can approve the agent. */
  readonly approval?: AgentApproval

  constructor(
    code: string,
    message: string = MESSAGES.get(code) ?? `Failed: ${code}`,
    status?: number,
    approval?: AgentApproval
  ) {
    super(message)
    this.name = 'AgentAuthError'
    this.code = code
    this.status = status
    this.approval = approval
  }

  /**
   * Build from a non-2xx response body. The protocol endpoints name the code
   * `error`; other refusals from the auth server name it `code`.
   *
   * Callers act on the known codes, up to discarding keys, so one is reported
   * only for a clear refusal: a 4xx whose fields do not contradict each other.
   * Any other code is only shown, and only if it is a plain word that contains
   * none of `secrets`, the credentials that the request carried. The server's own
   * text could repeat them, or mislead, so it is never passed on.
   */
  static fromResponse(
    status: number,
    body: unknown,
    secrets: string[] = []
  ): AgentAuthError {
    const { code, error } = (
      typeof body === 'object' && body !== null ? body : {}
    ) as Record<string, unknown>
    // Some refusals write a known code in capitals.
    const named = [code, error]
      .filter((c) => c !== undefined && c !== null)
      .map((c) => {
        const lower = typeof c === 'string' ? c.toLowerCase() : ''
        return MESSAGES.has(lower) ? lower : c
      })
    const isClear =
      status >= 400 && status < 500 && named.every((c) => c === named[0])
    const shown = named.find(
      (c): c is string =>
        typeof c === 'string' &&
        (MESSAGES.has(c)
          ? isClear
          : /^[a-z0-9_]{1,64}$/.test(c) &&
            !secrets.some((s) => s !== '' && c.includes(s)))
    )
    return new AgentAuthError(
      shown ?? 'request_failed',
      MESSAGES.get(shown ?? '') ??
        `The server refused the request (HTTP ${status}).`,
      status
    )
  }
}
