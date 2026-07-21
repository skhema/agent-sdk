/** Error raised for any Agent Auth Protocol failure (network or server-side). */
export class AgentAuthError extends Error {
  readonly code: string
  readonly status?: number

  constructor(code: string, message: string, status?: number) {
    super(message)
    this.name = 'AgentAuthError'
    this.code = code
    this.status = status
  }

  /** Build from a non-2xx response body (the plugin returns `{ code, message }`). */
  static fromResponse(status: number, body: unknown): AgentAuthError {
    const b = (body ?? {}) as { code?: string; message?: string; error?: string }
    return new AgentAuthError(
      b.code ?? 'request_failed',
      b.message ?? b.error ?? `Request failed with status ${status}`,
      status
    )
  }
}
