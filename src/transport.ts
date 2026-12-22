/**
 * A fetch wrapper that signs each outbound request as the agent. Use it to call
 * Skhema Platform APIs as the enrolled agent — every request gets a fresh
 * `Authorization: Bearer <agent+jwt>`.
 *
 * A token works once and is meant for one server, so a redirect is an error
 * (or is returned as is, with `redirect: 'manual'`), and plain HTTP is refused
 * except to a loopback address.
 */

import type { AgentClient } from './client'
import { assertSecureUrl } from './validate'

/** The absolute address to request, checked as the caller wrote it. */
function resolveSecurely(address: string): string {
  const page = globalThis.location?.href
  // As the URL parser reads it, `//host` and `\\\\host` name another server.
  const written = address.replace(/[\t\n\r]/g, '').replace(/^[\0- ]+/, '')
  let url = address
  if (!URL.canParse(address)) {
    url =
      page && /^[/\\]{2}/.test(written)
        ? new URL(page).protocol + written
        : new URL(address, page).href
  }
  assertSecureUrl(url)
  return new URL(url).href
}

/**
 * The request is copied when this is called, and `baseFetch` receives it as one
 * `Request`. A stream given as the body in `init` cannot be copied: it belongs to
 * the call, even if the call fails.
 */
export function createAgentFetch(
  client: AgentClient,
  baseFetch: typeof fetch = fetch
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const asked =
      init?.redirect ?? (input instanceof Request ? input.redirect : undefined)
    const options: RequestInit = {
      ...init,
      redirect: asked === 'manual' ? 'manual' : 'error',
    }
    // Everything is copied before the wait for the signature. The caller could
    // change its objects meanwhile, and send the token somewhere unchecked.
    let request: Request
    if (input instanceof Request) {
      assertSecureUrl(input.url)
      // From a clone, so that the caller can still use its own if this fails.
      request = new Request(input.clone(), options)
      assertSecureUrl(request.url)
    } else {
      request = new Request(resolveSecurely(String(input)), options)
    }
    const jwt = await client.signRequestJwt()
    request.headers.set('Authorization', `Bearer ${jwt}`)
    return baseFetch(request)
  }) as typeof fetch
}
