> [!IMPORTANT]
> **Generated mirror of a private source repo — do not open PRs here.**
> This repository is an automatically generated, read-only mirror of a package
> built from Skhema's private monorepo. Pull requests are disabled and any change
> pushed here is overwritten on the next release. Questions and bug reports:
> support@skhema.com. Security: see [SECURITY.md](./SECURITY.md).

# @skhema/agent-sdk

Client SDK for **Skhema registered agents**. Generates the agent's keypair
locally, redeems a one-time **enrollment token**, and signs short-lived
proof-of-possession JWTs for every request. Built on the
[Agent Auth Protocol](https://agentauthprotocol.com) (`@better-auth/agent-auth`).

Private keys never leave your runtime — only public keys are sent to Skhema.

## Install

```sh
npm install @skhema/agent-sdk
```

Only runtime dependency is [`jose`](https://github.com/panva/jose). Runs in Node
20+, Deno, and modern browsers. The core entry (`@skhema/agent-sdk`) is
isomorphic; the file-backed credential store lives at `@skhema/agent-sdk/node`.

## Quick start

An org admin registers the agent in the Skhema dashboard and gets a one-time
enrollment token. On the agent's host:

```ts
import { createAgentClient, createAgentFetch } from '@skhema/agent-sdk'
import { FileCredentialStore } from '@skhema/agent-sdk/node'

const agent = createAgentClient({
  baseUrl: 'https://auth.skhema.com/api/auth',
  store: new FileCredentialStore(), // ~/.skhema/agent.json (0600)
})

// One-time: redeem the enrollment token (keypairs generated locally).
await agent.enroll(process.env.SKHEMA_ENROLLMENT_TOKEN!)

// Per request: sign as the agent.
const session = await agent.session()
const skhemaFetch = createAgentFetch(agent)
const res = await skhemaFetch('https://api.skhema.com/v1/...')
```

## If enrollment fails

`enroll()` saves its keys before it sends the token, and saves each step that the
server confirms. If it fails, for example because the network drops, call it again
with the **same token** and it continues from the last saved step.

It cannot continue in two cases, because the server's answer is what was lost:

- The server used the token, but its answer never arrived. The next call gets
  `enrollment_token_invalid`, and the stored keys are discarded.
- The server registered the agent, but its answer never arrived. The next call
  gets `agent_exists`, and the stored keys are kept.

In both, revoke the agent in Skhema and register it again for a new token.

Until enrollment finishes, the store holds a `PendingEnrollment` instead of an
`AgentCredential`; use `isPendingEnrollment()` to tell them apart. `clear()`
discards it, including the host key.

These `AgentAuthError` codes need action from you:

| Code                                                                                                       | What to do                                                                                                                     |
| ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `approval_required`                                                                                        | A person has to approve the agent; `error.approval` says where. Then call `enroll()` again with the same token.                |
| `already_enrolled`                                                                                         | This store holds a finished credential. Call `clear()` to replace it.                                                          |
| `enrollment_pending`                                                                                       | Another enrollment is unfinished. Continue with its token, or call `clear()`.                                                  |
| `enrollment_token_invalid`                                                                                 | Register the agent again and use the new token. If an earlier attempt failed, revoke the old agent.                            |
| `agent_exists`, `agent_rejected`, `host_revoked`, `host_expired`, `host_owner_not_member`, `host_mismatch` | Trying again cannot help. Revoke the agent, call `clear()`, and enroll with a new token.                                       |
| `host_key_proof_invalid`, `invalid_jwt`                                                                    | Signatures are valid for 60 seconds. Check this machine's clock.                                                               |
| `host_key_in_use`, `host_key_invalid`, `host_kid_not_allowed`                                              | The server will not take this host key. Call `clear()` and enroll again, with a new token if this one was already used.        |
| `credential_changed`                                                                                       | Another process changed the stored record, which was left as it is.                                                            |
| `invalid_response`                                                                                         | The server's answer was incomplete. Nothing was saved or discarded; try again.                                                 |
| `redirect_refused`, `insecure_url`                                                                         | Check `baseUrl`. It must use `https`, except for `127.0.0.0/8` and `[::1]`, contain no username or password, and not redirect. |

## Building blocks

| Export                                                                         | Purpose                                                   |
| ------------------------------------------------------------------------------ | --------------------------------------------------------- |
| `createAgentClient` / `AgentClient`                                            | Facade: `enroll`, `signRequestJwt`, `session`, `clear`.   |
| `createAgentFetch`                                                             | `fetch` wrapper that injects a fresh `agent+jwt`.         |
| `CredentialStore`, `MemoryCredentialStore`                                     | Pluggable persistence (extensibility seam).               |
| `FileCredentialStore` (`/node`)                                                | `~/.skhema/agent.json`, owner-only, one writer at a time. |
| `generateKeypair`, `signHostJwt`, `signAgentJwt`, `signKeyProof`               | Low-level Ed25519 / JWT primitives.                       |
| `discover`, `enrollHost`, `registerAgent`, `getAgentStatus`, `getAgentSession` | Typed protocol calls.                                     |

`createAgentFetch` copies the request before it signs. A stream passed as the body
cannot be copied, and belongs to the call even if the call fails.

`enroll()` also sends a key proof: a short-lived JWT, signed with the new host
key, showing that the key is yours. `enrollHost` signs it for you. A proof is
computed for each attempt and is valid for 60 seconds. It is not unique: two
attempts within the same second send the same proof.

## Storing the credential

`FileCredentialStore` keeps the file at mode `0600`. It sets `~/.skhema` to
`0700`, and refuses any other directory that other users can write to. It also
refuses a symbolic link, as the credential file or as its directory. It refuses a credential file
with a second hard link, which would keep the keys after `clear()`.

The directory above it must belong to you or root, and its mode must not let its
group or others write, unless it has the sticky bit, as `/tmp` does. Otherwise
other users could replace the credential directory. The rule looks only at the
mode and owner. So a home directory with mode `0775` is refused even if you are
the only member of its group, and so is one that belongs to another user than you
or root. If yours is like that, pass `FileCredentialStore` a path whose directory
is in one that meets the rule. `load()` returns `null` without this check if the
credential directory does not exist.

Right before each change, the store checks that the directory is still the same
one. Node cannot make that check and the change one step, so a swap exactly in
between goes unnoticed. The rule above is what limits who could do that, and it
covers only one level: keep the directories further up safe too.

Processes that share the file take turns through `agent.json.lock`. If a process
is killed, the next one takes the lock over after 10 seconds.

For your own `CredentialStore`, check what you load with `parseStoredCredential()`,
and implement `lock()` if more than one process can enroll.

## Status

Pre-1.0. Agents are always registered in `delegated` mode: they act for the user
who owns their host.
