import type { Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { resolveUser, type UserResolutionOptions } from '../src/index.js'
import { oauthPlugin } from '../src/oauth/index.js'
import { bootPayload, SERVER_URL } from './helpers/payload.js'

/** Logs an identity in the way the handlers do, without the protocol around it. */
const signIn = (
  payload: Payload,
  email: string,
  {
    emailVerified = true,
    provider = 'corp',
    ...options
  }: UserResolutionOptions & { emailVerified?: boolean; provider?: string } = {},
) =>
  resolveUser({
    payload,
    request: new Request(SERVER_URL),
    usersSlug: 'users',
    accountsSlug: 'auth-accounts',
    identity: {
      provider,
      providerAccountId: `${provider}-${email}`,
      email,
      emailVerified,
      raw: {},
    },
    provider: { id: provider, name: provider, type: 'oidc' },
    options,
  })

const register = (payload: Payload, email: string, data: Record<string, unknown> = {}) =>
  payload.create({
    collection: 'users',
    data: { email, password: 'pw-123456', ...data },
    disableVerificationEmail: true,
  })

describe('linking by email without auth.verify', () => {
  let payload: Payload
  beforeAll(async () => {
    payload = await bootPayload('linking', [oauthPlugin({ providers: [] })])
  })
  afterAll(() => payload.destroy())

  it('does not join an account whose owner is unknown', async () => {
    await register(payload, 'squatted@example.test')
    await expect(signIn(payload, 'squatted@example.test')).rejects.toMatchObject({
      code: 'link_required',
    })
    const { totalDocs } = await payload.count({ collection: 'auth-accounts' })
    expect(totalDocs).toBe(0)
  })

  it('does not join an account another provider created from an unverified email', async () => {
    const email = 'unproven@example.test'
    await signIn(payload, email, { provider: 'lax', emailVerified: false })
    await expect(signIn(payload, email)).rejects.toMatchObject({ code: 'link_required' })
  })

  it('links when the host vouches for its accounts, but never from an unverified email', async () => {
    const user = await register(payload, 'managed@example.test')
    await expect(
      signIn(payload, 'managed@example.test', { emailVerified: false, linkByVerifiedEmail: true }),
    ).rejects.toMatchObject({ code: 'email_unverified' })
    const result = await signIn(payload, 'managed@example.test', { linkByVerifiedEmail: true })
    expect(result).toMatchObject({ linked: true, created: false, user: { id: user.id } })
  })
})

describe('linking by email with auth.verify', () => {
  let payload: Payload
  beforeAll(async () => {
    payload = await bootPayload('linking-verify', [oauthPlugin({ providers: [] })], {
      auth: { verify: true },
    })
  })
  afterAll(() => payload.destroy())

  it('links verified users and refuses unverified ones, whatever the option says', async () => {
    const verified = await register(payload, 'verified@example.test', { _verified: true })
    expect((await signIn(payload, 'verified@example.test')).user.id).toBe(verified.id)

    await register(payload, 'pending@example.test')
    for (const linkByVerifiedEmail of [undefined, true]) {
      await expect(
        signIn(payload, 'pending@example.test', { linkByVerifiedEmail }),
      ).rejects.toMatchObject({ code: 'link_required' })
    }
  })
})
