import type { Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { oauthPlugin } from '../src/oauth/index.js'
import { bootPayload, signIn } from './helpers/payload.js'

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
  it('keeps a public provider out of administrator accounts with the documented guard', async () => {
    const guarded = (email: string, emailVerified: boolean) =>
      signIn(payload, email, {
        provider: 'discord',
        emailVerified,
        linkByVerifiedEmail: ({ identity, user }) => {
          const { roles, _verified } = user as { roles?: string[]; _verified?: boolean }
          if (identity.provider === 'discord' && roles?.includes('admin')) return false
          return identity.emailVerified && _verified === true
        },
      })
    await register(payload, 'admin@example.test', { roles: ['admin'], _verified: true })
    const member = await register(payload, 'member@example.test', {
      roles: ['member'],
      _verified: true,
    })
    const refused = { code: 'email_unverified' }
    await expect(guarded('admin@example.test', true)).rejects.toMatchObject(refused)
    await expect(guarded('admin@example.test', false)).rejects.toMatchObject(refused)
    await expect(guarded('member@example.test', false)).rejects.toMatchObject(refused)
    expect(await guarded('member@example.test', true)).toMatchObject({
      linked: true,
      user: { id: member.id },
    })
  })
})
