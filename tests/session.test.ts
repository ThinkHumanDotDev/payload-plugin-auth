import type { Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { createSessionCookie } from '../src/index.js'
import { oauthPlugin } from '../src/oauth/index.js'
import { authenticate, bootPayload, signIn } from './helpers/payload.js'

const sessionFor = (payload: Payload, userId: string | number) =>
  createSessionCookie({ payload, collectionSlug: 'users', userId })

describe('sessions with auth.verify', () => {
  let payload: Payload
  const verificationEmails: string[] = []
  beforeAll(async () => {
    payload = await bootPayload('session-verify', [oauthPlugin({ providers: [] })], {
      auth: {
        verify: {
          generateEmailSubject: ({ user }) => {
            verificationEmails.push(user.email)
            return 'Verify'
          },
        },
      },
    })
  })
  afterAll(() => payload.destroy())

  it('creates a verified user without a verification email when the provider verified it', async () => {
    const { user } = await signIn(payload, 'proven@example.test')
    const { cookie } = await sessionFor(payload, user.id)
    expect((await authenticate(payload, cookie))?.id).toBe(user.id)
    expect(verificationEmails).toEqual([])
  })

  it('refuses the session until a user with an unverified email has confirmed it', async () => {
    const { user } = await signIn(payload, 'unproven@example.test', { emailVerified: false })
    expect(verificationEmails).toEqual(['unproven@example.test'])
    await expect(sessionFor(payload, user.id)).rejects.toMatchObject({ code: 'user_unverified' })

    await payload.update({ collection: 'users', id: user.id, data: { _verified: true } })
    const { cookie } = await sessionFor(payload, user.id)
    expect((await authenticate(payload, cookie))?.id).toBe(user.id)
  })
})
