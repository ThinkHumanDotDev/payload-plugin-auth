import type { Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { AuthError, createSessionCookie } from '../src/index.js'
import { oauthPlugin } from '../src/oauth/index.js'
import { authenticate, bootPayload, SERVER_URL, signIn } from './helpers/payload.js'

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

describe('login rules of the users collection', () => {
  let payload: Payload
  const logins: string[] = []
  beforeAll(async () => {
    payload = await bootPayload('session-hooks', [oauthPlugin({ providers: [] })], {
      hooks: {
        beforeLogin: [
          ({ req, user }) => {
            if (user.name === 'banned') throw new Error('banned')
            if (user.name === 'expelled') throw new AuthError('expelled')
            return { ...user, name: `${req.headers.get('x-device')}` }
          },
        ],
        afterLogin: [
          ({ req, token, user }) => {
            logins.push(`${req.user?.email} ${user.name} ${token.split('.').length}`)
          },
        ],
      },
    })
  })
  afterAll(() => payload.destroy())

  it('runs beforeLogin and afterLogin without saving what the hooks return', async () => {
    const { user } = await signIn(payload, 'hooked@example.test')
    const { cookie } = await createSessionCookie({
      payload,
      collectionSlug: 'users',
      userId: user.id,
      request: new Request(SERVER_URL, { headers: { 'x-device': 'laptop' } }),
    })
    expect(logins).toEqual(['hooked@example.test laptop 3'])
    const authenticated = await authenticate(payload, cookie)
    expect(authenticated).toMatchObject({ id: user.id })
    expect(authenticated?.name).not.toBe('laptop')
  })

  it('refuses users a beforeLogin hook refuses, keeping the code of an AuthError', async () => {
    for (const [name, code] of [
      ['banned', 'login_refused'],
      ['expelled', 'expelled'],
    ]) {
      const { user } = await signIn(payload, `${name}@example.test`)
      await payload.update({ collection: 'users', id: user.id, data: { name } })
      await expect(sessionFor(payload, user.id)).rejects.toMatchObject({ code })
    }
  })

  it('refuses locked users until the lock expires', async () => {
    const { user } = await signIn(payload, 'locked@example.test')
    const lockUntil = (offset: number) =>
      payload.db.updateOne({
        collection: 'users',
        id: user.id,
        data: { lockUntil: new Date(Date.now() + offset).toISOString() },
      })
    await lockUntil(60_000)
    await expect(sessionFor(payload, user.id)).rejects.toMatchObject({ code: 'account_locked' })
    await lockUntil(-1000)
    await expect(sessionFor(payload, user.id)).resolves.toHaveProperty('cookie')
  })
})
