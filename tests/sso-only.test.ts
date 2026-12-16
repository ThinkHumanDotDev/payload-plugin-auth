import { Forbidden, type Payload } from 'payload'
import { afterAll, describe, expect, it } from 'vitest'

import { createSessionCookie } from '../src/index.js'
import { oauthPlugin } from '../src/oauth/index.js'
import { samlPlugin } from '../src/saml/index.js'
import { authenticate, bootPayload, signIn } from './helpers/payload.js'

describe('single sign-on only', () => {
  const booted: Payload[] = []
  const boot = async (...args: Parameters<typeof bootPayload>) => {
    const payload = await bootPayload(...args)
    booted.push(payload)
    return payload
  }
  afterAll(() => Promise.all(booted.map((payload) => payload.destroy())))

  it('refuses password operations and still signs in through a provider', async () => {
    const payload = await boot('sso-only', [oauthPlugin({ providers: [] })], {
      hooks: {
        beforeOperation: [
          ({ operation, req }) => {
            if (['login', 'forgotPassword', 'resetPassword'].includes(operation))
              throw new Forbidden(req.t)
          },
        ],
      },
    })
    const email = 'sso@example.test'
    const { user } = await signIn(payload, email)
    await payload.update({ collection: 'users', id: user.id, data: { password: 'pw-123456' } })
    const data = { email, password: 'pw-123456' }
    await expect(payload.login({ collection: 'users', data })).rejects.toThrow(Forbidden)
    await expect(payload.forgotPassword({ collection: 'users', data: { email } })).rejects.toThrow(
      Forbidden,
    )

    const { cookie } = await createSessionCookie({
      payload,
      collectionSlug: 'users',
      userId: user.id,
    })
    expect((await authenticate(payload, cookie))?.id).toBe(user.id)
  })

  it('refuses to start when Payload would reject every session', async () => {
    const users = { auth: { disableLocalStrategy: true as const } }
    for (const plugin of [oauthPlugin({ providers: [] }), samlPlugin({ connections: [] })]) {
      await expect(boot('sso-refused', [plugin], users)).rejects.toThrow(/disableLocalStrategy/)
    }
  })

  it('resolves users without an email field when the host issues the session', async () => {
    const plugin = oauthPlugin({ providers: [], onAuthenticated: () => new Response() })
    const payload = await boot('sso-own-session', [plugin], {
      auth: { disableLocalStrategy: true },
    })
    const first = await signIn(payload, 'own@example.test')
    expect(first.created).toBe(true)
    expect(await signIn(payload, 'own@example.test')).toMatchObject({
      created: false,
      user: { id: first.user.id },
    })
  })
})
