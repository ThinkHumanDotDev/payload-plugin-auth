import type { Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import { oauthPlugin } from '../src/oauth/index.js'
import { bootPayload, signIn } from './helpers/payload.js'

describe('provisioning', () => {
  let payload: Payload
  beforeAll(async () => {
    payload = await bootPayload('provisioning', [oauthPlugin({ providers: [] })])
  })
  afterAll(() => payload.destroy())

  const usersWith = async (email: string) =>
    (await payload.count({ collection: 'users', where: { email: { equals: email } } })).totalDocs

  it('removes the user again when the account cannot be linked, so a retry succeeds', async () => {
    const email = 'interrupted@example.test'
    const create = payload.create.bind(payload)
    const spy = vi
      .spyOn(payload, 'create')
      .mockImplementation(((args: { collection: string }) =>
        args.collection === 'auth-accounts'
          ? Promise.reject(new Error('database unavailable'))
          : create(args as never)) as never)
    await expect(signIn(payload, email, { emailVerified: false })).rejects.toThrow(
      'database unavailable',
    )
    spy.mockRestore()
    expect(await usersWith(email)).toBe(0)

    expect(await signIn(payload, email, { emailVerified: false })).toMatchObject({ created: true })
  })

  it('gives simultaneous first logins of one identity the same user', async () => {
    const email = 'twice@example.test'
    const results = await Promise.all([signIn(payload, email), signIn(payload, email)])
    expect(results.map((result) => result.created).sort()).toEqual([false, true])
    expect(results[0]?.user.id).toBe(results[1]?.user.id)
    expect(await usersWith(email)).toBe(1)
  })
})
