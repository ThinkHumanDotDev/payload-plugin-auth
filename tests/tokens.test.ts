import { inspect } from 'node:util'

import type { Payload } from 'payload'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import { type AuthUser, listAccounts, unlinkAccount } from '../src/index.js'
import { createOAuth, type OAuth, type OAuthOptions, oidc } from '../src/oauth/index.js'
import { type MockIssuer, startMockIssuer } from '../src/testing/index.js'
import { authorizeAt, bootPayload, locationOf, SERVER_URL } from './helpers/payload.js'

const slugs = { usersSlug: 'users', accountsSlug: 'auth-accounts' }
const reauthorize = { code: 'reauthorization_required' }

describe('persisted provider tokens', () => {
  let issuer: MockIssuer
  let payload: Payload
  let oauth: OAuth
  /** Another process: same database and providers, no shared memory. */
  const instance = (tokens: OAuthOptions['tokens']) =>
    createOAuth({
      providers: ['kept', 'dropped'].map((id) => oidc({ ...issuer, id, name: id })),
      tokens,
    })

  beforeAll(async () => {
    issuer = await startMockIssuer()
    oauth = instance({ persist: ['kept'], secret: 'first-secret' })
    payload = await bootPayload('tokens', [oauth.plugin])
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })
  afterAll(async () => {
    await issuer.close()
    await payload.destroy()
  })

  const signIn = async (sub: string, providerId = 'kept') => {
    const email = `${sub}@example.test`
    issuer.setUser({ sub, email, email_verified: true })
    const login = await oauth.handlers.login(new Request(`${SERVER_URL}/login`), {
      payload,
      providerId,
    })
    const cookie = login.headers.getSetCookie()[0]?.split(';')[0] as string
    const callback = new Request(await authorizeAt(locationOf(login)), { headers: { cookie } })
    expect(locationOf(await oauth.handlers.callback(callback, { payload, providerId }))).toBe('/')
    const { docs } = await payload.find({
      collection: 'users',
      where: { email: { equals: email } },
    })
    const user = docs[0] as AuthUser
    const [account] = await listAccounts({ payload, ...slugs }, user.id)
    if (!account) throw new Error('no linked account')
    return { user, account }
  }
  const tokenOf = (user: AuthUser, from = oauth, provider = 'kept') =>
    from.getAccessToken({ payload, userId: user.id, provider })
  /** The column as the database has it. */
  const stored = async (id: string | number) => {
    const row = await payload.db.findOne<{ id: string | number; tokens?: string | null }>({
      collection: 'auth-accounts',
      where: { id: { equals: id } },
    })
    return row?.tokens
  }
  const accepted = async (token: string) =>
    (await fetch(`${issuer.issuer}/me`, { headers: { authorization: `Bearer ${token}` } })).ok
  const expireTokens = () => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 10 * 60_000 })

  it('changes nothing without the option', async () => {
    const plain = createOAuth({ providers: [] })
    const config = await plain.plugin({
      collections: [{ slug: 'users', auth: true, fields: [] }],
    } as never)
    const accounts = config.collections?.find(({ slug }) => slug === 'auth-accounts')
    expect(accounts?.fields.map((field) => 'name' in field && field.name)).not.toContain('tokens')
    await expect(plain.getAccessToken({ payload, userId: 1, provider: 'x' })).rejects.toThrow(
      /no tokens are persisted/,
    )
  })

  it('stores ciphertext for the listed providers only and keeps it out of every read', async () => {
    const { user, account } = await signIn('ann')
    const token = await tokenOf(user)
    expect(await accepted(token)).toBe(true)
    const ciphertext = await stored(account.id)
    expect(ciphertext?.split('.')).toHaveLength(5)
    expect(ciphertext).not.toContain(token)

    const query = { collection: 'auth-accounts' as const, id: account.id }
    const reader = { ...user, collection: 'users' as const } as never
    for (const options of [{}, { showHiddenFields: true }]) {
      const own = await payload.findByID({
        ...query,
        ...options,
        overrideAccess: false,
        user: reader,
      })
      expect(own.id).toBe(account.id)
      expect(own).not.toHaveProperty('tokens')
    }
    await expect(
      payload.find({
        collection: 'auth-accounts',
        where: { tokens: { like: 'e' } },
        overrideAccess: false,
        user: reader,
      }),
    ).rejects.toThrow()

    const other = await signIn('bob', 'dropped')
    expect(await stored(other.account.id)).toBeNull()
    await expect(tokenOf(other.user, oauth, 'dropped')).rejects.toThrow(/no tokens are persisted/)
    await expect(tokenOf(other.user)).rejects.toMatchObject(reauthorize)
  })

  it('refreshes an expired token once for simultaneous callers and keeps the rotated one', async () => {
    const { user } = await signIn('cat')
    const first = await tokenOf(user)
    const requests = issuer.tokenRequests()
    expect(await tokenOf(user)).toBe(first)
    expect(issuer.tokenRequests()).toBe(requests)

    expireTokens()
    const [a, b] = await Promise.all([tokenOf(user), tokenOf(user)])
    expect(a).toBe(b)
    expect(a).not.toBe(first)
    expect(await accepted(a)).toBe(true)
    expect(issuer.tokenRequests()).toBe(requests + 1)

    // Only the rotated refresh token still works.
    expireTokens()
    expect(await accepted(await tokenOf(user))).toBe(true)
  })

  it('uses the tokens of another process that refreshed first', async () => {
    const { user } = await signIn('dan')
    const other = instance({ persist: ['kept'], secret: 'first-secret' })
    expireTokens()
    const [a, b] = await Promise.all([tokenOf(user), tokenOf(user, other)])
    expect(a).toBe(b)
    expect(await accepted(a)).toBe(true)
  })

  it('refreshes inside the lock of the host', async () => {
    const { user, account } = await signIn('eve')
    const lock = vi.fn((_key: string, refresh: () => Promise<string>) => refresh())
    const locked = instance({ persist: ['kept'], secret: 'first-secret', lock })
    await tokenOf(user, locked)
    expect(lock).not.toHaveBeenCalled()
    expireTokens()
    await tokenOf(user, locked)
    expect(lock).toHaveBeenCalledExactlyOnceWith(
      `payload-auth:refresh:${account.id}`,
      expect.any(Function),
    )
  })

  it('clears the tokens when the provider rejects the refresh', async () => {
    const { user, account } = await signIn('fay')
    expireTokens()
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json({ error: 'invalid_grant' }, { status: 400 }),
    )
    await expect(tokenOf(user)).rejects.toMatchObject(reauthorize)
    expect(await stored(account.id)).toBeNull()
  })

  it('keeps the tokens on other failures and leaks nothing in the error', async () => {
    const { user, account } = await signIn('gus')
    const before = await stored(account.id)
    expireTokens()
    const logged = vi.spyOn(payload.logger, 'error')
    for (const respond of [
      () => new Response('down', { status: 503 }),
      () =>
        Response.json({ access_token: 'leaked-token', expires_in: 'soon', token_type: 'Bearer' }),
    ]) {
      vi.spyOn(globalThis, 'fetch').mockImplementation(async () => respond())
      const error = await tokenOf(user).catch((reason: unknown) => reason)
      expect(error).toBeInstanceOf(Error)
      expect(inspect(error, { depth: 10 })).toMatch(/refreshing the "kept" token failed/)
      expect(inspect(error, { depth: 10 })).not.toContain('leaked-token')
    }
    expect(logged).not.toHaveBeenCalled()
    expect(await stored(account.id)).toBe(before)
    vi.mocked(fetch).mockRestore()
    expect(await accepted(await tokenOf(user))).toBe(true)
  })

  it('reads tokens of an old secret and writes with the new one', async () => {
    const { user } = await signIn('hal')
    const rotated = instance({ persist: ['kept'], secret: ['second-secret', 'first-secret'] })
    const after = instance({ persist: ['kept'], secret: 'second-secret' })
    expect(await tokenOf(user, rotated)).toBe(await tokenOf(user))
    await expect(tokenOf(user, after)).rejects.toMatchObject(reauthorize)
    expireTokens()
    const refreshed = await tokenOf(user, rotated)
    expect(await tokenOf(user, after)).toBe(refreshed)
  })

  it('binds the ciphertext to its account and removes it with the account', async () => {
    const ida = await signIn('ida')
    const jon = await signIn('jon')
    await payload.db.updateOne({
      collection: 'auth-accounts',
      id: jon.account.id,
      data: { tokens: await stored(ida.account.id) },
    })
    await expect(tokenOf(jon.user)).rejects.toMatchObject(reauthorize)

    expect(await unlinkAccount({ payload, ...slugs }, ida.user.id, ida.account.id)).toBe(true)
    await expect(tokenOf(ida.user)).rejects.toMatchObject(reauthorize)
  })
})
