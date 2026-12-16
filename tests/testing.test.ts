import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { type MockIssuer, type MockIssuerOptions, startMockIssuer } from '../src/testing/index.js'

const redirectUri = 'http://localhost:3000/callback'

describe('mock issuer', () => {
  let issuer: MockIssuer | undefined
  afterEach(async () => {
    vi.useRealTimers()
    await issuer?.close()
    issuer = undefined
  })
  const start = async (options?: MockIssuerOptions) => {
    issuer = await startMockIssuer(options)
    return issuer
  }
  const authorize = ({ issuer, clientId }: MockIssuer, redirect_uri: string) =>
    fetch(
      `${issuer}/authorize?${new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri })}`,
      { redirect: 'manual' },
    )
  const keyId = async ({ issuer }: MockIssuer) => {
    const { keys } = (await (await fetch(`${issuer}/jwks`)).json()) as { keys: { kid: string }[] }
    return keys[0]?.kid
  }

  it('uses the configured client, port and user, and only the configured redirect URI', async () => {
    const { port } = new URL((await start()).issuer)
    const firstKey = await keyId(issuer as MockIssuer)
    await issuer?.close()

    const user = { sub: 'dev-owner', email: 'owner@example.com', email_verified: true }
    const mock = await start({
      port: Number(port),
      clientId: 'dev',
      clientSecret: 'dev-secret',
      redirectUri,
      user,
    })
    expect(mock).toMatchObject({
      issuer: `http://127.0.0.1:${port}`,
      clientId: 'dev',
      clientSecret: 'dev-secret',
    })
    expect(await keyId(mock)).not.toBe(firstKey)

    for (const foreign of ['http://localhost:3000/other', 'https://evil.example/callback'])
      expect((await authorize(mock, foreign)).status).toBe(400)
    const granted = await authorize(mock, redirectUri)
    expect(granted.status).toBe(302)

    const code = new URL(granted.headers.get('location') as string).searchParams.get('code')
    const token = await fetch(`${mock.issuer}/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code as string,
        redirect_uri: redirectUri,
        client_id: 'dev',
        client_secret: 'dev-secret',
      }),
    })
    const { access_token, expires_in } = (await token.json()) as Record<string, string>
    const me = () =>
      fetch(`${mock.issuer}/userinfo`, { headers: { authorization: `Bearer ${access_token}` } })
    expect(await (await me()).json()).toEqual(user)

    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + Number(expires_in) * 1000 + 1000 })
    expect((await me()).status).toBe(401)
  })

  it('accepts any redirect URI by default and reports a port that is taken', async () => {
    const mock = await start()
    expect((await authorize(mock, 'http://localhost:9999/anything')).status).toBe(302)
    await expect(startMockIssuer({ port: Number(new URL(mock.issuer).port) })).rejects.toThrow(
      /EADDRINUSE/,
    )
  })
})

describe('entry points', () => {
  it('keep React and the mock issuer out of the core, OAuth and SAML', () => {
    const sources = readdirSync('src', { recursive: true, encoding: 'utf8' })
      .filter((file) => /\.tsx?$/.test(file) && !/^(admin|testing)\b/.test(file))
      .map((file) => readFileSync(path.join('src', file), 'utf8'))
    expect(sources.length).toBeGreaterThan(10)
    const forbidden = /from '([^']*\/(admin|testing)\/[^']*|react[^']*|@payloadcms\/ui[^']*)'/
    expect(sources.filter((source) => forbidden.test(source))).toEqual([])
  })
})
