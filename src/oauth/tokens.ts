import { setTimeout } from 'node:timers/promises'

import * as oidc from 'openid-client'
import type { Payload, PayloadRequest } from 'payload'

import { AuthError } from '../core/errors.js'
import { open, seal } from '../core/sealed.js'
import type { LinkedAccount, UserId } from '../core/types.js'

import { getConfiguration } from './client.js'
import type { OAuthProvider, TokenOptions } from './types.js'

/** Refresh this long before the expiry, so a returned token survives the request it is meant for. */
const EXPIRY_MARGIN_MS = 30_000
/** How long another process may need to save the tokens it got for a refresh token we lost to it. */
const CONCURRENT_REFRESH_MS = 500

interface StoredTokens {
  accessToken: string
  refreshToken?: string
  /** Unix time in milliseconds; absent when the provider gave no lifetime. */
  expiresAt?: number
  scope?: string
}

interface TokenContext {
  payload: Payload
  req?: PayloadRequest
  accountsSlug: string
}

const isFresh = ({ expiresAt }: StoredTokens): boolean =>
  expiresAt === undefined || expiresAt - EXPIRY_MARGIN_MS > Date.now()

/** Tokens of a response; what a provider leaves out of later responses stays as it was. */
const merge = (
  tokens: oidc.TokenEndpointResponse,
  previous?: StoredTokens | null,
): StoredTokens => ({
  accessToken: tokens.access_token,
  refreshToken: tokens.refresh_token ?? previous?.refreshToken,
  expiresAt: tokens.expires_in === undefined ? undefined : Date.now() + tokens.expires_in * 1000,
  scope: tokens.scope ?? previous?.scope,
})

/**
 * Provider tokens on the linked accounts, sealed so that the database holds ciphertext only. Each
 * ciphertext is bound to its account: copied to another row, it does not open.
 */
export function createTokenStore(options: TokenOptions) {
  const refreshing = new Map<string, Promise<string>>()
  const purpose = (account: LinkedAccount) => `payload-auth:tokens:${account.id}`
  const secretsOf = (payload: Payload): string[] => [options.secret ?? payload.secret].flat()

  async function read(ctx: TokenContext, account: LinkedAccount): Promise<StoredTokens | null> {
    const row = await ctx.payload.findByID({
      collection: ctx.accountsSlug,
      id: account.id,
      depth: 0,
      disableErrors: true,
      overrideAccess: true,
      showHiddenFields: true,
      req: ctx.req,
    })
    const sealed = (row as { tokens?: string | null } | null)?.tokens
    for (const secret of secretsOf(ctx.payload)) {
      const tokens = await open(sealed, secret, purpose(account))
      if (tokens) return tokens as unknown as StoredTokens
    }
    return null
  }

  async function write(
    ctx: TokenContext,
    account: LinkedAccount,
    tokens: StoredTokens | null,
  ): Promise<void> {
    const [secret] = secretsOf(ctx.payload)
    await ctx.payload.update({
      collection: ctx.accountsSlug,
      id: account.id,
      data: {
        tokens: tokens ? await seal({ ...tokens }, secret as string, purpose(account)) : null,
      },
      depth: 0,
      overrideAccess: true,
      req: ctx.req,
    })
  }

  async function refresh(
    ctx: TokenContext,
    account: LinkedAccount,
    provider: OAuthProvider,
  ): Promise<string> {
    // Read again: whoever held the lock before may have refreshed already.
    const stored = await read(ctx, account)
    if (stored && isFresh(stored)) return stored.accessToken
    if (!stored?.refreshToken) throw new AuthError('reauthorization_required', { status: 401 })
    try {
      const configuration = await getConfiguration(provider)
      const tokens = merge(await oidc.refreshTokenGrant(configuration, stored.refreshToken), stored)
      await write(ctx, account, tokens)
      return tokens.accessToken
    } catch (error) {
      if (!(error instanceof oidc.ResponseBodyError) || error.error !== 'invalid_grant') {
        // The cause may hold the provider's response, tokens included: name the failure, drop the rest.
        const reason = error instanceof Error ? error.name : 'unknown error'
        throw new Error(`payload-auth: refreshing the "${provider.id}" token failed (${reason})`)
      }
      // Rejected, or spent by another process a moment ago. That one saves its new tokens.
      await setTimeout(CONCURRENT_REFRESH_MS)
      const current = await read(ctx, account)
      if (current && current.refreshToken !== stored.refreshToken && isFresh(current))
        return current.accessToken
      if (current?.refreshToken === stored.refreshToken) await write(ctx, account, null)
      throw new AuthError('reauthorization_required', { status: 401 })
    }
  }

  return {
    persists: (provider: OAuthProvider): boolean => options.persist.includes(provider.id),

    /** Saves the tokens of a login. */
    async save(
      ctx: TokenContext,
      account: LinkedAccount,
      tokens: oidc.TokenEndpointResponse,
    ): Promise<void> {
      await write(ctx, account, merge(tokens, await read(ctx, account)))
    },

    /** The user's valid access token at a provider, refreshed when it has expired. */
    async accessToken(ctx: TokenContext, userId: UserId, provider: OAuthProvider): Promise<string> {
      const { docs } = await ctx.payload.find({
        collection: ctx.accountsSlug,
        where: { and: [{ user: { equals: userId } }, { provider: { equals: provider.id } }] },
        sort: '-lastLoginAt',
        limit: 1,
        depth: 0,
        overrideAccess: true,
        req: ctx.req,
      })
      const account = docs[0] as unknown as LinkedAccount | undefined
      const stored = account && (await read(ctx, account))
      if (!stored) throw new AuthError('reauthorization_required', { status: 401 })
      if (isFresh(stored)) return stored.accessToken

      // One refresh per account: a rotating refresh token can be spent only once.
      const key = `payload-auth:refresh:${account.id}`
      let pending = refreshing.get(key)
      if (!pending) {
        const run = () => refresh(ctx, account, provider)
        pending = (options.lock ? options.lock(key, run) : run()).finally(() =>
          refreshing.delete(key),
        )
        refreshing.set(key, pending)
      }
      return pending
    },
  }
}
