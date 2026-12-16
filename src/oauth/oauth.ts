import * as oidc from 'openid-client'
import type { Payload, PayloadRequest, Plugin } from 'payload'
import { ensureTokensField } from '../core/accounts.js'
import { AuthError, isAuthError } from '../core/errors.js'
import { createFlow } from '../core/flow.js'
import { errorRedirectUrl, json, readJsonBody, redirect, wantsJson } from '../core/http.js'
import { listAccounts } from '../core/resolve-user.js'
import { expiredSessionCookie, revokeSession, sessionIdOf } from '../core/session.js'
import type { Transaction } from '../core/transaction.js'
import type { AuthUser, ExternalIdentity, ProviderInfo } from '../core/types.js'

import { assertProvider, defaultScopes, getConfiguration, resetConfiguration } from './client.js'
import { oidcProfile } from './providers/presets.js'
import { createTokenStore } from './tokens.js'
import type {
  AccessTokenArgs,
  OAuthOptions,
  OAuthProvider,
  OAuthProviderResolver,
  OAuthTokens,
  ProviderContext,
} from './types.js'

export interface HandlerContext {
  payload: Payload
  /** Pass the Payload request when the handler runs inside a Payload endpoint. */
  req?: PayloadRequest
}

export interface OAuthHandlers {
  /** `GET …/providers` → `{ providers: ProviderInfo[] }`. */
  providers(request: Request, ctx: HandlerContext): Promise<Response>
  /** `GET …/:provider/login?next=/path&link=1` → redirect to the provider. */
  login(request: Request, ctx: HandlerContext & { providerId: string }): Promise<Response>
  /** `GET …/:provider/callback?code=…&state=…` → session cookie + redirect, or error redirect. */
  callback(request: Request, ctx: HandlerContext & { providerId: string }): Promise<Response>
  /**
   * `POST …/logout` → revokes the Payload session and answers with the provider's end-session URL
   * (RP-initiated logout) or the post-logout URL: JSON `{ redirectTo }` for `Accept: application/json`,
   * a 303 otherwise. The provider is taken from `providerId`, the `provider` body/query field or the
   * user's most recently used linked account.
   */
  logout(request: Request, ctx: HandlerContext & { providerId?: string }): Promise<Response>
}

export interface OAuth {
  /** Add to `buildConfig({ plugins })`. Registers the accounts collection and (unless `basePath: false`) the endpoints. */
  plugin: Plugin
  handlers: OAuthHandlers
  getProvider(id: string, ctx: ProviderContext): Promise<OAuthProvider | null>
  listProviders(ctx: ProviderContext): Promise<ProviderInfo[]>
  /**
   * A valid access token of a user at a provider listed in `tokens.persist`, refreshed first when it
   * has expired. Throws `AuthError` (`reauthorization_required`) when the user has to sign in with the
   * provider again, and a plain `Error` for failures worth retrying.
   */
  getAccessToken(args: AccessTokenArgs): Promise<string>
  /** The redirect URI to register at the provider. */
  redirectUri(provider: OAuthProvider, ctx: ProviderContext): string
  /** Slugs in use (known once the plugin ran or from the options). */
  readonly usersSlug: string
  readonly accountsSlug: string
}

export const providerInfo = (provider: OAuthProvider): ProviderInfo => ({
  id: provider.id,
  name: provider.name,
  type: provider.type,
  icon: provider.icon,
  meta: provider.meta,
})

const isResolver = (providers: OAuthOptions['providers']): providers is OAuthProviderResolver =>
  !Array.isArray(providers)

/**
 * Builds the OAuth 2.0 / OpenID Connect integration: a Payload plugin plus framework-agnostic
 * handlers (Fetch `Request` → `Response`) for hosts that mount the routes themselves.
 */
export function createOAuth(options: OAuthOptions): OAuth {
  const errorRedirect = options.errorRedirect ?? '/login'
  const flow = createFlow(options, {
    name: 'oauth',
    idParam: 'provider',
    defaultBasePath: '/oauth',
    hostIssuesSessions: Boolean(options.onAuthenticated),
  })

  const tokenStore = options.tokens && createTokenStore(options.tokens)

  if (Array.isArray(options.providers)) {
    const ids = new Set<string>()
    for (const provider of options.providers) {
      assertProvider(provider)
      if (ids.has(provider.id))
        throw new Error(`payload-auth: duplicate provider id "${provider.id}"`)
      ids.add(provider.id)
    }
  }

  async function getProvider(id: string, ctx: ProviderContext): Promise<OAuthProvider | null> {
    if (!id) return null
    let provider: OAuthProvider | null | undefined
    if (isResolver(options.providers)) {
      provider = await options.providers.get(id, ctx)
      if (provider) assertProvider(provider)
    } else {
      provider = options.providers.find((p) => p.id === id)
    }
    return provider ?? null
  }

  async function listProviders(ctx: ProviderContext): Promise<ProviderInfo[]> {
    const providers = isResolver(options.providers)
      ? ((await options.providers.list?.(ctx)) ?? [])
      : options.providers
    return providers.map(providerInfo)
  }

  function redirectUri(provider: OAuthProvider, ctx: ProviderContext): string {
    if (typeof options.redirectUri === 'function') return options.redirectUri(provider, ctx)
    if (options.redirectUri) return options.redirectUri
    const url = flow.endpointUrl(ctx, `/${provider.id}/callback`)
    if (url) return url
    throw new Error(
      'payload-auth: set `redirectUri` when the endpoints are not mounted (basePath: false)',
    )
  }

  async function fail(
    ctx: HandlerContext & {
      request: Request
      providerId?: string
      transaction?: Transaction | null
    },
    code: string,
    cookies: string[],
    error: unknown,
  ): Promise<Response> {
    const custom = await options.onError?.({
      payload: ctx.payload,
      req: ctx.req,
      request: ctx.request,
      code,
      error,
      providerId: ctx.providerId,
      transaction: ctx.transaction ?? undefined,
      cookies,
    })
    if (custom) return custom
    return redirect(errorRedirectUrl(errorRedirect, code), cookies, 303)
  }

  const handlers: OAuthHandlers = {
    async providers(request, { payload, req }) {
      return json({ providers: await listProviders({ payload, req, request }) })
    },

    async login(request, { payload, req, providerId }) {
      const ctx = { payload, req, request, providerId }
      const provider = await getProvider(providerId, ctx)
      if (!provider) return fail(ctx, 'provider_unknown', [], new AuthError('provider_unknown'))

      try {
        const target = await flow.startLogin(ctx)
        const configuration = await getConfiguration(provider)
        const state = oidc.randomState()
        const usePkce = provider.pkce !== false
        const codeVerifier = usePkce ? oidc.randomPKCECodeVerifier() : undefined
        const nonce = provider.type === 'oidc' ? oidc.randomNonce() : undefined

        const params: Record<string, string> = {
          redirect_uri: redirectUri(provider, ctx),
          scope: defaultScopes(provider).join(' '),
          state,
          ...(codeVerifier
            ? {
                code_challenge: await oidc.calculatePKCECodeChallenge(codeVerifier),
                code_challenge_method: 'S256',
              }
            : {}),
          ...(nonce ? { nonce } : {}),
          ...(provider.authorizationParams ?? {}),
        }
        const authorizationUrl = oidc.buildAuthorizationUrl(configuration, params)

        const cookie = await flow.transactions(ctx).issue({
          ...target,
          provider: provider.id,
          state,
          nonce,
          codeVerifier,
        })
        return redirect(authorizationUrl.href, [cookie])
      } catch (error) {
        if (isAuthError(error)) return fail(ctx, error.code, [], error)
        payload.logger.error(
          { err: error instanceof Error ? error.message : String(error), provider: provider.id },
          'payload-auth: could not start the login',
        )
        return fail(ctx, 'exchange_failed', [], error)
      }
    },

    async callback(request, { payload, req, providerId }) {
      const ctx: HandlerContext & {
        request: Request
        providerId: string
        transaction?: Transaction
      } = {
        payload,
        req,
        request,
        providerId,
      }
      const store = flow.transactions(ctx)
      const clear = store.clear()
      const transaction = await store.read(request)
      if (!transaction || transaction.provider !== providerId) {
        return fail(ctx, 'state_mismatch', [clear], new AuthError('state_mismatch'))
      }
      ctx.transaction = transaction

      const url = new URL(request.url)
      const providerError = url.searchParams.get('error')
      if (providerError) {
        payload.logger.warn(
          {
            provider: providerId,
            error: providerError,
            description: url.searchParams.get('error_description'),
          },
          'payload-auth: provider returned an authorization error',
        )
        return fail(ctx, 'access_denied', [clear], new AuthError('access_denied'))
      }
      if (url.searchParams.get('state') !== transaction.state) {
        return fail(ctx, 'state_mismatch', [clear], new AuthError('state_mismatch'))
      }

      const provider = await getProvider(providerId, ctx)
      if (!provider)
        return fail(ctx, 'provider_unknown', [clear], new AuthError('provider_unknown'))

      try {
        const configuration = await getConfiguration(provider)

        // Rebuild the callback URL from the registered redirect URI: behind a reverse proxy
        // `request.url` may carry an internal host, and the token request must repeat the exact URI.
        const currentUrl = new URL(redirectUri(provider, ctx))
        currentUrl.search = url.search

        const tokens: OAuthTokens = await oidc.authorizationCodeGrant(configuration, currentUrl, {
          pkceCodeVerifier:
            typeof transaction.codeVerifier === 'string' ? transaction.codeVerifier : undefined,
          expectedState: transaction.state as string,
          expectedNonce: typeof transaction.nonce === 'string' ? transaction.nonce : undefined,
          idTokenExpected: provider.type === 'oidc',
        })

        const claims = tokens.claims() as Record<string, unknown> | undefined
        let userinfo: Record<string, unknown> | undefined
        if (
          provider.type === 'oidc' &&
          configuration.serverMetadata().userinfo_endpoint &&
          typeof claims?.sub === 'string'
        ) {
          try {
            userinfo = (await oidc.fetchUserInfo(
              configuration,
              tokens.access_token,
              claims.sub,
            )) as Record<string, unknown>
          } catch (error) {
            payload.logger.warn(
              {
                err: error instanceof Error ? error.message : String(error),
                provider: provider.id,
              },
              'payload-auth: UserInfo request failed; using ID token claims only',
            )
          }
        }

        const fetchJson = async <T>(target: string): Promise<T> => {
          const response = await oidc.fetchProtectedResource(
            configuration,
            tokens.access_token,
            new URL(target),
            'GET',
            undefined,
            new Headers({ accept: 'application/json', 'user-agent': 'payload-auth' }),
          )
          if (!response.ok) throw new Error(`${target} responded with ${response.status}`)
          return (await response.json()) as T
        }

        const profile = await (provider.profile ?? oidcProfile)({
          provider,
          tokens,
          claims,
          userinfo,
          fetchJson,
        })
        if (!profile.providerAccountId) throw new Error('profile() returned no providerAccountId')
        const identity: ExternalIdentity = {
          provider: provider.id,
          providerAccountId: String(profile.providerAccountId),
          email: profile.email || undefined,
          emailVerified: profile.emailVerified === true,
          name: profile.name || undefined,
          picture: profile.picture || undefined,
          raw: profile.raw ?? { ...(claims ?? {}), ...(userinfo ?? {}) },
        }

        return await flow.finishLogin(
          ctx,
          { identity, provider: providerInfo(provider), transaction, clearCookie: clear },
          async ({ account, ...result }) => {
            if (tokenStore?.persists(provider))
              await tokenStore.save({ ...ctx, accountsSlug: flow.accountsSlug }, account, tokens)
            return options.onAuthenticated?.({
              ...result,
              user: result.user as AuthUser,
              provider,
              tokens,
            })
          },
        )
      } catch (error) {
        if (isAuthError(error)) {
          payload.logger.warn(
            { code: error.code, provider: provider.id },
            'payload-auth: login refused',
          )
          return fail(ctx, error.code, [clear], error)
        }
        // Never log tokens or response bodies; the library's message is enough.
        payload.logger.error(
          { err: error instanceof Error ? error.message : String(error), provider: provider.id },
          'payload-auth: login failed',
        )
        // Provider metadata or keys may have rotated; rediscover on the next attempt.
        resetConfiguration(provider)
        return fail(ctx, 'exchange_failed', [clear], error)
      }
    },

    async logout(request, { payload, req, providerId }) {
      const ctx = { payload, req, request }
      const { usersSlug } = flow
      const { user } = await payload.auth({ headers: request.headers })
      const cookies = [expiredSessionCookie(payload, usersSlug)]
      let redirectTo = options.postLogoutRedirectUri ?? `${flow.serverUrlOf(ctx)}/`

      if (user && user.collection === usersSlug) {
        await revokeSession({
          payload,
          collectionSlug: usersSlug,
          userId: user.id,
          sid: sessionIdOf(user),
        })

        const body = request.method === 'POST' ? await readJsonBody(request) : {}
        const hinted =
          providerId ??
          (typeof body.provider === 'string' ? body.provider : undefined) ??
          new URL(request.url).searchParams.get('provider') ??
          undefined
        let id = hinted
        if (!id) {
          const [latest] = await listAccounts(
            { payload, req, usersSlug, accountsSlug: flow.accountsSlug },
            user.id,
          )
          id = latest?.provider
        }
        const provider = id ? await getProvider(id, ctx) : null
        if (provider) {
          try {
            const configuration = await getConfiguration(provider)
            if (configuration.serverMetadata().end_session_endpoint) {
              redirectTo = oidc.buildEndSessionUrl(configuration, {
                post_logout_redirect_uri: redirectTo,
              }).href
            }
          } catch {
            // The provider is unreachable: a local logout is still a logout.
          }
        }
      }

      if (wantsJson(request)) return json({ redirectTo }, { cookies })
      return redirect(redirectTo, cookies, 303)
    },
  }

  const flowPlugin = flow.plugin([
    { path: '/providers', method: 'get', handler: handlers.providers },
    {
      path: '/:provider/login',
      method: 'get',
      handler: (request, { id, ...ctx }) => handlers.login(request, { ...ctx, providerId: id }),
    },
    {
      path: '/:provider/callback',
      method: 'get',
      handler: (request, { id, ...ctx }) => handlers.callback(request, { ...ctx, providerId: id }),
    },
    {
      path: '/logout',
      method: 'post',
      handler: (request, { payload, req }) => handlers.logout(request, { payload, req }),
    },
  ])

  const plugin: Plugin = async (incoming) => {
    const config = await flowPlugin(incoming)
    if (tokenStore) ensureTokensField(config, flow.accountsSlug)
    return config
  }

  async function getAccessToken(args: AccessTokenArgs): Promise<string> {
    const { payload, req, userId } = args
    const request = args.request ?? new Request(payload.config.serverURL || 'http://localhost')
    const provider = await getProvider(args.provider, { payload, req, request })
    if (!provider || !tokenStore?.persists(provider))
      throw new Error(`payload-auth: no tokens are persisted for provider "${args.provider}"`)
    const ctx = { payload, req, accountsSlug: flow.accountsSlug }
    return tokenStore.accessToken(ctx, userId, provider)
  }

  return {
    plugin,
    handlers,
    getAccessToken,
    getProvider,
    listProviders,
    redirectUri,
    get usersSlug() {
      return flow.usersSlug
    },
    get accountsSlug() {
      return flow.accountsSlug
    },
  }
}

/** Shorthand for `createOAuth(options).plugin`. */
export const oauthPlugin = (options: OAuthOptions): Plugin => createOAuth(options).plugin
