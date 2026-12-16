import type { Config, Payload, PayloadRequest, Plugin } from 'payload'

import {
  DEFAULT_ACCOUNTS_SLUG,
  defaultUsersSlug,
  ensureLinkedAccountsCollection,
} from './accounts.js'
import { AuthError } from './errors.js'
import { redirect, safeRedirectPath, trimSlash } from './http.js'
import { linkIdentity, resolveUser } from './resolve-user.js'
import { assertSessionsAccepted, createSessionCookie } from './session.js'
import {
  createTransactionStore,
  type Transaction,
  type TransactionCookieOptions,
  type TransactionStore,
} from './transaction.js'
import type {
  AuthUser,
  ExternalIdentity,
  LinkedAccount,
  ProviderInfo,
  ResolvedUser,
  UserResolutionOptions,
} from './types.js'

/** The part of the OAuth and SAML options that does not depend on the protocol. */
export interface FlowOptions {
  usersSlug?: string
  accounts?: { slug?: string } | false
  basePath?: string | false
  successRedirect?: string
  cookie?: TransactionCookieOptions
  secret?: string
  allowLinking?: boolean
  users?: UserResolutionOptions
}

export interface FlowContext {
  payload: Payload
  req?: PayloadRequest
  request: Request
}

export interface FlowEndpoint {
  /** Below `basePath`. */
  path: string
  method: 'get' | 'post'
  /** `id` is the provider or connection id from the route. */
  handler(
    request: Request,
    ctx: { payload: Payload; req: PayloadRequest; id: string },
  ): Promise<Response>
}

/** What `onAuthenticated` gets besides the protocol's own values. */
export interface AuthenticatedLogin extends FlowContext {
  account: LinkedAccount
  identity: ExternalIdentity
  user: AuthUser
  created: boolean
  linked: boolean
  linking: boolean
  next: string
  cookies: string[]
}

export interface FlowProtocol {
  /** Scopes the transaction cookie: one protocol never opens the other's. */
  name: 'oauth' | 'saml'
  /** Route parameter that holds the provider or connection id. */
  idParam: string
  defaultBasePath: string
  cookie?: (https: boolean) => TransactionCookieOptions
  /** The host has an `onAuthenticated` hook and may issue sessions itself. */
  hostIssuesSessions: boolean
}

const serverUrlOf = ({ payload, request }: FlowContext): string =>
  trimSlash(payload.config.serverURL || new URL(request.url).origin)

/** The steps before and after the protocol exchange, shared by the OAuth and SAML handlers. */
export function createFlow(options: FlowOptions, protocol: FlowProtocol) {
  const basePath = options.basePath ?? protocol.defaultBasePath
  const successRedirect = options.successRedirect ?? '/'
  let usersSlug = options.usersSlug ?? 'users'
  let accountsSlug = (options.accounts || undefined)?.slug ?? DEFAULT_ACCOUNTS_SLUG
  const stores = new WeakMap<Payload, TransactionStore>()

  return {
    get usersSlug() {
      return usersSlug
    },
    get accountsSlug() {
      return accountsSlug
    },
    serverUrlOf,

    /** Public URL of a mounted endpoint; `null` when the host mounts the handlers itself. */
    endpointUrl(ctx: FlowContext, path: string): string | null {
      if (basePath === false) return null
      const api = trimSlash(ctx.payload.config.routes.api)
      return `${serverUrlOf(ctx)}${api}/${usersSlug}${basePath}${path}`
    },

    transactions(ctx: FlowContext): TransactionStore {
      let store = stores.get(ctx.payload)
      if (!store) {
        const https = serverUrlOf(ctx).startsWith('https://')
        store = createTransactionStore(options.secret ?? ctx.payload.secret, protocol.name, {
          secure: https,
          ...protocol.cookie?.(https),
          ...options.cookie,
        })
        stores.set(ctx.payload, store)
      }
      return store
    },

    /** Reads `?next=` and `?link=1` of a login request. Throws `AuthError` when linking is refused. */
    async startLogin({
      payload,
      request,
    }: FlowContext): Promise<Pick<Transaction, 'next' | 'linkUserId'>> {
      const { searchParams } = new URL(request.url)
      const next = safeRedirectPath(searchParams.get('next'), successRedirect)
      if (searchParams.get('link') !== '1') return { next }
      if (options.allowLinking === false) throw new AuthError('provider_unknown')
      const { user } = await payload.auth({ headers: request.headers })
      if (user?.collection !== usersSlug) throw new AuthError('not_signed_in', { status: 401 })
      return { next, linkUserId: String(user.id) }
    },

    /**
     * Turns an authenticated identity into a signed-in (or newly linked) user and the final redirect.
     * `clearCookie` removes the transaction.
     */
    async finishLogin(
      ctx: FlowContext,
      login: {
        identity: ExternalIdentity
        provider: ProviderInfo
        transaction?: Transaction
        clearCookie: string
      },
      onAuthenticated: (result: AuthenticatedLogin) => Promise<Response | void> | Response | void,
    ): Promise<Response> {
      const { payload, req, request } = ctx
      const { identity, provider, transaction, clearCookie } = login
      const linkUserId = transaction?.linkUserId
      const args = {
        payload,
        req,
        request,
        identity,
        provider,
        usersSlug,
        accountsSlug,
        options: options.users,
      }
      const { user, account, created, linked }: ResolvedUser = linkUserId
        ? await linkIdentity({ ...args, userId: linkUserId })
        : await resolveUser(args)
      const next = safeRedirectPath(transaction?.next, successRedirect)

      const custom = await onAuthenticated({
        payload,
        req,
        request,
        identity,
        account,
        user,
        created,
        linked,
        linking: Boolean(linkUserId),
        next,
        cookies: [clearCookie],
      })
      if (custom) return custom
      // Already signed in: nothing to issue, just go back.
      if (linkUserId) return redirect(next, [clearCookie], 303)

      const session = await createSessionCookie({
        payload,
        req,
        request,
        collectionSlug: usersSlug,
        userId: user.id,
      })
      payload.logger.info({ user: user.id, provider: provider.id }, 'payload-auth: login succeeded')
      return redirect(next, [session.cookie, clearCookie], 303)
    },

    /** The Payload plugin: the accounts collection and, unless `basePath` is `false`, the endpoints. */
    plugin(endpoints: FlowEndpoint[]): Plugin {
      return (config: Config) => {
        usersSlug = options.usersSlug ?? defaultUsersSlug(config)
        if (options.accounts !== false) {
          accountsSlug = ensureLinkedAccountsCollection(config, {
            slug: options.accounts?.slug,
            usersSlug,
          })
        }
        if (basePath === false) return config

        const users = config.collections?.find((collection) => collection.slug === usersSlug)
        if (!users) throw new Error(`payload-auth: users collection "${usersSlug}" not found`)
        if (!users.auth)
          throw new Error(`payload-auth: collection "${usersSlug}" is not auth-enabled`)
        assertSessionsAccepted(users, protocol.hostIssuesSessions)
        users.endpoints = [
          ...(users.endpoints || []),
          ...endpoints.map(({ path, method, handler }) => ({
            path: `${basePath}${path}`,
            method,
            handler: (req: PayloadRequest) =>
              // `PayloadRequest` is typed as a partial `Request`; at runtime it is the Fetch request itself.
              handler(req as unknown as Request, {
                payload: req.payload,
                req,
                id: String(req.routeParams?.[protocol.idParam] ?? ''),
              }),
          })),
        ]
        return config
      }
    },
  }
}
