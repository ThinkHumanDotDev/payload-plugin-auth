import crypto from 'node:crypto'

import type { Payload, PayloadRequest, Plugin } from 'payload'

import { AuthError, isAuthError } from '../core/errors.js'
import { createFlow } from '../core/flow.js'
import { errorRedirectUrl, json, readFormBody, redirect } from '../core/http.js'
import type { Transaction } from '../core/transaction.js'
import type { AuthUser, ExternalIdentity, ProviderInfo } from '../core/types.js'

import { readSignedAssertion } from './assertion.js'
import { samlProfile } from './profile.js'
import type {
  ConnectionContext,
  SamlConnection,
  SamlConnectionResolver,
  SamlOptions,
  SamlProfile,
} from './types.js'

export interface SamlHandlerContext {
  payload: Payload
  req?: PayloadRequest
}

export interface SamlHandlers {
  /** `GET …/connections` → `{ connections: ProviderInfo[] }`. */
  connections(request: Request, ctx: SamlHandlerContext): Promise<Response>
  /** `GET …/:connection/login?next=/path&link=1` → redirect to the IdP with an AuthnRequest. */
  login(request: Request, ctx: SamlHandlerContext & { connectionId: string }): Promise<Response>
  /** `POST …/:connection/acs` (SAMLResponse form post) → session cookie + redirect, or error redirect. */
  acs(request: Request, ctx: SamlHandlerContext & { connectionId: string }): Promise<Response>
  /** `GET …/:connection/metadata` → service-provider metadata XML. */
  metadata(request: Request, ctx: SamlHandlerContext & { connectionId: string }): Promise<Response>
}

export interface Saml {
  plugin: Plugin
  handlers: SamlHandlers
  getConnection(id: string, ctx: ConnectionContext): Promise<SamlConnection | null>
  listConnections(ctx: ConnectionContext): Promise<ProviderInfo[]>
  /** Assertion consumer service URL to register at the IdP. */
  callbackUrl(connection: SamlConnection, ctx: ConnectionContext): string
  /** SP metadata URL (and default entity id). */
  metadataUrl(connection: SamlConnection, ctx: ConnectionContext): string
  /** SP entity id. */
  entityId(connection: SamlConnection, ctx: ConnectionContext): string
  readonly usersSlug: string
  readonly accountsSlug: string
}

export const CONNECTION_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/i

export const connectionInfo = (connection: SamlConnection): ProviderInfo => ({
  id: connection.id,
  name: connection.name,
  type: 'saml',
  icon: connection.icon,
  meta: connection.meta,
})

export function assertConnection(connection: SamlConnection): void {
  if (!CONNECTION_ID_PATTERN.test(connection.id)) {
    throw new Error(
      `payload-auth: connection id "${connection.id}" must match ${CONNECTION_ID_PATTERN}`,
    )
  }
  if (!connection.entryPoint)
    throw new Error(`payload-auth: connection "${connection.id}" needs an entryPoint`)
  const certs = Array.isArray(connection.idpCert) ? connection.idpCert : [connection.idpCert]
  if (certs.length === 0 || certs.some((c) => !c)) {
    throw new Error(`payload-auth: connection "${connection.id}" needs the IdP signing certificate`)
  }
}

const isResolver = (
  connections: SamlOptions['connections'],
): connections is SamlConnectionResolver => !Array.isArray(connections)

/** Nothing but `replayCheck` ties an unsolicited response to one login. */
const replayCheckRequired = (connection: SamlConnection): string =>
  `connection "${connection.id}" allows IdP-initiated login, which needs the replayCheck option`

/** A SAML request id must be an XML NCName: start with a letter or underscore. */
const newRequestId = () => `_${crypto.randomBytes(16).toString('hex')}`

// Type only: the module is an optional peer, loaded lazily.
type NodeSaml = typeof import('@node-saml/node-saml')

let nodeSaml: Promise<NodeSaml> | undefined
async function loadNodeSaml(): Promise<NodeSaml> {
  nodeSaml ??= import('@node-saml/node-saml').catch((error: unknown) => {
    nodeSaml = undefined
    throw new Error(
      'payload-auth: install the optional peer dependency "@node-saml/node-saml" to use the SAML plugin',
      { cause: error },
    )
  })
  return nodeSaml
}

/**
 * Builds the SAML 2.0 service-provider integration: a Payload plugin plus framework-agnostic handlers.
 * SP-initiated login (HTTP-Redirect AuthnRequest, HTTP-POST response) and, per connection, IdP-initiated
 * login. Single logout is not implemented; the SP metadata advertises no SLO endpoint.
 */
export function createSaml(options: SamlOptions): Saml {
  const errorRedirect = options.errorRedirect ?? '/login'
  const flow = createFlow(options, {
    name: 'saml',
    idParam: 'connection',
    defaultBasePath: '/saml',
    // The ACS is a cross-site POST from the IdP; `Lax` cookies are not sent on cross-site POSTs,
    // so the transaction cookie must be `None` (which requires `Secure` on https).
    cookie: (https) => ({ name: 'payload-auth-saml', sameSite: https ? 'None' : 'Lax' }),
    hostIssuesSessions: Boolean(options.onAuthenticated),
  })

  if (Array.isArray(options.connections)) {
    const ids = new Set<string>()
    for (const connection of options.connections) {
      assertConnection(connection)
      if (ids.has(connection.id))
        throw new Error(`payload-auth: duplicate connection id "${connection.id}"`)
      ids.add(connection.id)
      if (connection.allowIdpInitiated && !options.replayCheck)
        throw new Error(`payload-auth: ${replayCheckRequired(connection)}`)
    }
  }

  async function getConnection(id: string, ctx: ConnectionContext): Promise<SamlConnection | null> {
    if (!id) return null
    let connection: SamlConnection | null | undefined
    if (isResolver(options.connections)) {
      connection = await options.connections.get(id, ctx)
      if (connection) assertConnection(connection)
    } else {
      connection = options.connections.find((c) => c.id === id)
    }
    return connection ?? null
  }

  async function listConnections(ctx: ConnectionContext): Promise<ProviderInfo[]> {
    const connections = isResolver(options.connections)
      ? ((await options.connections.list?.(ctx)) ?? [])
      : options.connections
    return connections.map(connectionInfo)
  }

  const endpointUrl = (
    option: SamlOptions['callbackUrl'],
    connection: SamlConnection,
    ctx: ConnectionContext,
    suffix: string,
  ): string => {
    if (typeof option === 'function') return option(connection, ctx)
    if (option) return option
    const url = flow.endpointUrl(ctx, `/${connection.id}/${suffix}`)
    if (url) return url
    throw new Error(
      'payload-auth: set `callbackUrl` and `metadataUrl` when the endpoints are not mounted (basePath: false)',
    )
  }
  const callbackUrl = (connection: SamlConnection, ctx: ConnectionContext) =>
    endpointUrl(options.callbackUrl, connection, ctx, 'acs')
  const metadataUrl = (connection: SamlConnection, ctx: ConnectionContext) =>
    endpointUrl(options.metadataUrl, connection, ctx, 'metadata')
  const entityId = (connection: SamlConnection, ctx: ConnectionContext) =>
    connection.entityId ?? metadataUrl(connection, ctx)

  /** node-saml settings shared by request generation, response validation and metadata. */
  function samlConfig(connection: SamlConnection, ctx: ConnectionContext) {
    return {
      callbackUrl: callbackUrl(connection, ctx),
      entryPoint: connection.entryPoint,
      issuer: entityId(connection, ctx),
      idpCert: connection.idpCert,
      idpIssuer: connection.idpIssuer,
      audience: entityId(connection, ctx),
      privateKey: connection.privateKey,
      publicCert: connection.publicCert,
      decryptionPvk: connection.decryptionPvk,
      identifierFormat:
        connection.identifierFormat === undefined
          ? 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
          : connection.identifierFormat,
      wantAssertionsSigned: connection.wantAssertionsSigned ?? true,
      wantAuthnResponseSigned: connection.wantAuthnResponseSigned ?? false,
      acceptedClockSkewMs: connection.acceptedClockSkewMs ?? 5000,
      maxAssertionAgeMs: connection.maxAssertionAgeMs ?? 0,
      forceAuthn: connection.forceAuthn ?? false,
      disableRequestedAuthnContext: !connection.authnContext,
      authnContext: connection.authnContext,
      signatureAlgorithm: connection.signatureAlgorithm ?? 'sha256',
      digestAlgorithm: connection.digestAlgorithm ?? 'sha256',
      logoutUrl: connection.logoutUrl,
    }
  }

  async function fail(
    ctx: SamlHandlerContext & {
      request: Request
      connectionId?: string
      transaction?: Transaction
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
      connectionId: ctx.connectionId,
      transaction: ctx.transaction,
      cookies,
    })
    if (custom) return custom
    return redirect(errorRedirectUrl(errorRedirect, code), cookies, 303)
  }

  const handlers: SamlHandlers = {
    async connections(request, { payload, req }) {
      return json({ connections: await listConnections({ payload, req, request }) })
    },

    async login(request, { payload, req, connectionId }) {
      const ctx = { payload, req, request, connectionId }
      const connection = await getConnection(connectionId, ctx)
      if (!connection) return fail(ctx, 'provider_unknown', [], new AuthError('provider_unknown'))

      try {
        const target = await flow.startLogin(ctx)
        const { SAML } = await loadNodeSaml()
        const requestId = newRequestId()
        const saml = new SAML({ ...samlConfig(connection, ctx), generateUniqueId: () => requestId })
        const location = await saml.getAuthorizeUrlAsync(connection.id, undefined, {})
        const cookie = await flow.transactions(ctx).issue({
          ...target,
          provider: connection.id,
          requestId,
        })
        return redirect(location, [cookie])
      } catch (error) {
        if (isAuthError(error)) return fail(ctx, error.code, [], error)
        payload.logger.error(
          {
            err: error instanceof Error ? error.message : String(error),
            connection: connection.id,
          },
          'payload-auth: could not build the SAML request',
        )
        return fail(ctx, 'exchange_failed', [], error)
      }
    },

    async acs(request, { payload, req, connectionId }) {
      const store = flow.transactions({ payload, req, request })
      const clear = store.clear()
      const stored = await store.read(request)
      // A cookie of another connection belongs to another login; only the mismatch matters here.
      const transaction = stored?.provider === connectionId ? stored : undefined
      const ctx = { payload, req, request, connectionId, transaction }
      const connection = await getConnection(connectionId, ctx)
      if (!connection)
        return fail(ctx, 'provider_unknown', [clear], new AuthError('provider_unknown'))

      if (stored && !transaction) {
        return fail(ctx, 'state_mismatch', [clear], new AuthError('state_mismatch'))
      }
      if (!transaction && !connection.allowIdpInitiated) {
        return fail(ctx, 'state_mismatch', [clear], new AuthError('state_mismatch'))
      }
      if (!transaction && !options.replayCheck) {
        // Connections from a resolver are only known now; static ones were refused at startup.
        const error = new Error(replayCheckRequired(connection))
        payload.logger.error({ connection: connection.id }, `payload-auth: ${error.message}`)
        return fail(ctx, 'exchange_failed', [clear], error)
      }
      const requestId =
        typeof transaction?.requestId === 'string' ? transaction.requestId : undefined

      const body = await readFormBody(request)
      if (!body.SAMLResponse)
        return fail(ctx, 'state_mismatch', [clear], new AuthError('state_mismatch'))

      try {
        const { SAML, ValidateInResponseTo } = await loadNodeSaml()
        const config = samlConfig(connection, ctx)
        const saml = new SAML({
          ...config,
          // Solicited responses must answer our request (the id travels in the sealed cookie);
          // unsolicited ones are accepted only when the connection allows IdP-initiated login, and
          // then only without an `InResponseTo` we never issued.
          validateInResponseTo: requestId
            ? ValidateInResponseTo.always
            : ValidateInResponseTo.ifPresent,
          cacheProvider: {
            saveAsync: async () => null,
            getAsync: async (key: string) =>
              requestId && key === requestId ? new Date().toISOString() : null,
            removeAsync: async () => null,
          },
        })
        const { profile, loggedOut } = await saml.validatePostResponseAsync(body)
        if (loggedOut || !profile) throw new AuthError('exchange_failed')
        const samlProfileValue = profile as unknown as SamlProfile
        // node-saml checks the issuer of logout messages only; a signed assertion from an unexpected
        // issuer (a shared IdP key across tenants, say) is still refused here.
        if (connection.idpIssuer && samlProfileValue.issuer !== connection.idpIssuer) {
          throw new Error(
            `Unexpected SAML issuer: expected ${connection.idpIssuer}, received ${String(samlProfileValue.issuer)}`,
          )
        }

        const assertion = readSignedAssertion(samlProfileValue)
        if (!requestId && assertion.solicited) {
          throw new Error('Unsolicited response carries an assertion that answers a request')
        }
        if (options.replayCheck) {
          // The assertion is accepted for the clock skew beyond its expiry, so it must be remembered too.
          const expiresAt = new Date(assertion.expiresAt.getTime() + config.acceptedClockSkewMs)
          if (!(await options.replayCheck(assertion.id, expiresAt, ctx))) {
            throw new AuthError('state_mismatch')
          }
        }

        const result = connection.profile
          ? await connection.profile(samlProfileValue)
          : samlProfile(connection, samlProfileValue)
        if (!result.providerAccountId) throw new Error('profile() returned no providerAccountId')
        const identity: ExternalIdentity = {
          provider: connection.id,
          providerAccountId: String(result.providerAccountId),
          email: result.email || undefined,
          emailVerified: result.emailVerified === true,
          name: result.name || undefined,
          picture: result.picture || undefined,
          raw: result.raw ?? {},
        }

        return await flow.finishLogin(
          ctx,
          { identity, provider: connectionInfo(connection), transaction, clearCookie: clear },
          ({ account: _account, ...result }) =>
            options.onAuthenticated?.({
              ...result,
              user: result.user as AuthUser,
              connection,
              profile: samlProfileValue,
            }),
        )
      } catch (error) {
        if (isAuthError(error)) {
          payload.logger.warn(
            { code: error.code, connection: connection.id },
            'payload-auth: SAML login refused',
          )
          return fail(ctx, error.code, [clear], error)
        }
        payload.logger.error(
          {
            err: error instanceof Error ? error.message : String(error),
            connection: connection.id,
          },
          'payload-auth: SAML response rejected',
        )
        return fail(ctx, 'exchange_failed', [clear], error)
      }
    },

    async metadata(request, { payload, req, connectionId }) {
      const ctx = { payload, req, request, connectionId }
      const connection = await getConnection(connectionId, ctx)
      if (!connection) return json({ error: 'Unknown connection' }, { status: 404 })
      const { generateServiceProviderMetadata } = await loadNodeSaml()
      const config = samlConfig(connection, ctx)
      const xml = generateServiceProviderMetadata({
        issuer: config.issuer,
        callbackUrl: config.callbackUrl,
        identifierFormat: config.identifierFormat,
        wantAssertionsSigned: config.wantAssertionsSigned,
        decryptionPvk: connection.decryptionPvk,
        decryptionCert: connection.decryptionCert ?? null,
        privateKey: connection.privateKey,
        publicCerts: connection.publicCert ?? null,
        signatureAlgorithm: config.signatureAlgorithm,
        digestAlgorithm: config.digestAlgorithm,
      })
      return new Response(xml, {
        headers: {
          'content-type': 'application/samlmetadata+xml; charset=utf-8',
          'cache-control': 'no-store',
        },
      })
    },
  }

  const plugin = flow.plugin([
    { path: '/connections', method: 'get', handler: handlers.connections },
    {
      path: '/:connection/login',
      method: 'get',
      handler: (request, { id, ...ctx }) => handlers.login(request, { ...ctx, connectionId: id }),
    },
    {
      path: '/:connection/acs',
      method: 'post',
      handler: (request, { id, ...ctx }) => handlers.acs(request, { ...ctx, connectionId: id }),
    },
    {
      path: '/:connection/metadata',
      method: 'get',
      handler: (request, { id, ...ctx }) =>
        handlers.metadata(request, { ...ctx, connectionId: id }),
    },
  ])

  return {
    plugin,
    handlers,
    getConnection,
    listConnections,
    callbackUrl,
    metadataUrl,
    entityId,
    get usersSlug() {
      return flow.usersSlug
    },
    get accountsSlug() {
      return flow.accountsSlug
    },
  }
}

/** Shorthand for `createSaml(options).plugin`. */
export const samlPlugin = (options: SamlOptions): Plugin => createSaml(options).plugin
