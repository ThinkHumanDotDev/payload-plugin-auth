/**
 * OAuth 2.0 / OpenID Connect sign-in for Payload.
 *
 * ```ts
 * import { oauthPlugin, github, google, oidc } from '@thinkhuman/payload-plugin-auth/oauth'
 *
 * plugins: [
 *   oauthPlugin({
 *     providers: [
 *       github({ clientId, clientSecret }),
 *       google({ clientId, clientSecret }),
 *       oidc({ id: 'okta', name: 'Okta', issuer: 'https://acme.okta.com', clientId, clientSecret }),
 *     ],
 *   }),
 * ]
 * ```
 */
export { getConfiguration, resetConfiguration } from './client.js'
export {
  createOAuth,
  type HandlerContext,
  type OAuth,
  type OAuthHandlers,
  oauthPlugin,
  providerInfo,
} from './oauth.js'
export {
  cloudflareAccess,
  discord,
  github,
  gitlab,
  google,
  microsoft,
  oauth2,
  oidc,
  oidcProfile,
} from './providers/index.js'
export type {
  AccessTokenArgs,
  AuthenticatedContext,
  ClientAuthMethod,
  OAuthErrorContext,
  OAuthOptions,
  OAuthProvider,
  OAuthProviderResolver,
  OAuthProviders,
  OAuthTokens,
  ProfileContext,
  ProfileResult,
  ProviderContext,
  TokenOptions,
} from './types.js'
