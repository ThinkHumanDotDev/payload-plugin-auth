/**
 * An OpenID Connect provider for integration tests and local development. It signs in whoever asks:
 * never run it where anybody else can reach it.
 *
 * ```ts
 * import { startMockIssuer } from '@thinkhuman/payload-plugin-auth/testing'
 *
 * const issuer = await startMockIssuer({ user: { sub: '1', email: 'a@example.com', email_verified: true } })
 * oidc({ id: 'mock', name: 'Mock', issuer: issuer.issuer, clientId: issuer.clientId, clientSecret: issuer.clientSecret })
 * ```
 */
export {
  type MockIssuer,
  type MockIssuerOptions,
  type MockUser,
  startMockIssuer,
} from './mock-issuer.js'
