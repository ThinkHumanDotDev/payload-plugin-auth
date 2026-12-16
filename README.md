<h1 align="center">@thinkhuman/payload-plugin-auth</h1>

<p align="center">
  Single sign-on for <a href="https://payloadcms.com">Payload CMS 3</a>: OAuth 2.0 / OpenID Connect and SAML 2.0, with linked accounts, provider presets and database-backed connections for multi-tenant apps.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@thinkhuman/payload-plugin-auth"><img src="https://img.shields.io/npm/v/@thinkhuman/payload-plugin-auth.svg" alt="npm version"></a>
  <a href="https://github.com/ThinkHumanDotDev/payload-plugin-auth/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ThinkHumanDotDev/payload-plugin-auth/ci.yml?branch=main" alt="CI status"></a>
  <a href="https://github.com/ThinkHumanDotDev/payload-plugin-auth/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>

## What you get

- **`@thinkhuman/payload-plugin-auth/oauth`** — OAuth 2.0 and OpenID Connect sign-in: authorization code flow
  with PKCE, discovery, ID-token verification, UserInfo, RP-initiated logout. Presets for GitHub, Google,
  Microsoft Entra ID, GitLab, Discord, Cloudflare Access, any OIDC issuer and any plain OAuth 2.0 server.
- **`@thinkhuman/payload-plugin-auth/saml`** — SAML 2.0 service provider: SP-initiated login (HTTP-Redirect),
  optional IdP-initiated login, HTTP-POST assertion consumer, SP metadata, IdP metadata parsing.
- **`@thinkhuman/payload-plugin-auth/admin`** — sign-in buttons for Payload's admin login page.
- **`@thinkhuman/payload-plugin-auth`** (core) — a `linked accounts` collection (`provider + providerAccountId →
user`, many per user), Payload session issuance that is indistinguishable from a password login, identity →
  user resolution with hooks (match account → link by verified email → provision), sealed transaction cookies.

Providers and connections can be a static list **or an async resolver**, so a hosted product can keep one
SSO connection per customer organization in a collection and resolve it at request time.

The handlers are plain Fetch `Request → Response` functions. The plugins mount them as Payload endpoints;
you can also mount them yourself (Next.js route handlers, rate limiting, custom paths).

## Install

```sh
pnpm add @thinkhuman/payload-plugin-auth
# SAML only:
pnpm add @node-saml/node-saml
```

Requires Payload `^3.0.0` and Node `^22.23.4 || >=24.22.1`, the range Payload 3.92 supports.

## Quick start

```ts
// payload.config.ts
import { buildConfig } from 'payload'
import { github, google, oauthPlugin, oidc } from '@thinkhuman/payload-plugin-auth/oauth'
import { samlPlugin } from '@thinkhuman/payload-plugin-auth/saml'

export default buildConfig({
  serverURL: 'https://app.example.com',
  collections: [Users],
  plugins: [
    oauthPlugin({
      providers: [
        github({
          clientId: process.env.GITHUB_CLIENT_ID!,
          clientSecret: process.env.GITHUB_CLIENT_SECRET!,
        }),
        google({
          clientId: process.env.GOOGLE_CLIENT_ID!,
          clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
        }),
        oidc({
          id: 'okta',
          name: 'Okta',
          issuer: 'https://acme.okta.com',
          clientId: process.env.OKTA_CLIENT_ID!,
          clientSecret: process.env.OKTA_CLIENT_SECRET!,
        }),
      ],
    }),
    samlPlugin({
      connections: [
        {
          id: 'corp',
          name: 'Corp SSO',
          entryPoint: 'https://idp.example.com/sso/saml',
          idpCert: process.env.CORP_IDP_CERT!,
          idpIssuer: 'https://idp.example.com/metadata',
        },
      ],
    }),
  ],
})
```

With the defaults, the plugins add these endpoints to the users collection (`/api/users/...`):

| Method | Path                              | What it does                                                            |
| ------ | --------------------------------- | ----------------------------------------------------------------------- |
| GET    | `/oauth/providers`                | `{ providers: [{ id, name, type, icon, meta }] }` for the login page    |
| GET    | `/oauth/:provider/login?next=/p`  | Redirects to the provider (add `&link=1` to link to the signed-in user) |
| GET    | `/oauth/:provider/callback`       | Redirect URI to register at the provider                                |
| POST   | `/oauth/logout`                   | Revokes the session; answers with the provider's end-session URL        |
| GET    | `/saml/connections`               | `{ connections: [...] }`                                                |
| GET    | `/saml/:connection/login?next=/p` | Redirects to the IdP with an AuthnRequest                               |
| POST   | `/saml/:connection/acs`           | Assertion consumer service (register at the IdP)                        |
| GET    | `/saml/:connection/metadata`      | Service-provider metadata (also the default entity id)                  |

A login page is as simple as:

```tsx
const { providers } = await fetch('/api/users/oauth/providers').then((r) => r.json())
providers.map((p) => (
  <a href={`/api/users/oauth/${p.id}/login?next=/dashboard`}>Continue with {p.name}</a>
))
```

Successful logins set the regular Payload auth cookie and redirect to `next` (same-origin paths only).
Failures redirect to `errorRedirect` (default `/login`) with `?error=<code>`; see
[Error codes](#error-codes).

## Admin login page

Payload's login page shows the buttons once the component is registered:

```ts
admin: {
  components: {
    beforeLogin: ['@thinkhuman/payload-plugin-auth/admin#LoginButtons'],
  },
},
plugins: [oauthPlugin({ providers, errorRedirect: '/admin/login' })],
```

Run `payload generate:importmap` afterwards. Each provider from `GET /oauth/providers` gets a "Sign in with …"
link that returns to the admin page the user asked for. `errorRedirect` sends failed logins back to this
page, where `?error=<code>` appears as a message.

Options go into `clientProps`:

```ts
beforeLogin: [
  {
    path: '@thinkhuman/payload-plugin-auth/admin#LoginButtons',
    clientProps: {
      messages: { invitation_required: 'Ask an administrator for an invitation.' },
      hidePasswordForm: true,
    },
  },
],
```

| Prop               | Default  | Notes                                                                                        |
| ------------------ | -------- | -------------------------------------------------------------------------------------------- |
| `basePath`         | `/oauth` | Same as the plugin's `basePath`                                                              |
| `icons`            | `{}`     | React nodes by the provider's `icon` (`github`, `google`, ...)                               |
| `messages`         | `{}`     | Texts by error code, also for codes your hooks throw                                         |
| `hidePasswordForm` | `false`  | Only hides the form. [Refuse password logins](#single-sign-on-only) on the server as well    |

While the users collection is empty, Payload shows its create-first-user screen instead of the login page. To
create the first account through a provider, open `/api/users/oauth/<provider>/login?next=/admin` directly.

## How identities become users

1. A linked account with the same `(provider, providerAccountId)` → that user.
2. Otherwise a user with the same email, **only if both sides verified it**:
   - the provider asserted the email as verified (`email_verified` for OIDC, the primary verified email
     for GitHub, `emailVerified` on a SAML connection); if not, the login ends with `email_unverified`;
   - the existing user is verified (`auth.verify` on the users collection); if not, it ends with
     `link_required`. Otherwise somebody could sign up with another person's address and keep access to
     the account after its real owner signs in.

   Collections without `auth.verify` cannot tell, so they never link by email unless you set
   `linkByVerifiedEmail: true`. Do that only when nobody can register an address they do not own, for
   example when administrators create every user. A function replaces both checks, see
   [Protecting administrator accounts](#protecting-administrator-accounts). Signed-in users can always
   link explicitly, see below.
3. Otherwise, when `autoProvision` allows it, a new user is created (`email`, `name`, a random password)
   plus whatever `mapNewUser` returns, and the account is linked. With `auth.verify`, the user starts
   verified when the provider verified the email. Otherwise Payload sends its verification email and
   logins end with `user_unverified` until the user confirms.

Every step has a hook (`users` option, shared by both plugins):

```ts
oauthPlugin({
  providers,
  users: {
    autoProvision: ({ provider }) => provider.meta?.jit !== false,
    // true, false or a function that replaces the default checks, see step 2
    linkByVerifiedEmail: ({ identity }) => identity.emailVerified && ownDomain(identity.email),
    mapNewUser: ({ identity }) => ({ roles: ['member'], avatarUrl: identity.picture }),
    beforeProvision: async ({ payload, identity }) => {
      // Throw to refuse with your own code → /login?error=invitation_required
      if (!(await hasInvitation(payload, identity.email)))
        throw new AuthError('invitation_required')
    },
    afterProvision: async ({ payload, user, identity }) => acceptInvitation(payload, user),
    afterLogin: async ({ user }) => audit('login', user.id),
  },
  onAuthenticated: async ({ user, next, cookies }) => {
    // Return a Response to take over, e.g. a second factor before the session is issued.
    if (user.twoFactorEnabled) return Response.redirect(`/login?two_factor=1&next=${next}`, 303)
  },
})
```

Sessions follow the same rules as Payload's own login: locked users are refused, and the users
collection's `beforeLogin` and `afterLogin` hooks run. Throw in `beforeLogin` to keep a user out however they
sign in.

Signed-in users can **link** another identity: send them to `/oauth/:provider/login?link=1&next=/settings`.
The callback attaches the identity to their account (refusing identities that belong to someone else with
`account_in_use`) and redirects without issuing a new session. Use `listAccounts` / `unlinkAccount` from the
core to build the settings UI; decide yourself whether the last sign-in method may be removed.

### Protecting administrator accounts

Linking by email trusts every provider equally. When a public provider (Discord, GitHub) sits next to a
company identity provider, whoever controls an administrator's address at the public one can sign in as that
administrator. Refuse it with a function:

```ts
linkByVerifiedEmail: ({ identity, user }) => {
  const { role, _verified } = user as User // your generated Payload type
  if (identity.provider === 'discord' && role === 'admin') return false
  // A function replaces the default checks, so it has to repeat them.
  return identity.emailVerified && _verified === true
},
```

- **The function replaces the default checks**, it does not add to them. One that looks only at the role links
  unverified emails for everyone else. Leave out `_verified` only when the collection has no `auth.verify`
  _and_ nobody can register an address they do not own.
- Returning `false` ends the login with `email_unverified`. No second account is created, because emails are
  unique in the users collection.
- An administrator can still link such a provider on purpose: sign in another way, then open
  `/oauth/:provider/login?link=1`. That flow does not compare emails.
- `findUser` runs before this check and links whatever user it returns, so it needs the same care.
- Linked accounts are matched first. A guard added later does not undo existing links; delete those rows from
  the linked-accounts collection.

### Single sign-on only

To turn password login off, refuse Payload's password operations on the users collection. Single sign-on does
not use them:

```ts
hooks: {
  beforeOperation: [
    ({ operation, req }) => {
      if (['login', 'forgotPassword', 'resetPassword'].includes(operation)) throw new Forbidden(req.t)
    },
  ],
},
```

Do not use `auth.disableLocalStrategy` for this: Payload then rejects its own sessions, so the plugins refuse to
start. The exception is a host that issues its own session in `onAuthenticated` and reads it with a custom
[auth strategy](https://payloadcms.com/docs/authentication/custom-strategies).

## OAuth / OIDC

### `oauthPlugin(options)` / `createOAuth(options)`

| Option                  | Default                                                   | Notes                                                                                                                                                                    |
| ----------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `providers`             | —                                                         | `OAuthProvider[]` or `{ get(id, ctx), list?(ctx) }` resolver                                                                                                             |
| `usersSlug`             | `config.admin.user` or `users`                            | Auth-enabled collection                                                                                                                                                  |
| `accounts`              | `{ slug: 'auth-accounts' }`                               | Linked-accounts collection; `false` to register it yourself with `linkedAccountsCollection()`                                                                            |
| `basePath`              | `/oauth`                                                  | Endpoint prefix on the users collection; `false` to mount `handlers` yourself                                                                                            |
| `redirectUri`           | `${serverURL}${api}/${users}${basePath}/${id}/callback`   | String or `(provider, ctx) => string`; must match what is registered at the provider                                                                                     |
| `successRedirect`       | `/`                                                       | Destination when no `next` was given                                                                                                                                     |
| `errorRedirect`         | `/login`                                                  | Gets `?error=<code>`                                                                                                                                                     |
| `postLogoutRedirectUri` | `${serverURL}/`                                           | Where RP-initiated logout returns to                                                                                                                                     |
| `cookie`                | `{ name: 'payload-auth-tx', path: '/', ttlSeconds: 600 }` | Transaction cookie; `secure` defaults to `true` on https                                                                                                                 |
| `secret`                | Payload secret                                            | Key for the transaction cookie                                                                                                                                           |
| `allowLinking`          | `true`                                                    | Whether `?link=1` is honoured                                                                                                                                            |
| `tokens`                | —                                                         | Keep provider tokens, see [Provider tokens](#provider-tokens)                                                                                                            |
| `users`                 | `{}`                                                      | Resolution hooks, see above                                                                                                                                              |
| `onAuthenticated`       | —                                                         | `(ctx) => Response \| void` before the session is issued                                                                                                                 |
| `onError`               | —                                                         | `(ctx) => Response \| void` instead of the error redirect; `ctx.transaction` is set when the cookie was readable (linking: `transaction.linkUserId`, `transaction.next`) |

`createOAuth` returns `{ plugin, handlers, getProvider, listProviders, redirectUri, getAccessToken }`. `handlers.login`,
`callback`, `providers` and `logout` take `(request, { payload, req?, providerId })` and return a `Response`,
so you can mount them under your own routes with your own rate limiting:

```ts
// app/api/auth/oauth/[provider]/callback/route.ts (Next.js)
export const GET = (request: Request, { params }) =>
  oauth.handlers.callback(request, {
    payload: await getPayload({ config }),
    providerId: params.provider,
  })
```

### `OAuthProvider`

| Field                                                                                            | Notes                                                                                |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| `id`, `name`, `type: 'oidc' \| 'oauth2'`                                                         | `id` is used in URLs and stored on accounts                                          |
| `clientId`, `clientSecret?`                                                                      | Public clients omit the secret (`clientAuth: 'none'`)                                |
| `issuer`                                                                                         | OIDC discovery (`/.well-known/openid-configuration`)                                 |
| `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint?`, `jwksUri?`, `endSessionEndpoint?` | Explicit endpoints for servers without discovery                                     |
| `scopes`                                                                                         | Default `openid email profile` for OIDC                                              |
| `pkce`                                                                                           | Default `true` (S256)                                                                |
| `clientAuth`                                                                                     | `client_secret_basic` (default with a secret), `client_secret_post`, `none`          |
| `authorizationParams`                                                                            | Extra parameters (`prompt`, `hd`, `access_type`, ...)                                |
| `profile(ctx)`                                                                                   | Maps `{ tokens, claims, userinfo, fetchJson }` to an identity. Required for `oauth2` |
| `allowInsecureRequests`                                                                          | Accept `http://` endpoints (default: outside `NODE_ENV=production`)                  |
| `icon`, `meta`                                                                                   | Passed through to `listProviders()` and hooks                                        |

### Presets

| Preset                                | Type   | Notes                                                                                  |
| ------------------------------------- | ------ | -------------------------------------------------------------------------------------- |
| `github({ clientId, clientSecret })`  | oauth2 | Primary verified email from `/user/emails` (`user:email` scope); works for GitHub Apps |
| `google({ clientId, clientSecret })`  | oidc   | `authorizationParams: { hd: 'example.com' }` to restrict the domain                    |
| `microsoft({ ..., tenant })`          | oidc   | Needs a tenant id (multi-tenant aliases have no stable issuer)                         |
| `gitlab({ ..., baseUrl? })`           | oidc   | gitlab.com or self-managed                                                             |
| `discord({ clientId, clientSecret })` | oauth2 | `identify email`                                                                       |
| `cloudflareAccess({ ..., teamDomain })` | oidc | `teamDomain: 'acme.cloudflareaccess.com'`. Cloudflare documents no `email_verified` claim; without it emails count as unverified, so linking by email needs a `linkByVerifiedEmail` function |
| `oidc({ id, name, issuer, ... })`     | oidc   | Keycloak, Authentik, Okta, Auth0, Zitadel, Dex, Entra ID, ...                          |
| `oauth2({ ..., profile })`            | oauth2 | Anything with authorization + token endpoints                                          |

Every preset accepts `id` and `name` overrides so the same provider can be registered twice.

### Provider tokens

Tokens are dropped after the login unless you opt in per provider. Then you can call the provider's API on the
user's behalf later:

```ts
export const oauth = createOAuth({
  providers: [discord({ clientId, clientSecret, scopes: ['identify', 'email', 'guilds'] })],
  tokens: { persist: ['discord'], secret: process.env.TOKEN_ENCRYPTION_KEY },
})

const token = await oauth.getAccessToken({ payload, userId: user.id, provider: 'discord' })
```

- The access token, refresh token, expiry and scope are stored on the linked account in one field, encrypted
  with `A256GCM`. No API returns its value (GraphQL lists the field, always `null`). It is a new column, so
  SQL databases need a migration.
- `secret` is the Payload secret by default. To rotate it, pass `[newSecret, oldSecret]` and drop the old one
  when every user has signed in or refreshed since. Tokens that no longer decrypt count as missing.
- `getAccessToken` refreshes an expired token and stores the rotated refresh token. It throws an `AuthError`
  with `reauthorization_required` when there is no usable token or the provider rejects the refresh (which also
  clears the stored tokens): send the user through the provider's login again. Any other error is temporary or a
  configuration problem, and keeps the tokens.
- Simultaneous calls in one process share one refresh. With several processes, pass
  `lock: (key, refresh) => …` to hold a shared lock around `refresh()`. Without it, a process that loses the
  race uses the winner's tokens, but some providers revoke all tokens when a refresh token is used twice.
- Some providers return a refresh token only on request (Google: `access_type: 'offline'` in
  `authorizationParams`; many others: the `offline_access` scope).
- Unlinking an account deletes its tokens. They are not revoked at the provider.

### Database-backed providers (multi-tenant)

```ts
const oauth = createOAuth({
  providers: {
    async get(id, { payload }) {
      const conn = await findConnection(payload, id) // your collection
      return (
        conn &&
        oidc({
          id,
          name: conn.name,
          issuer: conn.issuer,
          clientId: conn.clientId,
          clientSecret: decrypt(conn.secret),
          meta: { organization: conn.organization },
        })
      )
    },
    async list({ payload }) {
      return instanceWideProviders // what the public login page shows
    },
  },
  users: {
    mapNewUser: ({ provider }) => ({
      organizations: [{ organization: provider.meta?.organization, role: 'member' }],
    }),
  },
})
```

Configurations are cached per client registration; a changed secret or issuer is picked up on the next
request, and a failed token exchange triggers rediscovery.

## SAML

### `samlPlugin(options)` / `createSaml(options)`

Same shape as the OAuth options (`connections` instead of `providers`, `callbackUrl` / `metadataUrl`
instead of `redirectUri`, `replayCheck`). `createSaml` returns `{ plugin, handlers, getConnection,
listConnections, callbackUrl, metadataUrl, entityId }`.

### `SamlConnection`

| Field                                              | Notes                                                                            |
| -------------------------------------------------- | -------------------------------------------------------------------------------- |
| `id`, `name`                                       |                                                                                  |
| `entryPoint`                                       | IdP SSO URL (HTTP-Redirect binding)                                              |
| `idpCert`                                          | IdP signing certificate(s), PEM or bare base64                                   |
| `idpIssuer?`                                       | Expected `Issuer` of responses                                                   |
| `entityId?`                                        | SP entity id; default: the metadata URL                                          |
| `privateKey?`, `publicCert?`                       | Sign AuthnRequests and metadata                                                  |
| `decryptionPvk?`, `decryptionCert?`                | Encrypted assertions                                                             |
| `identifierFormat?`                                | Default `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`; `null` to omit |
| `wantAssertionsSigned` / `wantAuthnResponseSigned` | Defaults `true` / `false`                                                        |
| `acceptedClockSkewMs`, `maxAssertionAgeMs`         | Defaults 5000 / 0                                                                |
| `allowIdpInitiated`                                | Default `false`; needs `replayCheck`                                             |
| `attributes`                                       | Attribute names per identity field, merged over the built-in list                |
| `emailVerified`                                    | Default `true` (the IdP is authoritative); `false` disables linking by email     |
| `profile(profile)`                                 | Replace the attribute mapping                                                    |

`parseIdpMetadata(xml)` turns an IdP metadata document into `{ entityId, entryPoint, certificates,
logoutUrl, nameIdFormats }` for an admin UI that accepts metadata by URL or paste.

### Security notes

- Solicited responses must carry the `InResponseTo` of the request this server issued; the request id
  travels in a sealed cookie (`payload-auth-saml`, `SameSite=None; Secure` on https because the ACS is a
  cross-site POST). IdP-initiated responses are accepted only when the connection allows them and only
  when neither the response nor its signed assertion carries an `InResponseTo`.
- Signatures (assertion and/or response), audience, `NotBefore`/`NotOnOrAfter`, subject confirmation and
  issuer are validated by `@node-saml/node-saml`; the plugin adds the issuer check for login responses.
- `replayCheck(assertionId, expiresAt)` refuses an assertion that was used before. It is **required** for
  connections with `allowIdpInitiated`, where nothing else stops a captured response from being posted
  again, and recommended for all others. Check and store in one atomic step shared by all processes:

  ```ts
  replayCheck: async (id, expiresAt) =>
    (await redis.set(`saml:${id}`, '1', 'PXAT', expiresAt.getTime(), 'NX')) === 'OK',
  ```

- Single logout is not implemented.

## Core API

```ts
import {
  AuthError, // throw in hooks: new AuthError('invitation_required')
  linkedAccountsCollection, // register the accounts collection yourself
  createSessionCookie,
  revokeSession,
  expiredSessionCookie, // Payload sessions
  resolveUser,
  linkIdentity,
  listAccounts,
  unlinkAccount, // identity ↔ user
  createTransactionStore,
  seal,
  openSealed, // sealed cookies
  safeRedirectPath,
  readCookie,
  serializeCookie,
} from '@thinkhuman/payload-plugin-auth'
```

The accounts collection (`auth-accounts`) has `user`, `provider`, `providerAccountId`, `email`, `name`,
`lastLoginAt` and a unique index on `(provider, providerAccountId)`. Default access: users read and delete
(unlink) their own rows; nothing is writable through the API.

## Testing and local development

`@thinkhuman/payload-plugin-auth/testing` has a small OpenID Connect provider for integration tests of your
hooks, and for signing in locally without production credentials. **It signs in whoever asks: use it for tests
and local development only.** It listens on `127.0.0.1`.

```ts
import { startMockIssuer } from '@thinkhuman/payload-plugin-auth/testing'

const issuer = await startMockIssuer({
  port: 4444,
  clientId: 'dev',
  clientSecret: 'dev-secret',
  redirectUri: 'http://localhost:3000/api/users/oauth/oidc/callback',
  user: { sub: 'dev-owner', email: 'owner@example.com', email_verified: true },
})
// oidc({ issuer: 'http://127.0.0.1:4444', clientId: 'dev', clientSecret: 'dev-secret' })
```

Every option is optional: without them the port and secret are random and any redirect URI is accepted. Set
`redirectUri` for local development, or any page open in your browser can have a code sent to itself. In
tests, `setUser()` changes who signs in next, `tokenRequests()` and `lastAuthorizeQuery()` show what the
client sent, and `close()` stops the server.

## Error codes

| Code                    | Meaning                                                            |
| ----------------------- | ------------------------------------------------------------------ |
| `provider_unknown`      | No provider/connection with that id, or linking is disabled        |
| `state_mismatch`        | Transaction cookie missing, expired, forged or for another request |
| `access_denied`         | The provider returned an authorization error                       |
| `exchange_failed`       | Token exchange, assertion validation or profile retrieval failed   |
| `email_missing`         | No email released                                                  |
| `email_unverified`      | Existing user with that email, email not asserted verified         |
| `link_required`         | Existing user with that email whose own email is not verified      |
| `user_unverified`       | `auth.verify` is on and the user has not confirmed their email     |
| `account_locked`        | Payload locked the user after failed password logins               |
| `login_refused`         | A `beforeLogin` hook of the users collection threw                 |
| `provisioning_disabled` | No matching user and `autoProvision` is off                        |
| `reauthorization_required` | `getAccessToken` only: sign in with the provider again            |
| `account_in_use`        | Linking: identity belongs to another user                          |
| `not_signed_in`         | Linking requested without a session                                |

`authErrorMessage(code)` gives a default message; hosts usually map codes to their own copy.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). If this package is
useful to you, consider [sponsoring its development](https://github.com/sponsors/EggsLeggs).

## License

[MIT](LICENSE)
