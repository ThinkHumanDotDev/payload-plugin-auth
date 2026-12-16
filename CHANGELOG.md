# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org).

## [Unreleased]

### Added

- `tokens` option of the OAuth plugin: keeps provider tokens encrypted on linked accounts, and `getAccessToken()`
  returns a valid one, refreshing it when needed (#24). Off by default; turning it on adds a field to the
  linked-accounts collection.
- `./admin` entry point with `LoginButtons`, sign-in buttons and error messages for Payload's login page (#22).
- `./testing` entry point with `startMockIssuer()`, an OpenID Connect provider for integration tests and local
  development (#23).
- `cloudflareAccess()` preset for Cloudflare Access SaaS applications (#25).
- README section on keeping public providers from linking into administrator accounts (#26).

### Changed

- **Breaking:** an identity links to an existing user by email only when that user's own email is verified
  (`auth.verify`). Collections without `auth.verify` need `linkByVerifiedEmail: true` to link by email. Refused
  logins end with the new code `link_required`.
- **Breaking:** the plugins refuse to start when the users collection sets `auth.disableLocalStrategy` and
  `onAuthenticated` is not set. Current Payload versions reject the sessions of such collections, so logins ended
  signed out. The README shows how to turn password login off instead.
- **Breaking:** SAML connections with `allowIdpInitiated` need the `replayCheck` option.

### Fixed

- Single sign-on works in collections with `auth.verify`: users whose provider verified their email are created as
  verified and get no verification email. Logins of unverified users end with the new code `user_unverified` instead
  of a session that Payload rejects.
- Single sign-on applies the users collection's login rules: `beforeLogin` and `afterLogin` hooks run, and users
  locked by `maxLoginAttempts` are refused. New codes: `login_refused` and `account_locked`.
- A first login that fails halfway no longer leaves a user behind that blocks later logins, and simultaneous first
  logins of one identity end up at the same user.
- Identities resolve in users collections without an `email` field.
- SAML: `onError` receives the `transaction`, as documented and as the OAuth plugin does.
- OpenID Connect: an email from UserInfo is no longer treated as verified because the ID token verified a different
  one.
- SAML: an assertion that answers a login request is no longer accepted as IdP-initiated when the `InResponseTo` of
  the surrounding response is removed. `replayCheck` now also covers the accepted clock skew, and assertions without
  an id or expiry are refused.

## [0.2.0] - 2026-11-01

### Changed

- **Breaking:** requires Node `^22.23.4 || >=24.22.1`, matching Payload 3.92. Node 20 reached end of life in April 2026
  and Payload no longer supports it.

### Fixed

- SAML: IdP metadata parses with `@xmldom/xmldom` 0.9, which reports fatal errors by throwing; malformed metadata is
  rejected as invalid instead of failing unexpectedly (#11).

## [0.1.0] - 2026-10-06

### Added

- `linkByVerifiedEmail` accepts a function that decides per login whether an existing user with the same
  email may be linked (tenants with verified domains).
- `onError` receives the transaction of a failed callback (`transaction.linkUserId`, `transaction.next`) so
  hosts can send a signed-in user who was linking an account back to where they started.

- Core: `linkedAccountsCollection`, `createSessionCookie` / `revokeSession`, `resolveUser` /
  `linkIdentity` with host hooks, `AuthError` codes, sealed transaction cookies.
- OAuth 2.0 / OpenID Connect plugin (`./oauth`): authorization code + PKCE, discovery, ID-token and
  UserInfo handling, RP-initiated logout, account linking for signed-in users, static providers or an
  async resolver, presets for GitHub, Google, Microsoft Entra ID, GitLab, Discord and generic OIDC/OAuth2.
- SAML 2.0 plugin (`./saml`): SP-initiated (HTTP-Redirect) and optional IdP-initiated login, HTTP-POST
  assertion consumer, SP metadata, IdP metadata parsing, `InResponseTo` bound to a sealed cookie,
  optional replay check, attribute mapping.
