import {
  type CollectionConfig,
  createLocalReq,
  getFieldsToSign,
  jwtSign,
  type Payload,
  type PayloadRequest,
  type TypedUser,
} from 'payload'
import {
  addSessionToUser,
  generateExpiredPayloadCookie,
  generatePayloadCookie,
} from 'payload/shared'

import { AuthError, isAuthError } from './errors.js'
import type { UserId } from './types.js'

/**
 * Issues a Payload session for a user that an external provider has already authenticated, the way
 * `POST /api/<users>/login` does once the password is accepted: the same refusals (unverified or
 * locked users, `beforeLogin` hooks), a session row on the user (`auth.useSessions`), a JWT signed
 * with the Payload secret carrying the collection's `saveToJWT` fields, the `afterLogin` hooks and the
 * `${cookiePrefix}-token` cookie with the collection's `tokenExpiration`. The result is
 * indistinguishable from a password login for `payload.auth`, the admin panel and the REST API.
 *
 * Payload internals relied on (all public exports of payload 3.x): `jwtSign`, `getFieldsToSign`,
 * `createLocalReq` from `payload`; `addSessionToUser`, `generatePayloadCookie`,
 * `generateExpiredPayloadCookie` from `payload/shared`.
 */
export interface SessionCookie {
  /** Full `Set-Cookie` header value. */
  cookie: string
  token: string
  /** Expiry as a unix timestamp in seconds. */
  exp: number
}

type RawUser = TypedUser & {
  _verified?: boolean | null
  lockUntil?: Date | string | null
  sessions?: { id: string; createdAt: Date | string; expiresAt: Date | string }[]
}

/** The user as the login operation sees it: raw row including `sessions`, no access control. */
async function findRawUser(
  payload: Payload,
  collectionSlug: string,
  id: UserId,
): Promise<RawUser | null> {
  const doc = await payload.db.findOne<RawUser>({
    collection: collectionSlug,
    where: { id: { equals: id } },
  })
  return doc ?? null
}

export interface CreateSessionArgs {
  payload: Payload
  /** Slug of the auth-enabled collection (`users`). */
  collectionSlug: string
  userId: UserId
  /** The Payload request, handed to the login hooks. Built from `request` when absent. */
  req?: PayloadRequest
  /** The incoming request, so hooks see its headers when there is no Payload request. */
  request?: Request
}

/**
 * Payload rejects its own JWTs for collections with `disableLocalStrategy`, so a login would succeed
 * and leave the browser signed out. Throws at startup unless the host issues the session itself.
 */
export function assertSessionsAccepted(
  { auth, slug }: CollectionConfig,
  hostIssuesSessions: boolean,
): void {
  if (typeof auth !== 'object' || !auth.disableLocalStrategy || hostIssuesSessions) return
  throw new Error(
    `payload-auth: collection "${slug}" sets auth.disableLocalStrategy, so Payload accepts no session for it. ` +
      'To turn password login off, refuse it in a beforeOperation hook (see "Single sign-on only" in the README), ' +
      'or issue your own session in onAuthenticated.',
  )
}

const isLocked = ({ lockUntil }: RawUser): boolean =>
  Boolean(lockUntil) && new Date(lockUntil as Date | string).getTime() > Date.now()

/**
 * Throws `AuthError` when the user may not log in: `user_unverified`, `account_locked`, or
 * `login_refused` when a `beforeLogin` hook throws (hooks may throw their own `AuthError`).
 */
export async function createSessionCookie({
  payload,
  collectionSlug,
  userId,
  request,
  ...args
}: CreateSessionArgs): Promise<SessionCookie> {
  const collection = payload.collections[collectionSlug]
  if (!collection?.config.auth) {
    throw new Error(`Collection "${collectionSlug}" is not auth-enabled`)
  }
  const collectionConfig = collection.config

  const user = await findRawUser(payload, collectionSlug, userId)
  if (!user) throw new Error('User not found')
  user.collection = collectionSlug
  if (collectionConfig.auth.verify && !user._verified) throw new AuthError('user_unverified')
  if (collectionConfig.auth.maxLoginAttempts > 0 && isLocked(user))
    throw new AuthError('account_locked')

  const req =
    args.req ??
    (await createLocalReq({ req: { headers: request?.headers } as PayloadRequest }, payload))
  const hookArgs = { collection: collectionConfig, context: req.context, req }
  // Hooks get a copy: what they change is theirs to pass on, not ours to save with the session row.
  let loginUser: RawUser = { ...user, _strategy: 'local-jwt' }
  try {
    for (const hook of collectionConfig.hooks.beforeLogin ?? []) {
      loginUser = (await hook({ ...hookArgs, user: loginUser })) || loginUser
    }
  } catch (error) {
    throw isAuthError(error) ? error : new AuthError('login_refused', { cause: error })
  }

  const { sid } = await addSessionToUser({ collectionConfig, payload, req, user })

  const fieldsToSign = getFieldsToSign({
    collectionConfig,
    email: typeof user.email === 'string' ? user.email : '',
    sid,
    user,
  })
  const { exp, token } = await jwtSign({
    fieldsToSign,
    secret: payload.secret,
    tokenExpiration: collectionConfig.auth.tokenExpiration,
  })

  req.user = loginUser
  for (const hook of collectionConfig.hooks.afterLogin ?? []) {
    loginUser = (await hook({ ...hookArgs, token, user: loginUser })) || loginUser
  }

  const cookie = generatePayloadCookie({
    collectionAuthConfig: collectionConfig.auth,
    cookiePrefix: payload.config.cookiePrefix,
    token,
  })
  return { cookie, token, exp }
}

/** `Set-Cookie` value that removes the Payload auth cookie (same attributes as `logout`). */
export function expiredSessionCookie(payload: Payload, collectionSlug: string): string {
  const collection = payload.collections[collectionSlug]
  if (!collection?.config.auth) {
    throw new Error(`Collection "${collectionSlug}" is not auth-enabled`)
  }
  return generateExpiredPayloadCookie({
    collectionAuthConfig: collection.config.auth,
    cookiePrefix: payload.config.cookiePrefix,
  })
}

export interface RevokeSessionArgs {
  payload: Payload
  collectionSlug: string
  userId: UserId
  /** `sid` claim of the JWT (`_sid` on the user `payload.auth` returns). */
  sid: string | undefined
}

/** Removes one session from the user so that token stops authenticating. No-op without sessions. */
export async function revokeSession({
  payload,
  collectionSlug,
  userId,
  sid,
}: RevokeSessionArgs): Promise<void> {
  if (!sid) return
  const user = await findRawUser(payload, collectionSlug, userId)
  if (!user?.sessions?.length) return
  const remaining = user.sessions.filter((session) => session.id !== sid)
  if (remaining.length === user.sessions.length) return
  await payload.db.updateOne({
    id: user.id,
    collection: collectionSlug,
    data: { ...user, sessions: remaining, updatedAt: null },
    returning: false,
  })
}

/** `sid` of the session behind a `payload.auth` result, when the collection uses sessions. */
export const sessionIdOf = (user: unknown): string | undefined => {
  const sid = (user as { _sid?: unknown } | null)?._sid
  return typeof sid === 'string' ? sid : undefined
}
