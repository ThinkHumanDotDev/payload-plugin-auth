'use client'

import { Banner, Button, useConfig } from '@payloadcms/ui'
import { type ReactNode, useEffect, useState } from 'react'

import { authErrorMessage } from '../core/errors.js'
import { safeRedirectPath, trimSlash } from '../core/http.js'
import type { ProviderInfo } from '../core/types.js'

/** Everything is optional; pass values as `clientProps` of the component in the Payload config. */
export interface LoginButtonsProps {
  /** `basePath` of the OAuth plugin, when changed. Default `/oauth`. */
  basePath?: string
  /** Button icons by the provider's `icon`. */
  icons?: Record<string, ReactNode>
  /** Texts by error code: replaces the defaults, and adds texts for codes your own hooks throw. */
  messages?: Record<string, string>
  /** Hides the email and password form. Cosmetic: the server has to refuse password logins itself. */
  hidePasswordForm?: boolean
}

/** Text for an error code from the URL. Unknown codes get a generic text and are never shown. */
const errorText = (code: string, messages: Record<string, string>): string | undefined =>
  (Object.hasOwn(messages, code) ? messages[code] : authErrorMessage(code)) ??
  authErrorMessage('exchange_failed')

/**
 * Sign-in buttons for Payload's login page: one per provider of `oauthPlugin`, and the message of a
 * failed login. Register it under `admin.components.beforeLogin`.
 */
export function LoginButtons({
  basePath = '/oauth',
  icons = {},
  messages = {},
  hidePasswordForm = false,
}: LoginButtonsProps) {
  const { config } = useConfig()
  const adminRoute = config.routes.admin
  const endpoints = `${trimSlash(config.routes.api)}/${config.admin.user}${basePath}`
  const [providers, setProviders] = useState<ProviderInfo[]>([])
  // Read after mounting: the server renders the page without knowing the query here.
  const [query, setQuery] = useState<URLSearchParams>()

  useEffect(() => {
    setQuery(new URLSearchParams(window.location.search))
    const controller = new AbortController()
    fetch(`${endpoints}/providers`, { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error(`responded with ${response.status}`)
        setProviders(((await response.json()) as { providers: ProviderInfo[] }).providers)
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted)
          console.error('payload-auth: could not load the sign-in providers', error)
      })
    return () => controller.abort()
  }, [endpoints])

  const error = query?.get('error')
  const next = encodeURIComponent(safeRedirectPath(query?.get('redirect'), adminRoute))
  return (
    <div
      className="payload-auth-login"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 'calc(var(--base) / 2)',
        marginBottom: 'var(--base)',
      }}
    >
      {hidePasswordForm && <style>{'.login__form { display: none }'}</style>}
      {error && <Banner type="error">{errorText(error, messages)}</Banner>}
      {query &&
        providers.map(({ id, name, icon }) => (
          <Button
            key={id}
            buttonStyle="secondary"
            el="anchor"
            icon={icon && Object.hasOwn(icons, icon) ? icons[icon] : undefined}
            iconPosition="left"
            margin={false}
            size="large"
            url={`${endpoints}/${id}/login?next=${next}`}
          >
            Sign in with {name}
          </Button>
        ))}
    </div>
  )
}
