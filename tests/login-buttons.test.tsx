// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { LoginButtons, type LoginButtonsProps } from '../src/admin/index.js'
import { AUTH_ERROR_CODES } from '../src/index.js'

// The real Button and Banner pull in Next.js and style sheets; the props are what matters here.
vi.mock('@payloadcms/ui', () => ({
  useConfig: () => ({
    config: { routes: { api: '/cms-api', admin: '/cms' }, admin: { user: 'staff' } },
  }),
  Banner: ({ children }: { children: React.ReactNode }) => <p role="alert">{children}</p>,
  Button: ({ children, icon, url }: { children: React.ReactNode; icon: unknown; url: string }) => (
    <a href={url}>
      {icon as React.ReactNode}
      {children}
    </a>
  ),
}))

describe('LoginButtons', () => {
  let root: Root
  let container: HTMLElement
  const fetched = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
    fetched.mockImplementation(async () =>
      Response.json({
        providers: [
          { id: 'github', name: 'GitHub', type: 'oauth2', icon: 'github' },
          { id: 'corp', name: 'Corp SSO', type: 'oidc' },
        ],
      }),
    )
    vi.stubGlobal('fetch', fetched)
    container = document.body.appendChild(document.createElement('div'))
    root = createRoot(container)
  })
  afterEach(async () => {
    await act(async () => root.unmount())
    container.remove()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  const render = async (search: string, props: LoginButtonsProps = {}) => {
    window.history.replaceState(null, '', `/cms/login${search}`)
    await act(async () => root.render(<LoginButtons {...props} />))
    return {
      links: [...container.querySelectorAll('a')].map((a) => [
        a.textContent,
        a.getAttribute('href'),
      ]),
      alert: container.querySelector('[role=alert]')?.textContent,
    }
  }

  it('links every provider and returns to the requested admin page', async () => {
    const { links, alert } = await render('?redirect=%2Fcms%2Fcollections%2Fposts%3Fpage%3D2')
    expect(fetched.mock.calls[0]?.[0]).toBe('/cms-api/staff/oauth/providers')
    const next = encodeURIComponent('/cms/collections/posts?page=2')
    expect(links).toEqual([
      ['Sign in with GitHub', `/cms-api/staff/oauth/github/login?next=${next}`],
      ['Sign in with Corp SSO', `/cms-api/staff/oauth/corp/login?next=${next}`],
    ])
    expect(alert).toBeUndefined()
  })

  it('falls back to the admin route without a redirect or with one to another origin', async () => {
    for (const search of ['', '?redirect=https://evil.example', '?redirect=//evil.example']) {
      const { links } = await render(search)
      expect(links[0]?.[1]).toBe('/cms-api/staff/oauth/github/login?next=%2Fcms')
      await act(async () => root.unmount())
      root = createRoot(container)
    }
  })

  it('has a message for every error code and never shows an unknown one', async () => {
    const show = async (code: string, props?: LoginButtonsProps) => {
      const { alert } = await render(`?error=${encodeURIComponent(code)}`, props)
      await act(async () => root.unmount())
      root = createRoot(container)
      return alert
    }
    for (const [code, message] of Object.entries(AUTH_ERROR_CODES))
      expect(await show(code)).toBe(message)
    for (const code of ['made_up', 'constructor', '<b>hi</b>'])
      expect(await show(code)).toBe(AUTH_ERROR_CODES.exchange_failed)

    const messages = { access_denied: 'Nope.', invitation_required: 'Ask for an invitation.' }
    expect(await show('access_denied', { messages })).toBe('Nope.')
    expect(await show('invitation_required', { messages })).toBe('Ask for an invitation.')
  })

  it('takes a base path, icons and hides the password form on request', async () => {
    await render('')
    expect(container.querySelector('style')).toBeNull()
    const { links } = await render('', {
      basePath: '/sso',
      icons: { github: <svg /> },
      hidePasswordForm: true,
    })
    expect(links[0]?.[1]).toBe('/cms-api/staff/sso/github/login?next=%2Fcms')
    expect(container.querySelectorAll('a svg')).toHaveLength(1)
    expect(container.querySelector('style')?.textContent).toContain('.login__form')
  })

  it('shows the password form alone when the providers cannot be loaded', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    fetched.mockImplementation(async () => new Response(null, { status: 500 }))
    expect((await render('')).links).toEqual([])
    expect(logged).toHaveBeenCalledOnce()
  })
})
