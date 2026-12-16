import type { SamlProfile } from './types.js'

/** An element as node-saml's XML parser returns it: attributes in `$`, children as arrays. */
interface XmlNode {
  $?: Record<string, string>
  [child: string]: unknown
}

const children = (node: XmlNode | undefined, name: string): XmlNode[] =>
  (node?.[name] as XmlNode[] | undefined) ?? []

export interface SignedAssertion {
  id: string
  /** Last moment any part of the assertion is valid (clock skew not included). */
  expiresAt: Date
  /** The assertion itself says it answers a request. */
  solicited: boolean
}

/**
 * Reads what replay protection needs from the assertion whose signature node-saml has verified. The
 * surrounding `Response` is often unsigned, so nothing is taken from it. Throws when the assertion has
 * no id or no expiry: the Web SSO profile requires both, and without them a replay goes unnoticed.
 */
export function readSignedAssertion(profile: SamlProfile): SignedAssertion {
  const { getAssertion } = profile as { getAssertion?: () => { Assertion?: XmlNode } }
  const assertion = getAssertion?.().Assertion
  const confirmations = children(assertion, 'Subject')
    .flatMap((subject) => children(subject, 'SubjectConfirmation'))
    .flatMap((confirmation) => children(confirmation, 'SubjectConfirmationData'))
  const expiries = [...children(assertion, 'Conditions'), ...confirmations]
    .map((node) => Date.parse(node.$?.NotOnOrAfter ?? ''))
    .filter((time) => !Number.isNaN(time))

  const id = assertion?.$?.ID
  if (!id || expiries.length === 0) throw new Error('SAML assertion has no ID or no NotOnOrAfter')
  return {
    id,
    expiresAt: new Date(Math.max(...expiries)),
    solicited: confirmations.some((node) => Boolean(node.$?.InResponseTo)),
  }
}
