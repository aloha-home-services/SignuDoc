// Which identity provider a single sign-on attempt goes to (sso.ts). Kept
// apart from sso.ts, which reads the server's environment, because the
// sign-in button runs this in the browser.
//
// An install can have one provider for several Microsoft Entra tenants: the
// main one (SSO_ISSUER, provider id "sso") and one per extra tenant
// (SSO_TENANTS, provider ids "sso-<id>"). Each owns a list of email domains,
// and the address someone types decides which tenant they are sent to.

/** The provider id in Better Auth: its routes end in /callback/sso. */
export const SSO_PROVIDER_ID = "sso";

export type SsoRoute = {
  /** Lowercased email domains this provider signs in. Empty means any. */
  domains: string[];
  providerId: string;
};

/** What the sign-in pages need: the button text and the domain routing. */
export type SsoOption = { name: string; routes: SsoRoute[] };

export type SsoRouteChoice =
  { providerId: string } | { problem: "no_email" | "no_provider" };

/** The lowercased domain of an email address, or null when there is none. */
export function emailDomain(email: unknown): string | null {
  if (typeof email !== "string") {
    return null;
  }

  const at = email.trim().lastIndexOf("@");
  const domain =
    at > 0
      ? email
          .trim()
          .slice(at + 1)
          .toLowerCase()
      : "";

  return domain.includes(".") ? domain : null;
}

/**
 * Whether a provider may sign in this address. A provider with a domain
 * list only vouches for its own domains: one tenant's user must not get in
 * as an address in another tenant's domain.
 */
export function ssoRouteAllowsEmail(domains: string[], email: unknown) {
  if (domains.length === 0) {
    return true;
  }

  const domain = emailDomain(email);

  return domain !== null && domains.includes(domain);
}

/**
 * The provider for the address typed on the sign-in page. With no domain
 * lists set it is always the main provider, as before there were several.
 */
export function pickSsoRoute(
  routes: SsoRoute[],
  email: string | undefined,
): SsoRouteChoice {
  if (!routes.some((route) => route.domains.length > 0)) {
    return { providerId: SSO_PROVIDER_ID };
  }

  const domain = emailDomain(email);

  if (!domain) {
    return { problem: "no_email" };
  }

  const match = routes.find((route) => route.domains.includes(domain));

  if (match) {
    return { providerId: match.providerId };
  }

  // A main provider without its own domain list takes everyone else.
  const main = routes.find((route) => route.providerId === SSO_PROVIDER_ID);

  return main && main.domains.length === 0
    ? { providerId: SSO_PROVIDER_ID }
    : { problem: "no_provider" };
}

/** Whether the sign-in button needs an address to pick a provider. */
export function ssoNeedsEmail(routes: SsoRoute[]): boolean {
  return routes.some((route) => route.domains.length > 0);
}
