import { readEnv, type EnvSource } from "../utils/env.ts";
import {
  SSO_PROVIDER_ID,
  ssoRouteAllowsEmail,
  type SsoOption,
  type SsoRoute,
} from "./sso-routing.ts";

export { SSO_PROVIDER_ID };

// Single sign-on with the organization's own identity provider, over OpenID
// Connect: Okta, Microsoft Entra ID, Google Workspace, or any other provider
// that publishes /.well-known/openid-configuration. It is off unless the
// deployer sets all three of SSO_ISSUER, SSO_CLIENT_ID and SSO_CLIENT_SECRET.
//
// People who sign in this way for the first time get an account under the
// install's sign-up rule (Settings, Organization), the same as a sign-up with
// a password, so the email domain limit holds for both. Someone who already
// has an account with that email address is signed in to it.
//
// PASSWORD_SIGN_IN=off then turns password sign-in off, so the identity
// provider decides who gets in, and its own rules (MFA, offboarding) apply.
// The addresses in PASSWORD_SIGN_IN_ALLOWED_EMAILS keep their password, as a
// way in for an administrator when the provider is down.
//
// Several Microsoft Entra tenants can share one multitenant app registration
// (one client id and secret). SSO_ISSUER is the main tenant, and SSO_DOMAINS
// optionally lists its email domains. SSO_TENANTS adds the others, as
// "id=domain1,domain2=issuer" entries separated by ";". Each extra tenant is
// its own provider with its own issuer, so ID tokens are still checked
// against exactly one tenant, and each only signs in its own domains.

/**
 * Whether the identity provider vouches for a profile's email address. Only
 * an explicit yes counts: the address decides which existing account a
 * sign-in is tied to, so a claim that is missing, or anything other than
 * true, leaves it unverified.
 *
 * Microsoft Entra ID never sends email_verified, and an Entra user can set an
 * address in a domain the tenant does not own. Entra's optional xms_edov
 * claim ("email domain owner verified") says the tenant owns the address's
 * domain; add it to the app's ID token under Token configuration to let
 * Entra users sign in to existing accounts.
 */
export function isSsoEmailVerified(profile: Record<string, unknown>): boolean {
  return (
    profile.email_verified === true ||
    profile.email_verified === "true" ||
    profile.xms_edov === true ||
    profile.xms_edov === "true" ||
    profile.xms_edov === 1
  );
}

/**
 * What a provider's sign-in says about the user, for Better Auth. An address
 * outside the provider's domains is dropped, so the sign-in stops with
 * email_not_found before any account is found, made or linked.
 */
export function mapSsoProfile(
  provider: Pick<SsoProvider, "domains" | "providerId">,
  profile: Record<string, unknown>,
): { email?: undefined; emailVerified: boolean } {
  if (!ssoRouteAllowsEmail(provider.domains, profile.email)) {
    console.warn(
      `[auth] Single sign-on through "${provider.providerId}" refused an address outside its domains.`,
    );
    return { email: undefined, emailVerified: false };
  }

  return { emailVerified: isSsoEmailVerified(profile) };
}

export type SsoProvider = SsoRoute & {
  /** The provider's discovery document. */
  discoveryUrl: string;
  issuer: string;
};

export type SsoConfig = {
  clientId: string;
  clientSecret: string;
  /** The main provider's discovery document. */
  discoveryUrl: string;
  issuer: string;
  /** What the button says after "Continue with". */
  name: string;
  /** The main provider first, then one per SSO_TENANTS entry. */
  providers: SsoProvider[];
};

export function toSsoOption(config: SsoConfig): SsoOption {
  return {
    name: config.name,
    routes: config.providers.map(({ domains, providerId }) => ({
      domains,
      providerId,
    })),
  };
}

export type PasswordSignInPolicy = {
  /** Lowercased addresses that may still use a password when it is off. */
  allowedEmails: string[];
  enabled: boolean;
};

function normalizeIssuer(value: string): string | null {
  let url: URL;

  try {
    url = new URL(value);
  } catch {
    return null;
  }

  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";

  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
    return null;
  }

  // The issuer may be given with its discovery path, or with a trailing slash.
  return url
    .toString()
    .replace(/\/\.well-known\/openid-configuration\/?$/, "")
    .replace(/\/+$/, "");
}

/**
 * The install's single sign-on settings, or null when it is not set up.
 * A partial or broken setting is reported once and treated as not set up,
 * so a typo cannot stop password sign-in from working.
 */
export function readSsoConfig(env: EnvSource = process.env): SsoConfig | null {
  const rawIssuer = readEnv(env, "SSO_ISSUER");
  const clientId = readEnv(env, "SSO_CLIENT_ID");
  const clientSecret = readEnv(env, "SSO_CLIENT_SECRET");

  if (!rawIssuer && !clientId && !clientSecret) {
    return null;
  }

  if (!rawIssuer || !clientId || !clientSecret) {
    warnOnce(
      "SSO is turned off: set all three of SSO_ISSUER, SSO_CLIENT_ID and SSO_CLIENT_SECRET.",
    );
    return null;
  }

  const issuer = normalizeIssuer(rawIssuer);

  if (!issuer) {
    warnOnce("SSO is turned off: SSO_ISSUER must be an https:// URL.");
    return null;
  }

  const main: SsoProvider = {
    discoveryUrl: `${issuer}/.well-known/openid-configuration`,
    domains: readDomains(readEnv(env, "SSO_DOMAINS") ?? "", "SSO_DOMAINS"),
    issuer,
    providerId: SSO_PROVIDER_ID,
  };

  return {
    clientId,
    clientSecret,
    discoveryUrl: main.discoveryUrl,
    issuer,
    name: readEnv(env, "SSO_NAME") ?? "single sign-on",
    providers: [main, ...readTenants(readEnv(env, "SSO_TENANTS"), main)],
  };
}

const DOMAIN =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

function readDomains(value: string, source: string): string[] {
  const domains: string[] = [];

  for (const raw of value.split(",")) {
    const domain = raw.trim().toLowerCase();

    if (!domain) {
      continue;
    }

    if (DOMAIN.test(domain)) {
      domains.push(domain);
    } else {
      warnOnce(
        `${source}: "${domain}" is not an email domain, so it is left out.`,
      );
    }
  }

  return domains;
}

/**
 * The extra tenants in SSO_TENANTS. A broken entry is reported once and left
 * out, so one typo cannot turn off sign-in for the other tenants.
 */
function readTenants(
  value: string | undefined,
  main: SsoProvider,
): SsoProvider[] {
  const tenants: SsoProvider[] = [];
  const claimed = new Set(main.domains);

  for (const entry of (value ?? "").split(";")) {
    if (!entry.trim()) {
      continue;
    }

    // The issuer is last and is the only part that could hold an "=".
    const [rawId = "", rawDomains = "", ...rest] = entry.split("=");
    const id = rawId.trim();
    const issuer = normalizeIssuer(rest.join("=").trim());
    const domains = readDomains(rawDomains, `SSO_TENANTS "${id}"`);
    const skip = (why: string) =>
      warnOnce(`SSO_TENANTS: the "${entry.trim()}" entry is left out: ${why}`);

    if (!/^[a-z0-9]+$/.test(id)) {
      skip("its id must be lowercase letters and digits.");
    } else if (tenants.some((tenant) => tenant.providerId === `sso-${id}`)) {
      skip("its id is used twice.");
    } else if (domains.length === 0) {
      skip("it needs at least one email domain.");
    } else if (domains.some((domain) => claimed.has(domain))) {
      // Two providers for one domain would make the button's choice a guess.
      skip("one of its domains belongs to another provider already.");
    } else if (!issuer) {
      skip("its issuer must be an https:// URL.");
    } else {
      domains.forEach((domain) => claimed.add(domain));
      tenants.push({
        discoveryUrl: `${issuer}/.well-known/openid-configuration`,
        domains,
        issuer,
        providerId: `sso-${id}`,
      });
    }
  }

  return tenants;
}

/**
 * Whether password sign-in is on. It can only be turned off while single
 * sign-on is set up, so nobody can be left with no way in at all.
 */
export function readPasswordSignInPolicy(
  env: EnvSource = process.env,
): PasswordSignInPolicy {
  const off =
    readEnv(env, "PASSWORD_SIGN_IN")?.toLowerCase() === "off" &&
    readSsoConfig(env) !== null;

  return {
    allowedEmails: off
      ? (readEnv(env, "PASSWORD_SIGN_IN_ALLOWED_EMAILS") ?? "")
          .split(",")
          .map((email) => email.trim().toLowerCase())
          .filter(Boolean)
      : [],
    enabled: !off,
  };
}

/** Whether this address may sign in, sign up or reset with a password. */
export function mayUsePassword(
  policy: PasswordSignInPolicy,
  email: string,
): boolean {
  return (
    policy.enabled || policy.allowedEmails.includes(email.trim().toLowerCase())
  );
}

const warned = new Set<string>();

function warnOnce(message: string) {
  if (!warned.has(message)) {
    warned.add(message);
    console.warn(`[auth] ${message}`);
  }
}
